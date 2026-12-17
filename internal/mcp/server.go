package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"agy-persist/internal/hooks"
	"agy-persist/internal/safety"
	"agy-persist/internal/store"
	"agy-persist/internal/supervisor"
	"agy-persist/internal/verify"
)

const (
	defaultProtocolVersion = "2025-03-26"
	maxRPCMessageBytes     = 8 << 20 // 8 MiB hard cap per JSON-RPC frame
)

var supportedProtocolVersions = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
}

// Server implements a zero-dependency JSON-RPC 2.0 stdio MCP server for agy-persist.
type Server struct {
	Version        string
	SelfBin        string   // Optional override for os.Executable() (used by tests).
	SelfPrefixArgs []string // Optional leading args before subcommand (used by tests).
	DefaultDB      string   // Optional default ledger DB path override.
	Logger         io.Writer
	Getenv         func(string) string

	writeMu sync.Mutex
}

// NewServer creates an MCP server configured with version and diagnostic stderr logger.
func NewServer(version string, logger io.Writer) *Server {
	if strings.TrimSpace(version) == "" {
		version = "0.3.0"
	}
	return &Server{
		Version: version,
		Logger:  logger,
		Getenv:  os.Getenv,
	}
}

func (s *Server) getenv(key string) string {
	if s.Getenv != nil {
		return s.Getenv(key)
	}
	return os.Getenv(key)
}

func (s *Server) logf(format string, args ...any) {
	if s.Logger == nil {
		return
	}
	_, _ = fmt.Fprintln(s.Logger, "[agy-persist mcp]", safety.SanitizeText(fmt.Sprintf(format, args...)))
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type callToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callToolResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// Serve runs the JSON-RPC 2.0 MCP loop reading from r (supporting both newline-delimited JSON
// and Content-Length framing) and writing newline-delimited JSON responses to w.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	br := bufio.NewReaderSize(r, 64*1024)

	for {
		if ctx.Err() != nil {
			return nil
		}
		payload, err := readMessage(br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			// Return JSON-RPC parse/framing error when feasible, then keep reading unless fatal.
			s.logf("read message error: %v", err)
			if errors.Is(err, errFrameTooLarge) {
				_ = s.writeResponse(w, rpcResponse{
					JSONRPC: "2.0",
					ID:      json.RawMessage("null"),
					Error:   &rpcError{Code: -32600, Message: err.Error()},
				})
				return err
			}
			return err
		}
		trimmed := bytes.TrimSpace(payload)
		if len(trimmed) == 0 {
			continue
		}

		// Handle JSON-RPC batch arrays or single request objects.
		if trimmed[0] == '[' {
			var batch []json.RawMessage
			if err := json.Unmarshal(trimmed, &batch); err != nil || len(batch) == 0 {
				if err := s.writeResponse(w, rpcResponse{
					JSONRPC: "2.0",
					ID:      json.RawMessage("null"),
					Error:   &rpcError{Code: -32700, Message: "parse error"},
				}); err != nil {
					return err
				}
				continue
			}
			var responses []rpcResponse
			for _, rawReq := range batch {
				if resp, hasResp := s.handleSingleRaw(ctx, rawReq); hasResp {
					responses = append(responses, resp)
				}
			}
			if len(responses) > 0 {
				if err := s.writeRawJSON(w, responses); err != nil {
					return err
				}
			}
			continue
		}

		if resp, hasResp := s.handleSingleRaw(ctx, trimmed); hasResp {
			if err := s.writeResponse(w, resp); err != nil {
				return err
			}
		}
	}
}

var errFrameTooLarge = errors.New("JSON-RPC frame exceeds maximum size")

// readMessage reads either a Content-Length framed payload or a newline-delimited JSON line.
func readMessage(br *bufio.Reader) ([]byte, error) {
	for {
		line, err := readBoundedLine(br, maxRPCMessageBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" {
			if errors.Is(err, io.EOF) {
				return nil, io.EOF
			}
			continue
		}

		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "content-length:") {
			valStr := strings.TrimSpace(trimmed[len("content-length:"):])
			contentLen, pErr := strconv.Atoi(valStr)
			if pErr != nil || contentLen < 0 {
				return nil, fmt.Errorf("invalid Content-Length header %q", trimmed)
			}
			if contentLen > maxRPCMessageBytes {
				return nil, errFrameTooLarge
			}
			// Drain remaining headers until the blank separator line.
			for {
				hdrLine, hErr := readBoundedLine(br, 64*1024)
				if hErr != nil {
					return nil, hErr
				}
				if strings.TrimSpace(string(hdrLine)) == "" {
					break
				}
			}
			body := make([]byte, contentLen)
			if _, rErr := io.ReadFull(br, body); rErr != nil {
				return nil, rErr
			}
			return body, nil
		}

		return []byte(trimmed), nil
	}
}

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf bytes.Buffer
	for {
		chunk, err := br.ReadSlice('\n')
		if buf.Len()+len(chunk) > maxBytes {
			return nil, errFrameTooLarge
		}
		buf.Write(chunk)
		if err == nil {
			return buf.Bytes(), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if buf.Len() > 0 {
				return buf.Bytes(), io.EOF
			}
			return nil, io.EOF
		}
		return nil, err
	}
}

func (s *Server) writeResponse(w io.Writer, resp rpcResponse) error {
	return s.writeRawJSON(w, resp)
}

func (s *Server) writeRawJSON(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err = w.Write(data)
	return err
}

func hasRPCID(id json.RawMessage) bool {
	trimmed := bytes.TrimSpace(id)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func scalarRPCID(id json.RawMessage) bool {
	id = bytes.TrimSpace(id)
	return len(id) > 0 && (id[0] == '"' || id[0] == '-' || id[0] >= '0' && id[0] <= '9')
}

func (s *Server) handleSingleRaw(ctx context.Context, raw []byte) (rpcResponse, bool) {
	if err := validateStrictJSON(raw); err != nil {
		resp := rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "parse error"}}
		if errors.Is(err, errInvalidParams) {
			resp.Error = &rpcError{Code: -32602, Message: err.Error()}
			// Recover only a scalar correlation ID, never dispatch a rejected frame.
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) == nil && scalarRPCID(fields["id"]) {
				resp.ID = fields["id"]
			}
		}
		return resp, true
	}
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "parse error"},
		}, true
	}

	isNotification := !hasRPCID(req.ID)
	if !isNotification && !scalarRPCID(req.ID) {
		return rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32600, Message: "invalid request id"}}, true
	}
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		if isNotification {
			return rpcResponse{}, false
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32600, Message: "invalid jsonrpc version"},
		}, true
	}
	if strings.TrimSpace(req.Method) == "" {
		if isNotification {
			return rpcResponse{}, false
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32600, Message: "missing method"},
		}, true
	}

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		proto := defaultProtocolVersion
		if supportedProtocolVersions[p.ProtocolVersion] {
			proto = p.ProtocolVersion
		}
		ver := s.Version
		if ver == "" {
			ver = "0.3.0"
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": proto,
				"capabilities": map[string]any{
					"tools": map[string]any{
						"listChanged": false,
					},
				},
				"serverInfo": map[string]any{
					"name":    "agy-persist",
					"version": ver,
				},
				"instructions": "Use persist_arm (passing your current Conversation ID) to enable in-session persistent mode directly inside the live Antigravity chat with mechanical verification gates, observation masking, and auto-disarm on verified completion (and persist_disarm to stop it). Use persist_start to launch detached multi-wave persistent goals across fresh context windows, persist_status/persist_list to inspect live telemetry, persist_resume to recover paused/blocked/crashed goals, and persist_pause/persist_cancel to stop active runs. Never call persist_arm, persist_start, or persist_resume inside an active agy-persist wave.",
			},
		}, !isNotification

	case "notifications/initialized", "notifications/cancelled":
		return rpcResponse{}, false

	case "ping":
		if isNotification {
			return rpcResponse{}, false
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}, true

	case "tools/list":
		if isNotification {
			return rpcResponse{}, false
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": registeredTools,
			},
		}, true

	case "tools/call":
		if isNotification {
			return rpcResponse{}, false
		}
		var p callToolParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params"},
			}, true
		}
		result, rpcErr := s.dispatchTool(ctx, p.Name, p.Arguments)
		if rpcErr != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   rpcErr,
			}, true
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  result,
		}, true

	default:
		if isNotification {
			return rpcResponse{}, false
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found"},
		}, true
	}
}

var registeredTools = toolDefinitions()

func toolDefinitions() []toolDefinition {
	tools := []toolDefinition{
		{
			Name:        "persist_arm",
			Description: "Arm in-session persistent mode directly on the current live Antigravity chat (conversation_id). Enforces Stop-hook mechanical verification (verify and/or deliverables), 3-turn no-progress circuit breaking, and PostToolUse observation masking without leaving the interactive chat, and auto-disarms + commits complete when verification passes. Fails closed if called inside an active agy-persist wave.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"conversation_id": map[string]any{
						"type":        "string",
						"description": "Current Antigravity Conversation ID to arm (required; non-empty safe ID, max 128 chars, no path separators or control chars).",
					},
					"goal": map[string]any{
						"type":        "string",
						"description": "New in-session objective. To rearm a paused chat, supply goal_id instead.",
					},
					"verify": map[string]any{
						"type":        "string",
						"description": "Mechanical verification shell command that must exit 0. At least one of verify or deliverables is required.",
					},
					"deliverables": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Required non-empty deliverable paths relative to cwd.",
					},
					"cwd": map[string]any{
						"type":        "string",
						"description": "Target workspace directory (defaults to current working directory; canonicalized, and db_path must reside outside cwd).",
					},
					"name": map[string]any{
						"type":        "string",
						"description": "Optional short human-readable goal name.",
					},
					"max_continuations": map[string]any{
						"type":        "integer",
						"description": "Maximum Stop-hook continuations before pausing and auto-disarming (default: 15, max: 100).",
					},
					"max_no_progress": map[string]any{
						"type":        "integer",
						"description": "Consecutive identical failures before tripping blocked circuit breaker and auto-disarming (default: 3).",
					},
					"verify_timeout": map[string]any{
						"type":        "string",
						"description": "Verification timeout in whole seconds or Go duration (default 120s, maximum 150s).",
					},
					"mask_bytes": map[string]any{
						"type":        "integer",
						"description": "PostToolUse observation masking threshold in bytes (default: 6144; 0 disables masking).",
					},
					"db": map[string]any{
						"type":        "string",
						"description": "Optional absolute path to private SQLite WAL ledger (must reside outside cwd).",
					},
				},
				"required": []string{"conversation_id"},
				"oneOf":    []any{map[string]any{"required": []string{"goal"}}, map[string]any{"required": []string{"goal_id"}}},
			},
		},
		{
			Name:        "persist_disarm",
			Description: "Disarm an in-session persistent goal by conversation_id and/or goal_id: removes its private armed registry file and cancels (or pauses when pause=true) the goal in SQLite.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"conversation_id": map[string]any{
						"type":        "string",
						"description": "Armed conversation ID to disarm (at least one of conversation_id or goal_id is required).",
					},
					"goal_id": map[string]any{
						"type":        "string",
						"description": "Armed goal ID to disarm (at least one of conversation_id or goal_id is required).",
					},
					"pause": map[string]any{
						"type":        "boolean",
						"description": "When true, transitions the goal to paused instead of canceled (default: false).",
					},
					"db": map[string]any{
						"type":        "string",
						"description": "Optional absolute path to private SQLite WAL ledger.",
					},
				},
			},
		},
		{
			Name:        "persist_start",
			Description: "Start a detached agy-persist supervisor goal with mechanical verification (--verify and/or deliverables). Fails closed if called inside an active agy-persist wave. Defaults to yolo=false.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"goal": map[string]any{
						"type":        "string",
						"description": "Objective text for the persistent goal (required).",
					},
					"cwd": map[string]any{
						"type":        "string",
						"description": "Target workspace directory (defaults to current working directory).",
					},
					"verify": map[string]any{
						"type":        "string",
						"description": "Mechanical verification shell command that must exit 0. At least one of verify or deliverables is required.",
					},
					"deliverables": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Required non-empty deliverable paths relative to cwd.",
					},
					"name": map[string]any{
						"type":        "string",
						"description": "Optional short human-readable goal name.",
					},
					"model": map[string]any{
						"type":        "string",
						"description": "Antigravity model name (default: gemini-4-neon; retired models rejected).",
					},
					"effort": map[string]any{
						"type":        "string",
						"description": "Reasoning effort (default: xhigh; empty omits --effort).",
					},
					"max_waves": map[string]any{
						"type":        "integer",
						"description": "Maximum fresh-context waves (default: 10).",
					},
					"max_continuations_per_wave": map[string]any{
						"type":        "integer",
						"description": "Maximum Stop-hook continuations before rotating wave (default: 5).",
					},
					"max_no_progress": map[string]any{
						"type":        "integer",
						"description": "Consecutive identical failures before tripping blocked circuit breaker (default: 3).",
					},
					"verify_timeout": map[string]any{
						"type":        "string",
						"description": "Per-check verification timeout (Go duration, e.g. '120s' or '2m', whole seconds).",
					},
					"wave_timeout": map[string]any{
						"type":        "string",
						"description": "Per-wave timeout (Go duration, e.g. '20m', whole seconds).",
					},
					"wall_budget": map[string]any{
						"type":        "string",
						"description": "Hard cumulative wall-clock budget across all waves (e.g. '4h', '0s' = unlimited, whole seconds).",
					},
					"token_budget": map[string]any{
						"type":        "integer",
						"description": "Hard cumulative effective token cap (0 = unlimited).",
					},
					"yolo": map[string]any{
						"type":        "boolean",
						"description": "Explicitly opt in to --dangerously-skip-permissions for unattended execution (default: false).",
					},
					"use_native_goal": map[string]any{
						"type":        "boolean",
						"description": "Prefix wave prompts with /goal (default: false).",
					},
					"db": map[string]any{
						"type":        "string",
						"description": "Optional absolute path to private SQLite WAL ledger (must reside outside cwd).",
					},
					"agy_bin": map[string]any{
						"type":        "string",
						"description": "Optional path to agy binary (default: agy).",
					},
				},
				"required": []string{"goal"},
			},
		},
		{
			Name:        "persist_status",
			Description: "Inspect full telemetry for a persistent goal (status, wave progress, tokens, cache hit %, masked bytes, last verify output, and recent events).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"goal_id": map[string]any{
						"type":        "string",
						"description": "Optional goal ID. When omitted, looks up the latest goal for cwd (or latest overall).",
					},
					"cwd": map[string]any{
						"type":        "string",
						"description": "Optional workspace directory for latest-goal lookup when goal_id is omitted.",
					},
					"db": map[string]any{
						"type":        "string",
						"description": "Optional absolute path to private SQLite WAL ledger.",
					},
					"events_limit": map[string]any{
						"type":        "integer",
						"description": "Maximum number of recent audit events to include (default: 15).",
					},
				},
			},
		},
		{
			Name:        "persist_list",
			Description: "List recent persistent goals recorded in the SQLite WAL ledger.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{
						"type":        "integer",
						"description": "Maximum number of goals to return (default: 20).",
					},
					"db": map[string]any{
						"type":        "string",
						"description": "Optional absolute path to private SQLite WAL ledger.",
					},
				},
			},
		},
		{
			Name:        "persist_resume",
			Description: "Launch a detached agy-persist resume supervisor for a paused, crashed, usage_limited, budget_limited, or blocked goal. Blocked inside an active agy-persist wave.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"goal_id": map[string]any{
						"type":        "string",
						"description": "Goal ID to resume (required).",
					},
					"max_waves": map[string]any{
						"type":        "integer",
						"description": "Optional override for max waves.",
					},
					"wall_budget": map[string]any{
						"type":        "string",
						"description": "Optional override for wall budget (Go duration, whole seconds).",
					},
					"token_budget": map[string]any{
						"type":        "integer",
						"description": "Optional override for token budget.",
					},
					"yolo": map[string]any{
						"type":        "boolean",
						"description": "Optional explicit override for --dangerously-skip-permissions.",
					},
					"db": map[string]any{
						"type":        "string",
						"description": "Optional absolute path to private SQLite WAL ledger.",
					},
					"agy_bin": map[string]any{
						"type":        "string",
						"description": "Optional override for agy binary path.",
					},
				},
				"required": []string{"goal_id"},
			},
		},
		{
			Name:        "persist_pause",
			Description: "Safely pause an active or usage_limited persistent goal and signal its verified running supervisor/worker processes.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"goal_id": map[string]any{
						"type":        "string",
						"description": "Goal ID to pause (required).",
					},
					"db": map[string]any{
						"type":        "string",
						"description": "Optional absolute path to private SQLite WAL ledger.",
					},
				},
				"required": []string{"goal_id"},
			},
		},
		{
			Name:        "persist_cancel",
			Description: "Cancel a non-complete persistent goal and signal its verified running supervisor/worker processes.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"goal_id": map[string]any{
						"type":        "string",
						"description": "Goal ID to cancel (required).",
					},
					"db": map[string]any{
						"type":        "string",
						"description": "Optional absolute path to private SQLite WAL ledger.",
					},
				},
				"required": []string{"goal_id"},
			},
		},
	}
	for _, tool := range tools {
		schema := tool.InputSchema
		schema["additionalProperties"] = false
		props := schema["properties"].(map[string]any)
		switch tool.Name {
		case "persist_arm", "persist_start":
			command := map[string]any{"type": "string", "minLength": 1, "pattern": `\S`}
			props["verify"] = command
			props["verify_cmds"] = map[string]any{"type": "array", "items": command, "description": "Ordered checks under a single deadline; mutually exclusive with verify."}
			props["deliverables"].(map[string]any)["items"] = command
			schema["not"] = map[string]any{"required": []string{"verify", "verify_cmds"}}
			if tool.Name == "persist_arm" {
				props["goal_id"] = map[string]any{"type": "string", "description": "Rearm a paused goal for this conversation without replacing its contract."}
				props["verify_timeout"].(map[string]any)["type"] = []string{"string", "integer"}
				props["verify_timeout"].(map[string]any)["maximum"] = 150
			}
		case "persist_resume":
			props["reconcile_mode"] = map[string]any{"type": "string", "enum": []string{store.ModeSupervised}, "description": "Explicitly reconcile an unknown legacy mode; does not grant yolo consent."}
		}
	}
	return tools
}

func (s *Server) dispatchTool(ctx context.Context, name string, rawArgs json.RawMessage) (callToolResult, *rpcError) {
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		rawArgs = json.RawMessage("{}")
	}
	var payload any
	var err error

	switch name {
	case "persist_arm":
		payload, err = s.toolArm(ctx, rawArgs)
	case "persist_disarm":
		payload, err = s.toolDisarm(ctx, rawArgs)
	case "persist_start":
		payload, err = s.toolStart(ctx, rawArgs)
	case "persist_status":
		payload, err = s.toolStatus(rawArgs)
	case "persist_list":
		payload, err = s.toolList(rawArgs)
	case "persist_resume":
		payload, err = s.toolResume(ctx, rawArgs)
	case "persist_pause":
		payload, err = s.toolStop(ctx, rawArgs, store.StatusPaused)
	case "persist_cancel":
		payload, err = s.toolStop(ctx, rawArgs, store.StatusCanceled)
	default:
		return callToolResult{}, &rpcError{
			Code:    -32602,
			Message: "unknown tool",
		}
	}

	if err != nil {
		failure := map[string]any{"error": safety.SanitizeText(err.Error())}
		if errors.Is(err, store.ErrAdmissionLost) {
			failure["code"] = "admission_lost"
		}
		errPayload, _ := json.MarshalIndent(failure, "", "  ")
		return callToolResult{
			Content: []toolContent{{Type: "text", Text: string(errPayload)}},
			IsError: true,
		}, nil
	}

	outJSON, mErr := json.MarshalIndent(payload, "", "  ")
	if mErr != nil {
		return callToolResult{}, &rpcError{Code: -32603, Message: "marshal tool result: " + mErr.Error()}
	}
	return callToolResult{
		Content: []toolContent{{Type: "text", Text: string(outJSON)}},
		IsError: false,
	}, nil
}

// flexDuration unmarshals a Go duration string ("4h", "120s") or numeric seconds (120).
type flexDuration struct {
	set bool
	val time.Duration
}

func (d *flexDuration) UnmarshalJSON(data []byte) error {
	var value string
	if json.Unmarshal(data, &value) != nil {
		value = string(data)
	}
	value = strings.TrimSpace(value)
	if _, err := strconv.ParseInt(value, 10, 64); err == nil {
		value += "s"
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return errors.New("invalid duration")
	}
	d.set, d.val = true, parsed
	return nil
}

func validateWholeSeconds(name string, d time.Duration) error {
	if d < 0 {
		return fmt.Errorf("%s cannot be negative (%s)", name, d)
	}
	if d > 0 && d < time.Second {
		return fmt.Errorf("%s must be 0 or at least 1s (got %s)", name, d)
	}
	if d > 0 && d%time.Second != 0 {
		return fmt.Errorf("%s must be a whole number of seconds (got %s)", name, d)
	}
	return nil
}

func (s *Server) effectiveDB(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	return strings.TrimSpace(s.DefaultDB)
}

func validateStartDBPath(dbPath, absCwd string) (string, error) {
	resolvedDB, err := store.ResolveDBPath(dbPath)
	if err != nil {
		return "", err
	}
	if resolvedDB == ":memory:" || strings.HasPrefix(resolvedDB, "file::memory:") {
		return "", fmt.Errorf("%w: in-memory db is not permitted", store.ErrInvalidPath)
	}
	if store.PathWithinDir(resolvedDB, absCwd) {
		return "", fmt.Errorf("%w: ledger path %q must be outside workspace %q", store.ErrInvalidPath, resolvedDB, absCwd)
	}
	if err := store.ValidateDBOutsideWorkingDir(resolvedDB); err != nil {
		return "", err
	}
	if _, statErr := os.Lstat(resolvedDB); statErr == nil {
		if _, vErr := store.ValidateDBPath(resolvedDB, true); vErr != nil {
			return "", vErr
		}
		if rErr := store.InspectExistingDBWorkspacesReadOnly(resolvedDB, ""); rErr != nil {
			return "", rErr
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", fmt.Errorf("%w: stat db %s: %w", store.ErrStorageIO, resolvedDB, statErr)
	}
	return resolvedDB, nil
}

func openExistingValidatedStore(dbPath, goalID, explicitCwd string, forWrite, checkCallerWD bool) (*store.Store, string, error) {
	resolvedDB, err := store.ResolveDBPath(dbPath)
	if err != nil {
		return nil, "", err
	}
	absDB, err := store.ValidateDBPath(resolvedDB, true)
	if err != nil {
		return nil, "", err
	}
	if checkCallerWD {
		if err := store.ValidateDBOutsideWorkingDir(absDB); err != nil {
			return nil, "", err
		}
	}
	if strings.TrimSpace(explicitCwd) != "" && store.PathWithinDir(absDB, explicitCwd) {
		return nil, "", fmt.Errorf("%w: ledger path %q must be outside workspace %q", store.ErrInvalidPath, absDB, explicitCwd)
	}
	if forWrite {
		if err := store.InspectExistingDBWorkspacesReadOnly(absDB, goalID); err != nil {
			return nil, "", err
		}
		st, err := store.Open(absDB)
		return st, absDB, err
	}
	if checkCallerWD {
		st, err := store.OpenExistingReadOnly(absDB, goalID)
		return st, absDB, err
	}
	st, err := store.OpenExistingForGoal(absDB, goalID)
	return st, absDB, err
}

func (s *Server) resolveSelfExecutable() (string, error) {
	if strings.TrimSpace(s.SelfBin) != "" {
		return s.SelfBin, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve current executable: %w", err)
	}
	return exe, nil
}

func resolveRunsDir(resolvedDB, absCwd string) (string, error) {
	var stateDir string
	if strings.TrimSpace(resolvedDB) != "" {
		stateDir = filepath.Dir(filepath.Clean(resolvedDB))
	} else {
		var err error
		stateDir, err = store.ResolveStateDir()
		if err != nil {
			return "", err
		}
	}
	runsDir := filepath.Join(stateDir, "runs")
	if strings.TrimSpace(absCwd) != "" && store.PathWithinDir(runsDir, absCwd) {
		return "", fmt.Errorf("%w: runs directory %q must be outside workspace %q", store.ErrInvalidPath, runsDir, absCwd)
	}
	if err := store.CreateMissingDirs0700(runsDir); err != nil {
		return "", fmt.Errorf("create runs dir: %w", err)
	}
	if err := store.ValidatePrivateDir(runsDir, true); err != nil {
		return "", fmt.Errorf("validate runs dir: %w", err)
	}
	return runsDir, nil
}

func sanitizeLogComponent(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return "goal"
	}
	return res
}

func cleanDetachedEnv() []string {
	base := os.Environ()
	out := make([]string, 0, len(base))
	for _, kv := range base {
		key, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(key, "AGY_PERSIST_") || (runtime.GOOS == "windows" && strings.HasPrefix(strings.ToUpper(key), "AGY_PERSIST_")) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

type armToolArgs struct {
	GoalID           string       `json:"goal_id"`
	VerifyCmds       []string     `json:"verify_cmds"`
	ConversationID   string       `json:"conversation_id"`
	Goal             string       `json:"goal"`
	Verify           string       `json:"verify"`
	Deliverables     []string     `json:"deliverables"`
	Cwd              string       `json:"cwd"`
	Name             string       `json:"name"`
	MaxContinuations int          `json:"max_continuations"`
	MaxNoProgress    int          `json:"max_no_progress"`
	VerifyTimeout    flexDuration `json:"verify_timeout"`
	MaskBytes        *int         `json:"mask_bytes"`
	DB               string       `json:"db"`
}

func (s *Server) toolArm(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	// CRITICAL anti-recursion guardrail: never arm in-session mode inside an active supervised wave!
	if activeGoal := strings.TrimSpace(s.getenv(hooks.EnvGoalID)); activeGoal != "" {
		return nil, errors.New("cannot arm an in-session agy-persist goal from inside an active agy-persist wave")
	}

	var args armToolArgs
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid persist_arm arguments: %w", err)
	}

	convID := args.ConversationID
	if err := store.ValidateConversationID(convID); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if args.VerifyTimeout.val > 150*time.Second {
		return nil, store.ErrArmedTimeout
	}
	if err := validateWholeSeconds("verify_timeout", args.VerifyTimeout.val); err != nil {
		return nil, err
	}
	if args.GoalID != "" {
		return s.rearm(ctx, args)
	}
	if err := validateContract(args.Goal, args.Verify, args.VerifyCmds, args.Deliverables); err != nil {
		return nil, err
	}

	maxCont := args.MaxContinuations
	if maxCont < 0 {
		return nil, fmt.Errorf("max_continuations cannot be negative (%d)", maxCont)
	}
	if maxCont == 0 {
		maxCont = 15
	}
	if maxCont > 100 {
		return nil, fmt.Errorf("max_continuations exceeds maximum allowed value of 100 (got %d)", maxCont)
	}

	maxNoProg := args.MaxNoProgress
	if maxNoProg < 0 {
		return nil, fmt.Errorf("max_no_progress cannot be negative (%d)", maxNoProg)
	}
	if maxNoProg == 0 {
		maxNoProg = 3
	}

	verifyTimeoutSec := int(args.VerifyTimeout.val / time.Second)

	maskBytes := 6144
	if args.MaskBytes != nil {
		if *args.MaskBytes < 0 {
			return nil, fmt.Errorf("mask_bytes cannot be negative (%d)", *args.MaskBytes)
		}
		maskBytes = *args.MaskBytes
	}

	cwd := strings.TrimSpace(args.Cwd)
	if cwd == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("resolve cwd: %w", err)
		}
		cwd = wd
	}
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		return nil, fmt.Errorf("resolve cwd: %w", err)
	}
	info, err := os.Stat(absCwd)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("cwd %q is not an accessible directory", absCwd)
	}
	normCwd, err := store.NormalizeWorkspacePath(absCwd)
	if err != nil {
		return nil, fmt.Errorf("canonicalize cwd: %w", err)
	}

	resolvedDB, err := store.ResolveDBPath(s.effectiveDB(args.DB))
	if err != nil {
		return nil, err
	}
	if resolvedDB == ":memory:" || strings.HasPrefix(resolvedDB, "file::memory:") {
		return nil, fmt.Errorf("%w: in-memory db is not permitted", store.ErrInvalidPath)
	}
	if store.PathWithinDir(resolvedDB, normCwd) {
		return nil, fmt.Errorf("%w: ledger path %q must be outside workspace %q", store.ErrInvalidPath, resolvedDB, normCwd)
	}
	if _, statErr := os.Lstat(resolvedDB); statErr == nil {
		if _, vErr := store.ValidateDBPath(resolvedDB, true); vErr != nil {
			return nil, vErr
		}
		if rErr := store.InspectExistingDBWorkspacesReadOnly(resolvedDB, ""); rErr != nil {
			return nil, rErr
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: stat db %s: %w", store.ErrStorageIO, resolvedDB, statErr)
	}

	stateDir, err := store.ResolveStateDir()
	if err != nil {
		return nil, err
	}
	if store.PathWithinDir(store.ArmedDir(stateDir), normCwd) {
		return nil, fmt.Errorf("%w: armed registry directory %q must be outside workspace %q", store.ErrInvalidPath, store.ArmedDir(stateDir), normCwd)
	}

	st, err := store.Open(resolvedDB)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	g, err := st.ArmGoal(ctx, stateDir, store.CreateGoalParams{
		Name: strings.TrimSpace(args.Name), Objective: args.Goal, Cwd: normCwd,
		VerifyCmd: args.Verify, VerifyCmds: args.VerifyCmds, Deliverables: args.Deliverables,
		MaxWaves: 1, MaxContinuationsPerWave: maxCont, MaxNoProgress: maxNoProg,
		VerifyTimeoutSec: verifyTimeoutSec, MaskBytes: maskBytes,
	}, convID)
	if errors.Is(err, store.ErrModeMismatch) {
		return nil, fmt.Errorf("conversation already has an active armed goal; call persist_disarm first: %w", err)
	}
	if err != nil {
		return nil, err
	}
	return armResult(g, stateDir, resolvedDB, convID)
}

func validateContract(goal, cmd string, cmds, paths []string) error {
	if strings.TrimSpace(goal) == "" {
		return errors.New("goal is required")
	}
	if cmd == "" && len(cmds) == 0 && len(paths) == 0 {
		return errors.New("at least one verification gate is required (verify, verify_cmds or deliverables)")
	}
	if err := verify.ValidateDeliverables(paths); err != nil {
		return fmt.Errorf("invalid deliverables: %w", err)
	}
	return nil
}

func (s *Server) rearm(ctx context.Context, args armToolArgs) (any, error) {
	stateDir, err := store.ResolveStateDir()
	if err != nil {
		return nil, err
	}
	st, db, err := openExistingValidatedStore(s.effectiveDB(args.DB), args.GoalID, args.Cwd, true, false)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	g, err := st.GetGoal(args.GoalID)
	if err != nil {
		return nil, err
	}
	if args.Cwd != "" && !store.SameWorkspacePath(g.Cwd, args.Cwd) {
		return nil, store.ErrModeMismatch
	}
	g, err = st.RearmGoal(ctx, stateDir, g.ID, args.ConversationID, store.ResumeOverrides{VerifyTimeoutSec: int(args.VerifyTimeout.val / time.Second)})
	if err != nil {
		return nil, err
	}
	return armResult(g, stateDir, db, args.ConversationID)
}

func armResult(row *store.Goal, stateDir, db, convID string) (any, error) {
	path, err := store.ArmedSessionPath(stateDir, convID)
	if err != nil {
		return nil, err
	}
	g := SafeGoal(row)
	return map[string]any{
		"goal_id": g.ID, "conversation_id": safety.SanitizeText(convID), "mode": g.ExecutionMode,
		"status": g.Status, "wave": g.CurrentWave, "run_gen": g.RunGen, "cwd": g.Cwd,
		"db_path": safety.SanitizeText(db), "armed_path": safety.SanitizeText(path),
		"max_continuations": g.MaxContinuationsPerWave, "max_no_progress": g.MaxNoProgress,
		"verify_timeout_sec": g.VerifyTimeoutSec, "mask_bytes": g.MaskBytes,
	}, nil
}

func (s *Server) toolDisarm(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	var args struct {
		ConversationID string `json:"conversation_id"`
		GoalID         string `json:"goal_id"`
		Pause          bool   `json:"pause"`
		DB             string `json:"db"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid persist_disarm arguments: %w", err)
	}
	stateDir, err := store.ResolveStateDir()
	if err != nil {
		return nil, err
	}
	// Discovery is read-only. DisarmGoal reacquires in workspace -> armed ->
	// gate order and checks the binding again under those locks.
	var sess *store.ArmedSession
	switch {
	case args.ConversationID != "":
		sess, err = store.LoadArmedSession(stateDir, args.ConversationID)
	case args.GoalID != "":
		sess, err = store.FindArmedSessionByGoalID(stateDir, args.GoalID)
	default:
		return nil, errors.New("conversation_id or goal_id is required")
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, store.ErrModeMismatch
	}
	if err != nil {
		return nil, err
	}
	if sess == nil || args.GoalID != "" && sess.GoalID != args.GoalID {
		return nil, store.ErrModeMismatch
	}
	if explicit := s.effectiveDB(args.DB); explicit != "" {
		db, err := store.ResolveDBPath(explicit)
		if err != nil {
			return nil, err
		}
		if !store.SameWorkspacePath(db, sess.DBPath) {
			return nil, fmt.Errorf("%w: db override conflicts with armed session ledger", store.ErrInvalidPath)
		}
	}
	st, db, err := openExistingValidatedStore(sess.DBPath, sess.GoalID, "", true, false)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	g, err := st.GetGoal(sess.GoalID)
	if err != nil {
		return nil, err
	}
	if err := st.ValidateArmedBinding(g, sess); err != nil {
		return nil, err
	}
	target := store.StatusCanceled
	if args.Pause {
		target = store.StatusPaused
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	g, err = disarm(ctx, st, stateDir, g, sess.ConversationID, target)
	if err != nil {
		return nil, err
	}
	result := stopResult(g, db, false)
	result["conversation_id"] = safety.SanitizeText(sess.ConversationID)
	result["mode"], result["disarmed"] = store.ModeInSession, true
	return result, nil
}

func disarm(ctx context.Context, st *store.Store, stateDir string, g *store.Goal, convID, target string) (*store.Goal, error) {
	paused, err := st.DisarmGoal(ctx, stateDir, g.ID, convID)
	if err != nil || target == store.StatusPaused {
		return paused, err
	}
	// DisarmGoal always pauses. The legacy default is cancellation. Never
	// let this second step cancel a newly rearmed generation.
	changed, err := st.TransitionGoalStatusIf(g.ID, g.RunGen, []string{store.StatusPaused}, store.StatusCanceled)
	if err != nil {
		return nil, err
	}
	if !changed {
		return nil, store.ErrStaleGeneration
	}
	if err := st.LogEvent(g.ID, g.CurrentWave, "goal_canceled", "Canceled after disarm", nil); err != nil {
		return nil, err
	}
	return st.GetGoal(g.ID)
}

type startToolArgs struct {
	VerifyCmds              []string     `json:"verify_cmds"`
	Goal                    string       `json:"goal"`
	Cwd                     string       `json:"cwd"`
	Verify                  string       `json:"verify"`
	Deliverables            []string     `json:"deliverables"`
	Name                    string       `json:"name"`
	Model                   string       `json:"model"`
	Effort                  *string      `json:"effort"`
	MaxWaves                int          `json:"max_waves"`
	MaxContinuationsPerWave int          `json:"max_continuations_per_wave"`
	MaxNoProgress           int          `json:"max_no_progress"`
	VerifyTimeout           flexDuration `json:"verify_timeout"`
	WaveTimeout             flexDuration `json:"wave_timeout"`
	WallBudget              flexDuration `json:"wall_budget"`
	TokenBudget             int64        `json:"token_budget"`
	Yolo                    bool         `json:"yolo"`
	UseNativeGoal           bool         `json:"use_native_goal"`
	DB                      string       `json:"db"`
	AgyBin                  string       `json:"agy_bin"`
}

func (s *Server) toolStart(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	// CRITICAL anti-recursion guardrail: never launch nested persistent goals from inside an active wave!
	if activeGoal := strings.TrimSpace(s.getenv(hooks.EnvGoalID)); activeGoal != "" {
		return nil, errors.New("cannot start a nested agy-persist goal from inside an active agy-persist wave")
	}

	var args startToolArgs
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid persist_start arguments: %w", err)
	}

	if err := validateContract(args.Goal, args.Verify, args.VerifyCmds, args.Deliverables); err != nil {
		return nil, err
	}
	if err := supervisor.ValidateModel(args.Model); err != nil {
		return nil, err
	}
	if args.MaxWaves < 0 {
		return nil, fmt.Errorf("max_waves cannot be negative (%d)", args.MaxWaves)
	}
	if args.MaxContinuationsPerWave < 0 {
		return nil, fmt.Errorf("max_continuations_per_wave cannot be negative (%d)", args.MaxContinuationsPerWave)
	}
	if args.MaxNoProgress < 0 {
		return nil, fmt.Errorf("max_no_progress cannot be negative (%d)", args.MaxNoProgress)
	}
	if args.TokenBudget < 0 {
		return nil, fmt.Errorf("token_budget cannot be negative (%d)", args.TokenBudget)
	}
	if args.VerifyTimeout.set {
		if err := validateWholeSeconds("verify_timeout", args.VerifyTimeout.val); err != nil {
			return nil, err
		}
	}
	if args.WaveTimeout.set {
		if err := validateWholeSeconds("wave_timeout", args.WaveTimeout.val); err != nil {
			return nil, err
		}
	}
	if args.WallBudget.set {
		if err := validateWholeSeconds("wall_budget", args.WallBudget.val); err != nil {
			return nil, err
		}
	}

	cwd := strings.TrimSpace(args.Cwd)
	if cwd == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("resolve cwd: %w", err)
		}
		cwd = wd
	}
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		return nil, fmt.Errorf("resolve cwd: %w", err)
	}
	info, err := os.Stat(absCwd)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("cwd %q is not an accessible directory", absCwd)
	}

	resolvedDB, err := validateStartDBPath(s.effectiveDB(args.DB), absCwd)
	if err != nil {
		return nil, err
	}

	effort := "xhigh"
	if args.Effort != nil {
		effort = strings.TrimSpace(*args.Effort)
	}
	seconds := func(d flexDuration, fallback int) int {
		if d.set {
			return int(d.val / time.Second)
		}
		return fallback
	}
	st, err := store.Open(resolvedDB)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	// BeginAdmission generates our fresh UUIDv4 in the same transaction as
	// the starting row. The command plan never needs to travel in child argv.
	pending, err := st.BeginAdmission(ctx, store.CreateGoalParams{
		Name: strings.TrimSpace(args.Name), Objective: args.Goal, Cwd: absCwd,
		VerifyCmd: args.Verify, VerifyCmds: args.VerifyCmds, Deliverables: args.Deliverables,
		Model: strings.TrimSpace(args.Model), Effort: effort, AgyBin: strings.TrimSpace(args.AgyBin),
		Yolo: args.Yolo, UseNativeGoal: args.UseNativeGoal, MaxWaves: args.MaxWaves,
		MaxContinuationsPerWave: args.MaxContinuationsPerWave, MaxNoProgress: args.MaxNoProgress,
		VerifyTimeoutSec: seconds(args.VerifyTimeout, 120), WaveTimeoutSec: seconds(args.WaveTimeout, 1200),
		WallBudgetSec: seconds(args.WallBudget, 14400), TokenBudget: args.TokenBudget, MaskBytes: 6144, MaxQuotaWaits: 6,
	})
	if err != nil {
		return nil, err
	}
	return s.launchDetached(ctx, st, pending, []string{"run", "--goal-id", pending.ID})
}

func (s *Server) toolStatus(rawArgs json.RawMessage) (any, error) {
	var args struct {
		GoalID      string `json:"goal_id"`
		Cwd         string `json:"cwd"`
		DB          string `json:"db"`
		EventsLimit int    `json:"events_limit"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid persist_status arguments: %w", err)
	}
	eventsLimit := args.EventsLimit
	if eventsLimit <= 0 {
		eventsLimit = 15
	}

	explicitCwd := strings.TrimSpace(args.Cwd)
	st, absDB, err := openExistingValidatedStore(s.effectiveDB(args.DB), strings.TrimSpace(args.GoalID), explicitCwd, false, false)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	goalID := strings.TrimSpace(args.GoalID)
	var g *store.Goal
	if goalID != "" {
		g, err = st.GetGoal(goalID)
	} else if explicitCwd != "" {
		g, err = st.LatestGoalForCwd(explicitCwd)
	} else {
		wd, wdErr := os.Getwd()
		if wdErr == nil && !store.PathWithinDir(absDB, wd) {
			g, err = st.LatestGoalForCwd(wd)
		}
		if g == nil && (wdErr != nil || store.PathWithinDir(absDB, wd) || errors.Is(err, store.ErrNotFound)) {
			g, err = st.LatestGoal()
		}
	}
	if err != nil {
		return nil, err
	}

	h, err := ReadHistory(st, g, eventsLimit)
	if err != nil {
		return nil, err
	}
	goal := SafeGoal(g)
	return statusResult(absDB, goal, h), nil
}

func statusResult(absDB string, g SafeGoalDTO, h History) map[string]any {
	result := map[string]any{
		"db_path": safety.SanitizeText(absDB),
		"goal":    g, "waves": h.Waves, "events": h.Events, "receipts": h.Receipts,
		"telemetry": map[string]any{
			"status":                g.Status,
			"current_wave":          g.CurrentWave,
			"max_waves":             g.MaxWaves,
			"wall_seconds":          g.WallSeconds,
			"input_tokens":          g.InputTokens,
			"cache_read_tokens":     g.CacheReadTokens,
			"cache_hit_pct":         g.CacheHitPct,
			"output_tokens":         g.OutputTokens,
			"thinking_tokens":       g.ThinkingTokens,
			"total_tokens":          g.TotalTokens,
			"effective_tokens":      g.EffectiveTokens,
			"masked_tool_outputs":   g.MaskedToolOutputs,
			"masked_bytes_saved":    g.MaskedBytesSaved,
			"false_done_intercepts": g.FalseDoneIntercepts,
			"quota_waits":           g.QuotaWaits,
			"no_progress_streak":    g.NoProgressStreak,
			"last_verify_status":    g.LastVerifyStatus,
			"last_verify_exit_code": g.LastVerifyExitCode,
			"last_verify_summary":   g.LastVerifySummary,
			"last_error_tail":       g.LastErrorTail,
		},
	}
	if g.ExecutionMode == store.ModeInSession && g.Status == store.StatusActive {
		result["reassert_hint"] = fmt.Sprintf("DATA_ONLY contract_digest=%s; verify deliverables: %q", g.ContractDigest, g.Deliverables)
	}
	return result
}

func (s *Server) toolList(rawArgs json.RawMessage) (any, error) {
	var args struct {
		Limit int    `json:"limit"`
		DB    string `json:"db"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid persist_list arguments: %w", err)
	}
	limit := args.Limit
	if limit <= 0 {
		limit = 20
	}

	resolvedDB, err := store.ResolveDBPath(s.effectiveDB(args.DB))
	if err != nil {
		return nil, err
	}
	if resolvedDB == ":memory:" || strings.HasPrefix(resolvedDB, "file::memory:") {
		return nil, fmt.Errorf("%w: in-memory db is not permitted", store.ErrInvalidPath)
	}
	if _, statErr := os.Lstat(resolvedDB); errors.Is(statErr, os.ErrNotExist) {
		return map[string]any{
			"db_path": safety.SanitizeText(resolvedDB),
			"goals":   []SafeGoalDTO{},
			"count":   0,
		}, nil
	}

	st, absDB, err := openExistingValidatedStore(resolvedDB, "", "", false, false)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	goals, err := st.ListGoals(limit)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"db_path": safety.SanitizeText(absDB),
		"goals":   SafeGoals(goals),
		"count":   len(goals),
	}, nil
}

func (s *Server) toolResume(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	// CRITICAL anti-recursion guardrail: never resume persistent goals from inside an active wave!
	if activeGoal := strings.TrimSpace(s.getenv(hooks.EnvGoalID)); activeGoal != "" {
		return nil, errors.New("cannot resume an agy-persist goal from inside an active agy-persist wave")
	}

	var args struct {
		GoalID        string       `json:"goal_id"`
		ReconcileMode string       `json:"reconcile_mode"`
		MaxWaves      int          `json:"max_waves"`
		WallBudget    flexDuration `json:"wall_budget"`
		TokenBudget   int64        `json:"token_budget"`
		Yolo          *bool        `json:"yolo"`
		DB            string       `json:"db"`
		AgyBin        string       `json:"agy_bin"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid persist_resume arguments: %w", err)
	}
	goalID := strings.TrimSpace(args.GoalID)
	if goalID == "" {
		return nil, errors.New("goal_id is required")
	}
	if strings.HasPrefix(goalID, "-") {
		return nil, fmt.Errorf("invalid goal_id %q", goalID)
	}
	if args.MaxWaves < 0 {
		return nil, fmt.Errorf("max_waves cannot be negative (%d)", args.MaxWaves)
	}
	if args.TokenBudget < 0 {
		return nil, fmt.Errorf("token_budget cannot be negative (%d)", args.TokenBudget)
	}
	if args.WallBudget.set {
		if err := validateWholeSeconds("wall_budget", args.WallBudget.val); err != nil {
			return nil, err
		}
	}

	if args.ReconcileMode != "" && args.ReconcileMode != store.ModeSupervised {
		return nil, store.ErrModeMismatch
	}
	st, _, err := openExistingValidatedStore(s.effectiveDB(args.DB), goalID, "", true, true)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	g, err := st.GetGoal(goalID)
	if err != nil {
		return nil, err
	}
	pending, err := BeginResume(ctx, st, g, args.ReconcileMode, store.ResumeOverrides{Yolo: args.Yolo})
	if err != nil {
		return nil, err
	}
	cliArgs := []string{"resume", goalID}
	if args.MaxWaves > 0 {
		cliArgs = append(cliArgs, "--max-waves", strconv.Itoa(args.MaxWaves))
	}
	if args.WallBudget.set {
		cliArgs = append(cliArgs, "--wall-budget", args.WallBudget.val.String())
	}
	if args.TokenBudget > 0 {
		cliArgs = append(cliArgs, "--token-budget", strconv.FormatInt(args.TokenBudget, 10))
	}
	if args.Yolo != nil {
		if *args.Yolo {
			cliArgs = append(cliArgs, "--yolo=true")
		} else {
			cliArgs = append(cliArgs, "--yolo=false")
		}
	}
	if strings.TrimSpace(args.AgyBin) != "" {
		cliArgs = append(cliArgs, "--agy-bin", strings.TrimSpace(args.AgyBin))
	}

	return s.launchDetached(ctx, st, pending, cliArgs)
}

// BeginResume is shared by the interactive CLI and the MCP parent. Recovery
// belongs to the old generation, under the workspace lock, before its intent
// is replaced. Only promotion applies run overrides or permission consent.
func BeginResume(ctx context.Context, st *store.Store, before *store.Goal, reconcile string, opts store.ResumeOverrides) (*store.Goal, error) {
	if before.ArmedBindingID != "" || (before.ExecutionMode != store.ModeSupervised &&
		!(before.ExecutionMode == store.ModeUnknown && reconcile == store.ModeSupervised)) {
		return nil, fmt.Errorf("%w: unknown mode requires explicit reconcile-mode=supervised; use persist_arm for paused chats", store.ErrModeMismatch)
	}
	if before.Yolo && !before.YoloExplicit && opts.Yolo == nil {
		return nil, errors.New("explicit --yolo or --yolo=false consent required")
	}
	if err := supervisor.ValidateModel(before.Model); err != nil {
		return nil, err
	}
	if err := before.GatePlan().Validate(); err != nil {
		return nil, err
	}
	if before.Status == store.StatusComplete || before.Status == store.StatusCanceled {
		return nil, fmt.Errorf("cannot resume terminal goal: %w", store.ErrAdmissionLost)
	}
	if before.Status == store.StatusStarting {
		// Do not contend with another child's workspace acquisition while
		// its still-live intent is already visible in this ledger.
		if err := st.ExpireAdmissions(ctx, time.Now()); err != nil {
			return nil, err
		}
		return nil, store.ErrAdmissionLost
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stateDir, err := store.ResolveStateDir()
	if err != nil {
		return nil, err
	}
	lock, err := store.AcquireWorkspaceLock(before.Cwd)
	if err != nil {
		if errors.Is(err, store.ErrWorkspaceLocked) {
			return nil, errors.Join(store.ErrAdmissionLost, err)
		}
		return nil, err
	}
	defer lock.Release()
	gate, err := store.AcquireVerifyGateLockContext(ctx, stateDir, before.ID)
	if err != nil {
		return nil, err
	}
	defer gate.Release()
	g, err := st.GetGoal(before.ID)
	if err != nil {
		return nil, err
	}
	if g.RunGen != before.RunGen || g.Status != before.Status || g.AdmissionIntentID != before.AdmissionIntentID ||
		g.ExecutionMode != before.ExecutionMode || g.ArmedBindingID != "" || g.Cwd != before.Cwd {
		return nil, store.ErrAdmissionLost
	}
	if (g.Status == store.StatusActive || g.Status == store.StatusUsageLimited) && !store.IsProcessConfirmedDead(g.SupervisorPID, g.SupervisorStartTicks) {
		return nil, store.ErrWorkspaceLocked
	}
	if g.Status == store.StatusActive && g.AdmissionIntentID != "" && g.SupervisorPID == 0 {
		return nil, store.ErrWorkspaceLocked
	}
	if g.ExecutionMode == store.ModeUnknown {
		if err := st.ReconcileMode(g.ID, store.ModeSupervised); err != nil {
			return nil, err
		}
	}
	if g.ActiveLeaseStartedAt != "" || g.CurrentWave > 0 {
		if err := recoverGeneration(ctx, st, g); err != nil {
			return nil, err
		}
	}
	// A cleanly exhausted quota wait has no PID. While holding the workspace
	// lock, distinguish this state from a promoted but unattached supervisor.
	if g.Status == store.StatusUsageLimited && g.SupervisorPID == 0 && g.AdmissionIntentID != "" {
		changed, err := st.TransitionGoalStatusIf(g.ID, g.RunGen, []string{store.StatusUsageLimited}, store.StatusPaused)
		if err != nil {
			return nil, err
		}
		if !changed {
			return nil, store.ErrAdmissionLost
		}
	}
	return st.BeginResumeAdmission(ctx, g.ID, before.RunGen, opts)
}

func recoverGeneration(ctx context.Context, st *store.Store, g *store.Goal) error {
	waves, err := st.ListWaves(g.ID)
	if err != nil {
		return fmt.Errorf("list waves for recovery: %w", err)
	}
	if g.Status == store.StatusActive {
		snaps, err := st.RevokeAndSnapshotVerifiers(ctx, g.ID, g.RunGen, "", "", "supervisor recovery")
		if err != nil {
			return err
		}
		if err := st.TerminateVerifiers(ctx, snaps); err != nil {
			return err
		}
	}
	bootID, bootErr := store.CurrentBootID()
	if err := st.ReconcileWallLease(g.ID, time.Now().UTC(), bootID); err != nil {
		return err
	}
	if _, err := st.RecoverOrphanedWaves(g.ID); err != nil {
		return err
	}
	for _, w := range waves {
		if w.RunGen <= 0 || (w.Status != store.WaveActive && !(g.ActiveLeaseStartedAt != "" && w.RunGen == g.RunGen && w.WaveNum == g.CurrentWave)) {
			continue
		}
		r := store.WaveReceipt{GoalID: g.ID, RunGen: w.RunGen, WaveNum: w.WaveNum,
			RequestedModel: safety.SanitizeText(g.Model), RequestedEffort: safety.SanitizeText(g.Effort),
			CLIVersion: "unknown", TransportCapability: "stream-json", ExecutionOutcome: "missing_terminal",
			ArtifactVerdict: "not_run", ResetReason: "interrupted", UsageEvidence: "missing", BudgetEffectiveTokens: w.EffectiveTokens}
		// A prior immutable receipt wins. Otherwise preserve every durable
		// counter without claiming a missing observation was a measured zero.
		observed := func(n int64) *int64 {
			if n == 0 {
				return nil
			}
			r.UsageEvidence = "partial"
			return &n
		}
		r.InputTokens, r.CacheReadTokens = observed(w.InputTokens), observed(w.CacheReadTokens)
		r.OutputTokens, r.ThinkingTokens, r.TotalTokens = observed(w.OutputTokens), observed(w.ThinkingTokens), observed(w.TotalTokens)
		if w.VerifyPassed {
			r.ExecutionOutcome, r.ArtifactVerdict = "success", "pass"
		} else if w.Status == store.WaveUsageLimited {
			r.ExecutionOutcome = "quota_limited"
		}
		if err := st.RecordWaveReceipt(r); err != nil {
			return err
		}
	}
	current, err := st.GetGoal(g.ID)
	if err != nil {
		return err
	}
	if g.ActiveLeaseStartedAt != "" && current.Status == store.StatusBudgetLimited {
		return store.ErrWallBudgetExceeded
	}
	if current.Status != g.Status || current.RunGen != g.RunGen {
		return store.ErrAdmissionLost
	}
	return bootErr
}

func (s *Server) launchDetached(ctx context.Context, st *store.Store, pending *store.Goal, args []string) (result any, err error) {
	defer func() {
		if err != nil {
			cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err = errors.Join(err, st.FailAdmission(cleanup, pending.ID, pending.AdmissionIntentID))
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	exe, err := s.resolveSelfExecutable()
	if err != nil {
		return nil, err
	}
	runsDir, err := resolveRunsDir(st.DBPath(), pending.Cwd)
	if err != nil {
		return nil, err
	}
	logPath := filepath.Join(runsDir, sanitizeLogComponent(pending.ID)+".log")
	logFile, err := openPrivateAppendLog(logPath)
	if err != nil {
		return nil, fmt.Errorf("open run log: %w", err)
	}
	cliArgs := append([]string{}, s.SelfPrefixArgs...)
	cliArgs = append(cliArgs, args...)
	cliArgs = append(cliArgs, "--db", st.DBPath(), "--intent-id", pending.AdmissionIntentID,
		"--expected-prev-gen", strconv.FormatInt(pending.RunGen, 10))
	cmd := exec.Command(exe, cliArgs...)
	cmd.Stdout, cmd.Stderr, cmd.Env = logFile, logFile, cleanDetachedEnv()
	configureDetached(cmd)
	err = cmd.Start()
	_ = logFile.Close()
	if err != nil {
		return nil, fmt.Errorf("launch detached supervisor: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	status, err := awaitAdmission(ctx, st, pending, exited, 2*time.Second)
	if err != nil {
		return nil, err
	}
	g := SafeGoal(pending)
	out := map[string]any{"goal_id": g.ID, "status": status, "intent_id": g.AdmissionIntentID,
		"pid": cmd.Process.Pid, "log_path": safety.SanitizeText(logPath), "db_path": safety.SanitizeText(st.DBPath()), "cwd": g.Cwd}
	if args[0] == "run" {
		out["yolo"] = g.Yolo
	}
	return out, nil
}

// Always read again after Wait: a child can both promote and finish between
// two polls. No status, including a successful terminal one, proves ownership.
func awaitAdmission(ctx context.Context, st *store.Store, pending *store.Goal, exited <-chan error, timeout time.Duration) (string, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	var done, timedOut bool
	var waitErr error
	for {
		g, err := st.GetGoal(pending.ID)
		if err == nil && pending.AdmissionIntentID != "" && g.AdmissionIntentID == pending.AdmissionIntentID && g.RunGen > pending.RunGen {
			switch g.Status {
			case store.StatusActive, store.StatusComplete, store.StatusBlocked, store.StatusFailed, store.StatusBudgetLimited, store.StatusUsageLimited, store.StatusPaused, store.StatusCanceled:
				return g.Status, nil
			}
		}
		if done || (err == nil && g.RunGen > pending.RunGen && g.AdmissionIntentID != pending.AdmissionIntentID) {
			return "", errors.Join(store.ErrAdmissionLost, waitErr, err)
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("read admission: %w", err)
		}
		if timedOut {
			select {
			case waitErr = <-exited:
				done = true
				continue
			default:
				return "starting_timeout", nil
			}
		}
		select {
		case waitErr = <-exited:
			done = true
		case <-ctx.Done():
			return "", ctx.Err()
		case <-timer.C:
			timedOut = true
		case <-tick.C:
		}
	}
}

// StopGoal is the common CLI/MCP revoker. A supervised process owns its
// workspace lock throughout the run, so a revoker takes only the gate lock.
func StopGoal(ctx context.Context, st *store.Store, id, target string) (*store.Goal, bool, error) {
	if target != store.StatusPaused && target != store.StatusCanceled {
		return nil, false, store.ErrGoalNotActive
	}
	g, err := st.GetGoal(id)
	if err != nil {
		return nil, false, err
	}
	stateDir, err := store.ResolveStateDir()
	if err != nil {
		return nil, false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if g.ExecutionMode == store.ModeInSession {
		w, err := st.GetWave(id, g.CurrentWave)
		if err != nil {
			return nil, false, err
		}
		stopped, err := disarm(ctx, st, stateDir, g, w.ConversationID, target)
		return stopped, false, err
	}
	if g.ExecutionMode != store.ModeSupervised || g.ArmedBindingID != "" {
		return nil, false, store.ErrModeMismatch
	}
	gate, err := store.AcquireVerifyGateLockContext(ctx, stateDir, id)
	if err != nil {
		return nil, false, err
	}
	defer gate.Release()
	if g.Status == store.StatusActive {
		snaps, err := st.RevokeAndSnapshotVerifiers(ctx, id, g.RunGen, "", target, "operator requested "+target)
		if err != nil {
			return nil, false, err
		}
		if err := st.TerminateVerifiers(ctx, snaps); err != nil {
			return nil, false, err
		}
	} else {
		allowed := []string{store.StatusUsageLimited}
		if target == store.StatusCanceled {
			allowed = append(allowed, store.StatusPaused, store.StatusBlocked, store.StatusFailed, store.StatusBudgetLimited)
		}
		changed, err := st.TransitionGoalStatusIf(id, g.RunGen, allowed, target)
		if err != nil {
			return nil, false, err
		}
		if !changed {
			return nil, false, store.ErrGoalNotActive
		}
		if err := st.LogEvent(id, g.CurrentWave, "goal_"+target, "operator requested "+target, nil); err != nil {
			return nil, false, err
		}
	}
	// The committed disposition prevents new launches. Read only this
	// generation's process identities, never a PID from a newer owner.
	current, err := st.GetGoal(id)
	if err != nil {
		return nil, false, err
	}
	if current.RunGen != g.RunGen || current.Status != target || current.ExecutionMode != store.ModeSupervised || current.ArmedBindingID != "" {
		return nil, false, store.ErrStaleGeneration
	}
	snap := store.ProcessSnapshot{SupervisorPID: current.SupervisorPID, SupervisorPGID: current.SupervisorPGID, SupervisorStartTicks: current.SupervisorStartTicks}
	if current.CurrentWave > 0 {
		w, err := st.GetWave(id, current.CurrentWave)
		if err != nil {
			return nil, false, err
		}
		if w.RunGen == current.RunGen && w.Status == store.WaveActive {
			snap.ChildPID, snap.ChildPGID, snap.ChildStartTicks = w.ChildPID, w.ChildPGID, w.ChildStartTicks
		}
	}
	return current, store.SignalGoalProcesses(snap), nil
}

func (s *Server) toolStop(ctx context.Context, rawArgs json.RawMessage, target string) (any, error) {
	var args struct {
		GoalID string `json:"goal_id"`
		DB     string `json:"db"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid stop arguments: %w", err)
	}
	goalID := strings.TrimSpace(args.GoalID)
	if goalID == "" {
		return nil, errors.New("goal_id is required")
	}
	if strings.HasPrefix(goalID, "-") {
		return nil, fmt.Errorf("invalid goal_id %q", goalID)
	}

	st, absDB, err := openExistingValidatedStore(s.effectiveDB(args.DB), goalID, "", true, false)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	g, signaled, err := StopGoal(ctx, st, goalID, target)
	if err != nil {
		return nil, err
	}
	return stopResult(g, absDB, signaled), nil
}

func stopResult(row *store.Goal, db string, signaled bool) map[string]any {
	g := SafeGoal(row)
	return map[string]any{"goal_id": g.ID, "status": g.Status, "signaled_processes": signaled, "db_path": safety.SanitizeText(db), "goal": g}
}
