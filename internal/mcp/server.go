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
		version = "0.2.0"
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
	_, _ = fmt.Fprintf(s.Logger, "[agy-persist mcp] "+format+"\n", args...)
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

func (s *Server) handleSingleRaw(ctx context.Context, raw []byte) (rpcResponse, bool) {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
		}, true
	}

	isNotification := !hasRPCID(req.ID)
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
			ver = "0.2.0"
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
				"instructions": "Use persist_start to launch detached multi-wave persistent Antigravity goals with mechanical verification gates, persist_status/persist_list to inspect live telemetry, persist_resume to recover paused/blocked/crashed goals, and persist_pause/persist_cancel to stop active runs. Never call persist_start or persist_resume inside an active agy-persist wave.",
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
				"tools": toolDefinitions(),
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
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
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
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}, true
	}
}

func toolDefinitions() []toolDefinition {
	return []toolDefinition{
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
}

func (s *Server) dispatchTool(ctx context.Context, name string, rawArgs json.RawMessage) (callToolResult, *rpcError) {
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		rawArgs = json.RawMessage("{}")
	}
	var payload any
	var err error

	switch name {
	case "persist_start":
		payload, err = s.toolStart(ctx, rawArgs)
	case "persist_status":
		payload, err = s.toolStatus(rawArgs)
	case "persist_list":
		payload, err = s.toolList(rawArgs)
	case "persist_resume":
		payload, err = s.toolResume(ctx, rawArgs)
	case "persist_pause":
		payload, err = s.toolPause(rawArgs)
	case "persist_cancel":
		payload, err = s.toolCancel(rawArgs)
	default:
		return callToolResult{}, &rpcError{
			Code:    -32602,
			Message: fmt.Sprintf("unknown tool: %s", name),
		}
	}

	if err != nil {
		errPayload, _ := json.MarshalIndent(map[string]any{
			"error": err.Error(),
		}, "", "  ")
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
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil
		}
		if secs, nErr := strconv.ParseInt(s, 10, 64); nErr == nil {
			d.set = true
			d.val = time.Duration(secs) * time.Second
			return nil
		}
		parsed, pErr := time.ParseDuration(s)
		if pErr != nil {
			return fmt.Errorf("invalid duration %q: %w", s, pErr)
		}
		d.set = true
		d.val = parsed
		return nil
	}
	var secs int64
	if err := json.Unmarshal(data, &secs); err == nil {
		d.set = true
		d.val = time.Duration(secs) * time.Second
		return nil
	}
	return fmt.Errorf("invalid duration value %s", trimmed)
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

func openExistingValidatedStore(dbPath, goalID, explicitCwd string, forWrite bool) (*store.Store, string, error) {
	resolvedDB, err := store.ResolveDBPath(dbPath)
	if err != nil {
		return nil, "", err
	}
	absDB, err := store.ValidateDBPath(resolvedDB, true)
	if err != nil {
		return nil, "", err
	}
	if err := store.ValidateDBOutsideWorkingDir(absDB); err != nil {
		return nil, "", err
	}
	if strings.TrimSpace(explicitCwd) != "" && store.PathWithinDir(absDB, explicitCwd) {
		return nil, "", fmt.Errorf("%w: ledger path %q must be outside workspace %q", store.ErrInvalidPath, absDB, explicitCwd)
	}
	if err := store.InspectExistingDBWorkspacesReadOnly(absDB, goalID); err != nil {
		return nil, "", err
	}
	if forWrite {
		st, err := store.Open(absDB)
		return st, absDB, err
	}
	st, err := store.OpenExisting(absDB)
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

func readFileTail(path string, maxBytes int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(b) > maxBytes {
		b = b[len(b)-maxBytes:]
	}
	return strings.TrimSpace(string(b))
}

type startToolArgs struct {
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

	if strings.TrimSpace(args.Goal) == "" {
		return nil, errors.New("goal is required")
	}
	if strings.TrimSpace(args.Verify) == "" && len(args.Deliverables) == 0 {
		return nil, errors.New("at least one verification gate is required (verify or deliverables)")
	}
	if err := verify.ValidateDeliverables(args.Deliverables); err != nil {
		return nil, fmt.Errorf("invalid deliverables: %w", err)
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

	exe, err := s.resolveSelfExecutable()
	if err != nil {
		return nil, err
	}

	goalID, err := store.GenerateGoalID()
	if err != nil {
		return nil, err
	}

	runsDir, err := resolveRunsDir(resolvedDB, absCwd)
	if err != nil {
		return nil, err
	}
	logPath := filepath.Join(runsDir, sanitizeLogComponent(goalID)+".log")
	logFile, err := openPrivateAppendLog(logPath)
	if err != nil {
		return nil, fmt.Errorf("open run log %s: %w", logPath, err)
	}

	cliArgs := append([]string{}, s.SelfPrefixArgs...)
	cliArgs = append(cliArgs,
		"run",
		"--goal-id", goalID,
		"--goal", args.Goal,
		"--cwd", absCwd,
		"--db", resolvedDB,
	)
	if strings.TrimSpace(args.Verify) != "" {
		cliArgs = append(cliArgs, "--verify", args.Verify)
	}
	for _, d := range args.Deliverables {
		cliArgs = append(cliArgs, "--deliverable", d)
	}
	if strings.TrimSpace(args.Name) != "" {
		cliArgs = append(cliArgs, "--name", strings.TrimSpace(args.Name))
	}
	if strings.TrimSpace(args.Model) != "" {
		cliArgs = append(cliArgs, "--model", strings.TrimSpace(args.Model))
	}
	if args.Effort != nil {
		cliArgs = append(cliArgs, "--effort", strings.TrimSpace(*args.Effort))
	}
	if args.MaxWaves > 0 {
		cliArgs = append(cliArgs, "--max-waves", strconv.Itoa(args.MaxWaves))
	}
	if args.MaxContinuationsPerWave > 0 {
		cliArgs = append(cliArgs, "--max-continuations-per-wave", strconv.Itoa(args.MaxContinuationsPerWave))
	}
	if args.MaxNoProgress > 0 {
		cliArgs = append(cliArgs, "--max-no-progress", strconv.Itoa(args.MaxNoProgress))
	}
	if args.VerifyTimeout.set {
		cliArgs = append(cliArgs, "--verify-timeout", args.VerifyTimeout.val.String())
	}
	if args.WaveTimeout.set {
		cliArgs = append(cliArgs, "--wave-timeout", args.WaveTimeout.val.String())
	}
	if args.WallBudget.set {
		cliArgs = append(cliArgs, "--wall-budget", args.WallBudget.val.String())
	}
	if args.TokenBudget > 0 {
		cliArgs = append(cliArgs, "--token-budget", strconv.FormatInt(args.TokenBudget, 10))
	}
	if args.Yolo {
		cliArgs = append(cliArgs, "--yolo")
	}
	if args.UseNativeGoal {
		cliArgs = append(cliArgs, "--use-native-goal")
	}
	if strings.TrimSpace(args.AgyBin) != "" {
		cliArgs = append(cliArgs, "--agy-bin", strings.TrimSpace(args.AgyBin))
	}

	cmd := exec.Command(exe, cliArgs...)
	cmd.Stdin = nil
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Env = cleanDetachedEnv()
	configureDetached(cmd)

	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return nil, fmt.Errorf("launch detached supervisor: %w", err)
	}
	_ = logFile.Close()

	pid := cmd.Process.Pid
	exitCh := make(chan error, 1)
	go func() {
		exitCh <- cmd.Wait()
	}()

	// Poll briefly so the goal row is persisted in SQLite before returning (eliminating immediate
	// persist_status races) and early startup failures (e.g. locked workspace) surface immediately.
	status := store.StatusActive
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			break
		}
		if g, ok := tryLookupGoal(resolvedDB, goalID); ok {
			status = g.Status
			break
		}
		select {
		case waitErr := <-exitCh:
			if g, ok := tryLookupGoal(resolvedDB, goalID); ok {
				status = g.Status
				return map[string]any{
					"goal_id":  goalID,
					"status":   status,
					"pid":      pid,
					"log_path": logPath,
					"db_path":  resolvedDB,
					"cwd":      absCwd,
					"yolo":     args.Yolo,
				}, nil
			}
			tail := readFileTail(logPath, 1024)
			if tail != "" {
				return nil, fmt.Errorf("detached supervisor exited before goal creation (%v): %s", waitErr, tail)
			}
			return nil, fmt.Errorf("detached supervisor exited before goal creation: %v", waitErr)
		case <-time.After(20 * time.Millisecond):
		}
	}

	return map[string]any{
		"goal_id":  goalID,
		"status":   status,
		"pid":      pid,
		"log_path": logPath,
		"db_path":  resolvedDB,
		"cwd":      absCwd,
		"yolo":     args.Yolo,
	}, nil
}

func tryLookupGoal(resolvedDB, goalID string) (*store.Goal, bool) {
	if _, err := os.Lstat(resolvedDB); err != nil {
		return nil, false
	}
	st, err := store.OpenExisting(resolvedDB)
	if err != nil {
		return nil, false
	}
	defer st.Close()
	g, err := st.GetGoal(goalID)
	if err != nil {
		return nil, false
	}
	return g, true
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

	st, absDB, err := openExistingValidatedStore(s.effectiveDB(args.DB), strings.TrimSpace(args.GoalID), strings.TrimSpace(args.Cwd), false)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	goalID := strings.TrimSpace(args.GoalID)
	var g *store.Goal
	if goalID != "" {
		g, err = st.GetGoal(goalID)
	} else if strings.TrimSpace(args.Cwd) != "" {
		g, err = st.LatestGoalForCwd(strings.TrimSpace(args.Cwd))
	} else {
		wd, wdErr := os.Getwd()
		if wdErr == nil {
			g, err = st.LatestGoalForCwd(wd)
		}
		if g == nil && (wdErr != nil || errors.Is(err, store.ErrNotFound)) {
			g, err = st.LatestGoal()
		}
	}
	if err != nil {
		return nil, err
	}

	waves, _ := st.ListWaves(g.ID)
	events, _ := st.ListEvents(g.ID, eventsLimit)
	if waves == nil {
		waves = []*store.Wave{}
	}
	if events == nil {
		events = []*store.Event{}
	}

	return map[string]any{
		"db_path": absDB,
		"goal":    g,
		"waves":   waves,
		"events":  events,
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
	}, nil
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
	if err := store.ValidateDBOutsideWorkingDir(resolvedDB); err != nil {
		return nil, err
	}
	if _, statErr := os.Lstat(resolvedDB); errors.Is(statErr, os.ErrNotExist) {
		return map[string]any{
			"db_path": resolvedDB,
			"goals":   []*store.Goal{},
			"count":   0,
		}, nil
	}

	st, absDB, err := openExistingValidatedStore(resolvedDB, "", "", false)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	goals, err := st.ListGoals(limit)
	if err != nil {
		return nil, err
	}
	if goals == nil {
		goals = []*store.Goal{}
	}
	return map[string]any{
		"db_path": absDB,
		"goals":   goals,
		"count":   len(goals),
	}, nil
}

func (s *Server) toolResume(ctx context.Context, rawArgs json.RawMessage) (any, error) {
	_ = ctx
	// CRITICAL anti-recursion guardrail: never resume persistent goals from inside an active wave!
	if activeGoal := strings.TrimSpace(s.getenv(hooks.EnvGoalID)); activeGoal != "" {
		return nil, errors.New("cannot resume an agy-persist goal from inside an active agy-persist wave")
	}

	var args struct {
		GoalID      string       `json:"goal_id"`
		MaxWaves    int          `json:"max_waves"`
		WallBudget  flexDuration `json:"wall_budget"`
		TokenBudget int64        `json:"token_budget"`
		Yolo        *bool        `json:"yolo"`
		DB          string       `json:"db"`
		AgyBin      string       `json:"agy_bin"`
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

	st, absDB, err := openExistingValidatedStore(s.effectiveDB(args.DB), goalID, "", false)
	if err != nil {
		return nil, err
	}
	g, gErr := st.GetGoal(goalID)
	_ = st.Close()
	if gErr != nil {
		return nil, gErr
	}
	if g.Status == store.StatusComplete || g.Status == store.StatusCanceled {
		return nil, fmt.Errorf("cannot resume goal %s in terminal status %q", goalID, g.Status)
	}
	if g.Yolo && !g.YoloExplicit && args.Yolo == nil {
		return nil, fmt.Errorf("goal %s has legacy yolo=true without explicit consent; set yolo=true or yolo=false explicitly", goalID)
	}

	exe, err := s.resolveSelfExecutable()
	if err != nil {
		return nil, err
	}

	runsDir, err := resolveRunsDir(absDB, g.Cwd)
	if err != nil {
		return nil, err
	}
	logPath := filepath.Join(runsDir, sanitizeLogComponent(goalID)+".log")
	logFile, err := openPrivateAppendLog(logPath)
	if err != nil {
		return nil, fmt.Errorf("open run log %s: %w", logPath, err)
	}

	cliArgs := append([]string{}, s.SelfPrefixArgs...)
	cliArgs = append(cliArgs, "resume", goalID, "--db", absDB)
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

	cmd := exec.Command(exe, cliArgs...)
	cmd.Stdin = nil
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Env = cleanDetachedEnv()
	configureDetached(cmd)

	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return nil, fmt.Errorf("launch detached resume supervisor: %w", err)
	}
	_ = logFile.Close()

	pid := cmd.Process.Pid
	exitCh := make(chan error, 1)
	go func() {
		exitCh <- cmd.Wait()
	}()

	// Catch immediate startup failures (e.g. locked workspace) briefly without delaying normal resumes.
	select {
	case waitErr := <-exitCh:
		if waitErr != nil {
			tail := readFileTail(logPath, 1024)
			if tail != "" {
				return nil, fmt.Errorf("detached resume supervisor exited immediately (%v): %s", waitErr, tail)
			}
			return nil, fmt.Errorf("detached resume supervisor exited immediately: %v", waitErr)
		}
	case <-time.After(150 * time.Millisecond):
	}

	return map[string]any{
		"goal_id":  goalID,
		"status":   "resuming",
		"pid":      pid,
		"log_path": logPath,
		"db_path":  absDB,
	}, nil
}

func (s *Server) toolPause(rawArgs json.RawMessage) (any, error) {
	var args struct {
		GoalID string `json:"goal_id"`
		DB     string `json:"db"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid persist_pause arguments: %w", err)
	}
	goalID := strings.TrimSpace(args.GoalID)
	if goalID == "" {
		return nil, errors.New("goal_id is required")
	}
	if strings.HasPrefix(goalID, "-") {
		return nil, fmt.Errorf("invalid goal_id %q", goalID)
	}

	st, absDB, err := openExistingValidatedStore(s.effectiveDB(args.DB), goalID, "", true)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	g, snap, err := st.PauseGoalWithProcesses(goalID)
	if err != nil {
		return nil, err
	}
	signaled := store.SignalGoalProcesses(snap)
	return map[string]any{
		"goal_id":            g.ID,
		"status":             g.Status,
		"signaled_processes": signaled,
		"db_path":            absDB,
		"goal":               g,
	}, nil
}

func (s *Server) toolCancel(rawArgs json.RawMessage) (any, error) {
	var args struct {
		GoalID string `json:"goal_id"`
		DB     string `json:"db"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, fmt.Errorf("invalid persist_cancel arguments: %w", err)
	}
	goalID := strings.TrimSpace(args.GoalID)
	if goalID == "" {
		return nil, errors.New("goal_id is required")
	}
	if strings.HasPrefix(goalID, "-") {
		return nil, fmt.Errorf("invalid goal_id %q", goalID)
	}

	st, absDB, err := openExistingValidatedStore(s.effectiveDB(args.DB), goalID, "", true)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	g, snap, err := st.CancelGoalWithProcesses(goalID)
	if err != nil {
		return nil, err
	}
	signaled := store.SignalGoalProcesses(snap)
	return map[string]any{
		"goal_id":            g.ID,
		"status":             g.Status,
		"signaled_processes": signaled,
		"db_path":            absDB,
		"goal":               g,
	}, nil
}
