package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

var errInvalidParams = errors.New("invalid params")

// Check the original tokens, not a map or struct: both discard duplicate
// members, and encoding/json also folds the case of struct field names.
func validateStrictJSON(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("invalid UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := validateValue(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	// Only after checking every member for duplicates is it safe to index
	// the original values by exact key. No case-folding struct decode yet.
	var frame map[string]json.RawMessage
	var method string
	if json.Unmarshal(raw, &frame) != nil || json.Unmarshal(frame["method"], &method) != nil || method != "tools/call" {
		return nil
	}
	var params map[string]json.RawMessage
	var name string
	if json.Unmarshal(frame["params"], &params) != nil || json.Unmarshal(params["name"], &name) != nil || name == "" {
		return fmt.Errorf("%w: tools/call requires a tool name", errInvalidParams)
	}
	for k := range params {
		if k != "name" && k != "arguments" && k != "_meta" {
			return fmt.Errorf("%w: unknown tools/call parameter", errInvalidParams)
		}
	}
	arguments := params["arguments"]
	if arguments == nil {
		arguments = json.RawMessage("{}")
	}
	if err := validateToolArguments(name, arguments); err != nil {
		return fmt.Errorf("%w: %v", errInvalidParams, err)
	}
	return nil
}

func validateValue(d *json.Decoder, depth int) error {
	if depth > 256 {
		return fmt.Errorf("%w: JSON nesting limit exceeded", errInvalidParams)
	}
	tok, err := d.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		seen := make(map[string]struct{})
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			k, ok := key.(string)
			if !ok {
				return errors.New("expected object key")
			}
			if _, exists := seen[k]; exists {
				return fmt.Errorf("%w: duplicate JSON object key", errInvalidParams)
			}
			seen[k] = struct{}{}
			// Guard the two struct decoders ahead of tool argument validation.
			if depth <= 1 {
				for _, field := range []string{"jsonrpc", "id", "method", "params", "name", "arguments"} {
					if k != field && strings.EqualFold(k, field) {
						return fmt.Errorf("%w: noncanonical JSON-RPC field", errInvalidParams)
					}
				}
			}
			if err := validateValue(d, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for d.More() {
			if err := validateValue(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = d.Token() // matching closing delimiter, checked by Decoder
	return err
}

// Use the advertised property names as the single case-sensitive allowlist.
// Presence (including explicit null/empty values) matters for gate selection.
func validateToolArguments(name string, raw json.RawMessage) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return errors.New("tool arguments must be an object")
	}
	var properties map[string]any
	for _, tool := range registeredTools {
		if tool.Name == name {
			properties = tool.InputSchema["properties"].(map[string]any)
			break
		}
	}
	if properties == nil {
		return errors.New("unknown tool")
	}
	for k, v := range fields {
		if _, ok := properties[k]; !ok {
			return errors.New("unknown or incorrectly cased tool argument")
		}
		if bytes.Equal(v, []byte("null")) {
			return fmt.Errorf("%s cannot be null", k)
		}
	}
	if v, ok := fields["verify"]; ok {
		if _, both := fields["verify_cmds"]; both {
			return errors.New("verify and verify_cmds are mutually exclusive")
		}
		var cmd string
		if json.Unmarshal(v, &cmd) != nil || strings.TrimSpace(cmd) == "" || strings.ContainsRune(cmd, 0) {
			return errors.New("verify must be a non-empty command")
		}
	}
	var hasDeliverables bool
	for _, k := range []string{"deliverables", "verify_cmds"} {
		v, ok := fields[k]
		if !ok {
			continue
		}
		var items []string
		if json.Unmarshal(v, &items) != nil {
			return fmt.Errorf("%s must be a string array", k)
		}
		for _, item := range items {
			if strings.TrimSpace(item) == "" || strings.ContainsRune(item, 0) {
				return fmt.Errorf("%s contains an invalid entry", k)
			}
		}
		if k == "deliverables" {
			hasDeliverables = len(items) > 0
		} else if len(items) == 0 && !hasDeliverables {
			return errors.New("empty verify_cmds requires deliverables")
		}
	}
	if name == "persist_arm" && fields["goal_id"] != nil {
		for k := range fields {
			switch k {
			case "goal_id", "conversation_id", "db", "cwd", "verify_timeout":
			default:
				return errors.New("rearm cannot replace the original goal or gates")
			}
		}
	}
	return nil
}
