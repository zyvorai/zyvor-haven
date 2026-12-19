// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package mcp is a minimal Model Context Protocol server for Haven:
// JSON-RPC 2.0 over newline-delimited stdio or Streamable HTTP (POST only),
// with the tools, resources and prompts capabilities. It uses only the
// standard library and talks to haven-idp over its Admin API.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
)

// ProtocolVersion is the latest MCP revision this server speaks; it is the
// same one Kairon and Veyron answer.
const ProtocolVersion = "2025-06-18"

var supportedVersions = map[string]bool{
	"2024-11-05":    true,
	"2025-03-26":    true,
	ProtocolVersion: true,
}

// MaxOutput caps one tool result so a call cannot flood the model's context.
const MaxOutput = 64 << 10

// maxMessage caps one inbound JSON-RPC message.
const maxMessage = 4 << 20

const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternal       = -32603
)

// Tool is one callable tool.
type Tool struct {
	Name        string
	Description string
	Schema      map[string]any
	// Write marks a tool that changes state; hidden in read-only mode.
	Write bool
	// Destructive marks a tool that deletes, overwrites or runs code; it
	// additionally needs the server's AllowDestructive switch.
	Destructive bool
	// Idempotent is advertised as idempotentHint (repeating has no extra effect).
	Idempotent bool
	// Call returns a JSON-encodable value, or an error that is shown to the
	// model as a tool error (isError) rather than a protocol error.
	Call func(ctx context.Context, args json.RawMessage) (any, error)
}

// ResourceInfo describes one fixed resource.
type ResourceInfo struct {
	URI, Name, Description, MimeType string
}

// TemplateInfo describes a resource template such as haven://realm/{name}.
type TemplateInfo struct {
	URITemplate, Name, Description, MimeType string
}

// PromptArg is one prompt argument.
type PromptArg struct {
	Name, Description string
	Required          bool
}

// Prompt is a reusable, parameterised instruction for the model.
type Prompt struct {
	Name, Description string
	Arguments         []PromptArg
	Render            func(args map[string]string) (string, error)
}

// Server dispatches JSON-RPC requests.
type Server struct {
	Name    string
	Version string
	// Instructions is sent to the client at initialize.
	Instructions string

	// Gates applied to every tool.
	ReadOnly         bool
	AllowWrite       bool
	AllowDestructive bool
	Allow            map[string]bool // when non-empty, only these tools are offered

	// RateLimit, when set, is consulted before every tools/call.
	RateLimit func(now time.Time) bool
	// Redact is applied to every tool and resource text sent to the model.
	Redact func(string) string
	// Audit is called after every Write tool with its outcome.
	Audit func(tool string, args json.RawMessage, err error, d time.Duration)

	Resources []ResourceInfo
	Templates []TemplateInfo
	Read      func(ctx context.Context, uri string) (text, mime string, err error)
	Prompts   []Prompt

	tools map[string]Tool
}

// NewServer returns a server with no tools.
func NewServer(name, version string) *Server {
	return &Server{Name: name, Version: version, tools: map[string]Tool{}}
}

// Add registers tools.
func (s *Server) Add(tools ...Tool) {
	for _, t := range tools {
		s.tools[t.Name] = t
	}
}

// available reports whether a tool is offered, and why not when it is not.
func (s *Server) available(t Tool) (bool, string) {
	if len(s.Allow) > 0 && !s.Allow[t.Name] {
		return false, t.Name + " is not in this server's tool allow-list"
	}
	if t.Write {
		if s.ReadOnly {
			return false, t.Name + " changes state and this server is in read-only mode"
		}
		if !s.AllowWrite {
			return false, t.Name + " changes state; start the server with --allow-write to use it"
		}
		if t.Destructive && !s.AllowDestructive {
			return false, t.Name + " is destructive; start the server with --allow-destructive to use it"
		}
	}
	return true, ""
}

// ToolNames lists the tools currently offered, sorted.
func (s *Server) ToolNames() []string {
	var names []string
	for n, t := range s.tools {
		if ok, _ := s.available(t); ok {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func errResponse(id json.RawMessage, code int, msg string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	b, _ := json.Marshal(response{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}})
	return b
}

// Handle processes one JSON-RPC message and returns the encoded reply, or nil
// when the message needs none (a notification or a client response).
func (s *Server) Handle(ctx context.Context, raw []byte) []byte {
	trim := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trim, "[") {
		return errResponse(nil, codeInvalidRequest, "JSON-RPC batches are not supported (MCP 2025-06-18 removed them)")
	}
	var req request
	if err := json.Unmarshal(raw, &req); err != nil {
		return errResponse(nil, codeParse, "parse error: "+err.Error())
	}
	if req.Method == "" && (req.Result != nil || req.Error != nil) {
		return nil // a response to a request we never send
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return errResponse(req.ID, codeInvalidRequest, `invalid request: need "jsonrpc":"2.0" and a method`)
	}
	notification := len(req.ID) == 0
	result, rerr := s.dispatch(ctx, req)
	if notification {
		return nil
	}
	resp := response{JSONRPC: "2.0", ID: req.ID}
	if rerr != nil {
		resp.Error = rerr
	} else {
		resp.Result = result
	}
	b, err := json.Marshal(resp)
	if err != nil {
		return errResponse(req.ID, codeInternal, "encode result: "+err.Error())
	}
	return b
}

func (s *Server) dispatch(ctx context.Context, req request) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		version := ProtocolVersion
		if supportedVersions[p.ProtocolVersion] {
			version = p.ProtocolVersion
		}
		res := map[string]any{
			"protocolVersion": version,
			"capabilities": map[string]any{
				"tools":     map[string]any{"listChanged": false},
				"resources": map[string]any{"subscribe": false, "listChanged": false},
				"prompts":   map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{"name": s.Name, "version": s.Version},
		}
		if s.Instructions != "" {
			res["instructions"] = s.Instructions
		}
		return res, nil
	case "ping":
		return map[string]any{}, nil
	case "notifications/initialized", "notifications/cancelled":
		return nil, nil
	case "tools/list":
		return map[string]any{"tools": s.listTools()}, nil
	case "tools/call":
		return s.callTool(ctx, req.Params)
	case "resources/list":
		out := []map[string]any{}
		for _, r := range s.Resources {
			out = append(out, map[string]any{"uri": r.URI, "name": r.Name, "description": r.Description, "mimeType": r.MimeType})
		}
		return map[string]any{"resources": out}, nil
	case "resources/templates/list":
		out := []map[string]any{}
		for _, t := range s.Templates {
			out = append(out, map[string]any{"uriTemplate": t.URITemplate, "name": t.Name, "description": t.Description, "mimeType": t.MimeType})
		}
		return map[string]any{"resourceTemplates": out}, nil
	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.URI == "" || s.Read == nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: "resources/read needs a uri"}
		}
		text, mime, err := s.Read(ctx, p.URI)
		if err != nil {
			return nil, &rpcError{Code: -32002, Message: s.redact(err.Error())}
		}
		return map[string]any{"contents": []map[string]any{{"uri": p.URI, "mimeType": mime, "text": s.capText(s.redact(text))}}}, nil
	case "prompts/list":
		out := []map[string]any{}
		for _, p := range s.Prompts {
			args := []map[string]any{}
			for _, a := range p.Arguments {
				args = append(args, map[string]any{"name": a.Name, "description": a.Description, "required": a.Required})
			}
			out = append(out, map[string]any{"name": p.Name, "description": p.Description, "arguments": args})
		}
		return map[string]any{"prompts": out}, nil
	case "prompts/get":
		var p struct {
			Name      string            `json:"name"`
			Arguments map[string]string `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			return nil, &rpcError{Code: codeInvalidParams, Message: "prompts/get needs a name"}
		}
		for _, pr := range s.Prompts {
			if pr.Name != p.Name {
				continue
			}
			for _, a := range pr.Arguments {
				if a.Required && p.Arguments[a.Name] == "" {
					return nil, &rpcError{Code: codeInvalidParams, Message: "missing required argument " + a.Name}
				}
			}
			text, err := pr.Render(p.Arguments)
			if err != nil {
				return nil, &rpcError{Code: codeInvalidParams, Message: err.Error()}
			}
			return map[string]any{
				"description": pr.Description,
				"messages":    []map[string]any{{"role": "user", "content": map[string]any{"type": "text", "text": text}}},
			}, nil
		}
		return nil, &rpcError{Code: codeInvalidParams, Message: "unknown prompt " + p.Name}
	default:
		return nil, &rpcError{Code: codeMethodNotFound, Message: "method not found: " + req.Method}
	}
}

func (s *Server) listTools() []map[string]any {
	names := s.ToolNames()
	out := make([]map[string]any, 0, len(names))
	for _, n := range names {
		t := s.tools[n]
		schema := t.Schema
		if schema == nil {
			schema = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		ann := map[string]any{"readOnlyHint": !t.Write, "openWorldHint": false}
		if t.Write {
			ann["destructiveHint"] = t.Destructive
			ann["idempotentHint"] = t.Idempotent
		}
		out = append(out, map[string]any{"name": t.Name, "description": t.Description, "inputSchema": schema, "annotations": ann})
	}
	return out
}

func (s *Server) redact(v string) string {
	if s.Redact == nil {
		return v
	}
	return s.Redact(v)
}

func (s *Server) capText(text string) string {
	if len(text) > MaxOutput {
		cut := MaxOutput
		for cut > 0 && text[cut]&0xC0 == 0x80 { // do not split a UTF-8 sequence
			cut--
		}
		text = text[:cut] + fmt.Sprintf("\n[truncated: output exceeded %d bytes; narrow the request, e.g. with limit or a selector]", MaxOutput)
	}
	return text
}

func toolResult(text string, isError bool) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isError}
}

func (s *Server) callTool(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.Name == "" {
		return nil, &rpcError{Code: codeInvalidParams, Message: "tools/call needs a name"}
	}
	t, ok := s.tools[p.Name]
	if !ok {
		return nil, &rpcError{Code: codeInvalidParams, Message: "unknown tool " + p.Name}
	}
	if ok, why := s.available(t); !ok {
		return toolResult(why, true), nil
	}
	if s.RateLimit != nil && !s.RateLimit(time.Now()) {
		return toolResult("rate limit exceeded for this MCP server; wait a moment and retry", true), nil
	}
	args := p.Arguments
	if len(args) == 0 || string(args) == "null" {
		args = json.RawMessage("{}")
	}
	start := time.Now()
	val, err := t.Call(ctx, args)
	if t.Write && s.Audit != nil {
		s.Audit(t.Name, args, err, time.Since(start))
	}
	if err != nil {
		return toolResult(s.capText(s.redact(err.Error())), true), nil
	}
	enc, merr := json.Marshal(val)
	if merr != nil {
		return toolResult("encode result: "+merr.Error(), true), nil
	}
	text := s.redact(string(enc))
	res := toolResult(s.capText(text), false)
	if len(text) <= MaxOutput {
		var obj map[string]any
		if json.Unmarshal([]byte(text), &obj) == nil && obj != nil {
			res["structuredContent"] = obj
		}
	}
	return res, nil
}

// Serve speaks newline-delimited JSON-RPC on r and w until r is closed or
// ctx is done. Only protocol messages are written to w.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxMessage)
	var wmu sync.Mutex
	write := func(b []byte) {
		wmu.Lock()
		defer wmu.Unlock()
		_, _ = w.Write(append(b, '\n'))
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for sc.Scan() {
		line := append([]byte(nil), sc.Bytes()...)
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			if out := s.Handle(ctx, line); out != nil {
				write(out)
			}
		}()
		if ctx.Err() != nil {
			break
		}
	}
	wg.Wait()
	if err := sc.Err(); err != nil {
		return err
	}
	return ctx.Err()
}
