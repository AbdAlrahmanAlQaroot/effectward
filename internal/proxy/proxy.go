package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/AbdAlrahmanAlQaroot/effectward/internal/engine"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/policy"
)

const KeyMeta = "effectward/idempotencyKey"

type Config struct {
	ServerName  string
	CallTimeout time.Duration
	Engine      *engine.Engine
	Stderr      io.Writer
}

type inflight struct {
	key      string
	answered bool
}

type Proxy struct {
	cfg     Config
	mu      sync.Mutex
	pending map[string]*inflight
	outMu   sync.Mutex
	client  io.Writer
	server  io.Writer
}

func New(cfg Config) *Proxy {
	if cfg.CallTimeout <= 0 {
		cfg.CallTimeout = 30 * time.Second
	}
	return &Proxy{cfg: cfg, pending: map[string]*inflight{}}
}

type rpcMessage struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  json.RawMessage `json:"error,omitempty"`
}

type callParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
	Meta      map[string]any `json:"_meta"`
}

func (p *Proxy) Run(ctx context.Context, clientIn io.Reader, clientOut io.Writer, command string, args ...string) error {
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Stderr = p.cfg.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	p.client, p.server = clientOut, stdin

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		p.serverToClient(stdout)
	}()

	p.clientToServer(clientIn)
	stdin.Close()
	<-serverDone
	return cmd.Wait()
}

func readLines(r io.Reader, fn func([]byte)) {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			fn(bytes.TrimRight(line, "\r\n"))
		}
		if err != nil {
			return
		}
	}
}

func (p *Proxy) writeTo(w io.Writer, b []byte) {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	w.Write(append(append([]byte{}, b...), '\n'))
}

func (p *Proxy) clientToServer(r io.Reader) {
	readLines(r, func(line []byte) {
		var m rpcMessage
		if json.Unmarshal(line, &m) != nil || m.Method != "tools/call" || len(m.ID) == 0 {
			p.writeTo(p.server, line)
			return
		}
		var cp callParams
		if json.Unmarshal(m.Params, &cp) != nil {
			p.writeTo(p.server, line)
			return
		}
		p.handleCall(line, m, cp)
	})
}

func (p *Proxy) handleCall(line []byte, m rpcMessage, cp callParams) {
	e := p.cfg.Engine
	key, _ := cp.Meta[KeyMeta].(string)
	if key == "" {
		d := e.Evaluate(p.cfg.ServerName, cp.Name, cp.Arguments)
		if d.Effect == policy.RequireApproval {
			key = "auto:" + engine.HashCall(p.cfg.ServerName, cp.Name, cp.Arguments)
		}
	}
	resp, err := e.Begin(engine.BeginRequest{Key: key, Server: p.cfg.ServerName, Tool: cp.Name, Args: cp.Arguments})
	if err != nil {
		p.reply(m.ID, toolError(fmt.Sprintf("effectward: %v", err)))
		return
	}
	switch resp.Outcome {
	case engine.OutcomeAllow:
		if key != "" {
			p.mu.Lock()
			f := &inflight{key: key}
			p.pending[string(m.ID)] = f
			p.mu.Unlock()
			go p.watch(string(m.ID), f, m.ID)
		}
		p.writeTo(p.server, line)
	case engine.OutcomeReplay:
		if len(resp.Result) > 0 && resp.State == "succeeded" {
			p.replyRaw(m.ID, resp.Result)
			return
		}
		p.reply(m.ID, toolError(fmt.Sprintf("effectward: earlier attempt with this key failed: %s", resp.Error)))
	case engine.OutcomeApproval:
		p.reply(m.ID, toolError(fmt.Sprintf("effectward: approval required (key %s, rule %s): %s", key, resp.Rule, resp.Reason)))
	case engine.OutcomeInFlight:
		p.reply(m.ID, toolError(fmt.Sprintf("effectward: a call with key %s is already in flight", key)))
	case engine.OutcomeConflict:
		p.reply(m.ID, toolError(fmt.Sprintf("effectward: key %s was used for a different request", key)))
	default:
		p.reply(m.ID, toolError(fmt.Sprintf("effectward: denied by rule %s: %s", resp.Rule, resp.Reason)))
	}
}

func (p *Proxy) watch(id string, f *inflight, raw json.RawMessage) {
	time.Sleep(p.cfg.CallTimeout)
	p.mu.Lock()
	if _, ok := p.pending[id]; !ok || f.answered {
		p.mu.Unlock()
		return
	}
	f.answered = true
	p.mu.Unlock()
	p.cfg.Engine.MarkUnknown(f.key, "no response from server within call timeout")
	p.reply(raw, toolError(fmt.Sprintf("effectward: no response within %s; outcome unknown, retries with key %s need approval", p.cfg.CallTimeout, f.key)))
}

func (p *Proxy) serverToClient(r io.Reader) {
	readLines(r, func(line []byte) {
		var m rpcMessage
		if json.Unmarshal(line, &m) == nil && len(m.ID) > 0 && m.Method == "" {
			id := string(m.ID)
			p.mu.Lock()
			f, ok := p.pending[id]
			if ok {
				delete(p.pending, id)
			}
			already := ok && f.answered
			if ok {
				f.answered = true
			}
			p.mu.Unlock()
			if ok {
				status, errMsg := "succeeded", ""
				if len(m.Error) > 0 {
					status, errMsg = "failed", string(m.Error)
				} else if isToolError(m.Result) {
					status, errMsg = "failed", "tool reported isError"
				}
				p.cfg.Engine.Complete(f.key, status, m.Result, errMsg)
				if already {
					return
				}
			}
		}
		p.writeTo(p.client, line)
	})
}

func isToolError(result json.RawMessage) bool {
	var r struct {
		IsError bool `json:"isError"`
	}
	return json.Unmarshal(result, &r) == nil && r.IsError
}

func toolError(msg string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{
		"isError": true,
		"content": []map[string]string{{"type": "text", "text": msg}},
	})
	return b
}

func (p *Proxy) reply(id json.RawMessage, result json.RawMessage) {
	p.replyRaw(id, result)
}

func (p *Proxy) replyRaw(id json.RawMessage, result json.RawMessage) {
	var sb strings.Builder
	sb.WriteString(`{"jsonrpc":"2.0","id":`)
	sb.Write(id)
	sb.WriteString(`,"result":`)
	sb.Write(result)
	sb.WriteString(`}`)
	p.writeTo(p.client, []byte(sb.String()))
}
