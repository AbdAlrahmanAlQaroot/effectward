package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/AbdAlrahmanAlQaroot/effectward/internal/audit"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/policy"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/store"
)

const (
	OutcomeAllow    = "allow"
	OutcomeDeny     = "deny"
	OutcomeApproval = "approval_required"
	OutcomeReplay   = "replay"
	OutcomeInFlight = "in_flight"
	OutcomeConflict = "conflict"
)

var (
	ErrNotFound = errors.New("call not found")
	ErrState    = errors.New("invalid state for this action")
)

type BeginRequest struct {
	Key    string         `json:"key"`
	Server string         `json:"server"`
	Tool   string         `json:"tool"`
	Args   map[string]any `json:"args"`
}

type BeginResponse struct {
	Outcome  string          `json:"outcome"`
	Key      string          `json:"key,omitempty"`
	State    store.State     `json:"state,omitempty"`
	Rule     string          `json:"rule,omitempty"`
	Reason   string          `json:"reason,omitempty"`
	Status   string          `json:"status,omitempty"`
	Result   json.RawMessage `json:"result,omitempty"`
	Error    string          `json:"error,omitempty"`
	Attempts int             `json:"attempts,omitempty"`
}

type Engine struct {
	mu              sync.Mutex
	policy          *policy.Policy
	store           store.Store
	audit           audit.Logger
	Now             func() time.Time
	DispatchTimeout time.Duration
}

func New(p *policy.Policy, s store.Store, a audit.Logger) *Engine {
	if a == nil {
		a = audit.Discard{}
	}
	return &Engine{policy: p, store: s, audit: a, Now: time.Now, DispatchTimeout: 30 * time.Second}
}

func (e *Engine) SetPolicy(p *policy.Policy) {
	e.mu.Lock()
	e.policy = p
	e.mu.Unlock()
}

func (e *Engine) Evaluate(server, tool string, args map[string]any) policy.Decision {
	e.mu.Lock()
	p := e.policy
	e.mu.Unlock()
	return p.Evaluate(policy.Call{Server: server, Tool: tool, Args: args})
}

func HashCall(server, tool string, args map[string]any) string {
	b, _ := json.Marshal(struct {
		S string         `json:"s"`
		T string         `json:"t"`
		A map[string]any `json:"a"`
	}{server, tool, args})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (e *Engine) log(ev audit.Event) {
	ev.Time = e.Now().UTC()
	e.audit.Log(ev)
}

func (e *Engine) save(r *store.Record) error {
	r.UpdatedAt = e.Now().UTC()
	return e.store.Put(*r)
}

func respond(outcome string, r store.Record) BeginResponse {
	return BeginResponse{Outcome: outcome, Key: r.Key, State: r.State, Rule: r.Rule, Reason: r.Reason, Result: r.Result, Error: r.Error, Attempts: r.Attempts}
}

func (e *Engine) Begin(req BeginRequest) (BeginResponse, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if req.Tool == "" {
		return BeginResponse{}, errors.New("tool is required")
	}
	hash := HashCall(req.Server, req.Tool, req.Args)
	base := audit.Event{Key: req.Key, Server: req.Server, Tool: req.Tool}

	if req.Key == "" {
		d := e.policy.Evaluate(policy.Call{Server: req.Server, Tool: req.Tool, Args: req.Args})
		ev := base
		ev.Event, ev.Effect, ev.Rule, ev.Reason = "decision", string(d.Effect), d.Rule, d.Reason
		e.log(ev)
		switch d.Effect {
		case policy.Allow:
			return BeginResponse{Outcome: OutcomeAllow, Rule: d.Rule, Reason: d.Reason}, nil
		case policy.RequireApproval:
			return BeginResponse{Outcome: OutcomeDeny, Rule: d.Rule, Reason: "approval requires an idempotency key"}, nil
		}
		return BeginResponse{Outcome: OutcomeDeny, Rule: d.Rule, Reason: d.Reason}, nil
	}

	now := e.Now().UTC()
	rec, ok := e.store.Get(req.Key)
	if !ok {
		d := e.policy.Evaluate(policy.Call{Server: req.Server, Tool: req.Tool, Args: req.Args})
		rec = store.Record{Key: req.Key, Hash: hash, Server: req.Server, Tool: req.Tool, Rule: d.Rule, Reason: d.Reason, CreatedAt: now}
		ev := base
		ev.Event, ev.Effect, ev.Rule, ev.Reason = "decision", string(d.Effect), d.Rule, d.Reason
		switch d.Effect {
		case policy.Allow:
			rec.State, rec.Attempts, rec.DispatchedAt = store.Dispatched, 1, now
		case policy.RequireApproval:
			rec.State = store.Pending
		default:
			rec.State = store.Denied
		}
		if err := e.save(&rec); err != nil {
			return BeginResponse{}, err
		}
		ev.State = string(rec.State)
		e.log(ev)
		if rec.State == store.Dispatched {
			return respond(OutcomeAllow, rec), nil
		}
		return e.outcomeFor(rec), nil
	}

	if rec.Hash != hash {
		ev := base
		ev.Event, ev.State, ev.Reason = "conflict", string(rec.State), "key reused with different request"
		e.log(ev)
		return BeginResponse{Outcome: OutcomeConflict, Key: req.Key, State: rec.State, Reason: "key reused with different request"}, nil
	}

	if rec.State == store.Dispatched && now.Sub(rec.DispatchedAt) >= e.DispatchTimeout {
		rec.State = store.Unknown
		rec.Reason = "dispatch timed out without an outcome"
		if err := e.save(&rec); err != nil {
			return BeginResponse{}, err
		}
		ev := base
		ev.Event, ev.State, ev.Reason = "unknown", string(rec.State), rec.Reason
		e.log(ev)
	}

	if rec.State == store.Approved {
		rec.State, rec.Attempts, rec.DispatchedAt = store.Dispatched, rec.Attempts+1, now
		if err := e.save(&rec); err != nil {
			return BeginResponse{}, err
		}
		ev := base
		ev.Event, ev.State = "dispatch", string(rec.State)
		e.log(ev)
		return respond(OutcomeAllow, rec), nil
	}

	ev := base
	ev.Event, ev.State = "repeat", string(rec.State)
	if rec.State == store.Succeeded || rec.State == store.Failed {
		ev.Event = "replay"
	}
	e.log(ev)
	return e.outcomeFor(rec), nil
}

func (e *Engine) outcomeFor(rec store.Record) BeginResponse {
	switch rec.State {
	case store.Dispatched:
		return respond(OutcomeInFlight, rec)
	case store.Succeeded, store.Failed:
		r := respond(OutcomeReplay, rec)
		r.Status = string(rec.State)
		return r
	case store.Denied:
		return respond(OutcomeDeny, rec)
	case store.Pending:
		return respond(OutcomeApproval, rec)
	case store.Unknown:
		r := respond(OutcomeApproval, rec)
		if r.Reason == "" {
			r.Reason = "previous attempt has an unknown outcome"
		}
		return r
	}
	return respond(OutcomeInFlight, rec)
}

func (e *Engine) Complete(key, status string, result json.RawMessage, errMsg string) (store.Record, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, ok := e.store.Get(key)
	if !ok {
		return store.Record{}, ErrNotFound
	}
	if rec.State != store.Dispatched && rec.State != store.Unknown {
		return rec, fmt.Errorf("%w: %s", ErrState, rec.State)
	}
	switch status {
	case "succeeded":
		rec.State = store.Succeeded
	case "failed":
		rec.State = store.Failed
	default:
		return rec, fmt.Errorf("status must be succeeded or failed")
	}
	rec.Result, rec.Error = result, errMsg
	if err := e.save(&rec); err != nil {
		return rec, err
	}
	e.log(audit.Event{Event: "complete", Key: key, Server: rec.Server, Tool: rec.Tool, State: string(rec.State), Reason: errMsg})
	return rec, nil
}

func (e *Engine) MarkUnknown(key, reason string) (store.Record, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, ok := e.store.Get(key)
	if !ok {
		return store.Record{}, ErrNotFound
	}
	if rec.State != store.Dispatched {
		return rec, nil
	}
	rec.State, rec.Reason = store.Unknown, reason
	if err := e.save(&rec); err != nil {
		return rec, err
	}
	e.log(audit.Event{Event: "unknown", Key: key, Server: rec.Server, Tool: rec.Tool, State: string(rec.State), Reason: reason})
	return rec, nil
}

func (e *Engine) Sweep() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.Now().UTC()
	n := 0
	for _, rec := range e.store.List() {
		if rec.State == store.Dispatched && now.Sub(rec.DispatchedAt) >= e.DispatchTimeout {
			rec.State, rec.Reason = store.Unknown, "dispatch timed out without an outcome"
			if e.save(&rec) == nil {
				e.log(audit.Event{Event: "unknown", Key: rec.Key, Server: rec.Server, Tool: rec.Tool, State: string(rec.State), Reason: rec.Reason})
				n++
			}
		}
	}
	return n
}

type Resolution struct {
	Action string          `json:"action"`
	Actor  string          `json:"actor"`
	Reason string          `json:"reason"`
	Status string          `json:"status"`
	Result json.RawMessage `json:"result"`
}

func (e *Engine) Resolve(key string, r Resolution) (store.Record, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, ok := e.store.Get(key)
	if !ok {
		return store.Record{}, ErrNotFound
	}
	if rec.State != store.Pending && rec.State != store.Unknown {
		return rec, fmt.Errorf("%w: %s", ErrState, rec.State)
	}
	switch r.Action {
	case "approve":
		rec.State = store.Approved
	case "deny":
		rec.State = store.Denied
	case "resolve":
		if rec.State != store.Unknown {
			return rec, fmt.Errorf("%w: resolve only applies to unknown calls", ErrState)
		}
		switch r.Status {
		case "succeeded":
			rec.State = store.Succeeded
		case "failed":
			rec.State = store.Failed
		default:
			return rec, errors.New("status must be succeeded or failed")
		}
		rec.Result = r.Result
	default:
		return rec, errors.New("action must be approve, deny or resolve")
	}
	if r.Reason != "" {
		rec.Reason = r.Reason
	}
	if err := e.save(&rec); err != nil {
		return rec, err
	}
	e.log(audit.Event{Event: r.Action, Key: key, Server: rec.Server, Tool: rec.Tool, State: string(rec.State), Reason: r.Reason, Actor: r.Actor})
	return rec, nil
}

func (e *Engine) Get(key string) (store.Record, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.store.Get(key)
}

func (e *Engine) Pending() []store.Record {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []store.Record
	for _, r := range e.store.List() {
		if r.State == store.Pending || r.State == store.Unknown {
			out = append(out, r)
		}
	}
	return out
}
