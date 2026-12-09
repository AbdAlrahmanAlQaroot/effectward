package engine

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AbdAlrahmanAlQaroot/effectward/internal/audit"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/policy"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/store"
)

func newEngine(t *testing.T, st store.Store, buf *bytes.Buffer) (*Engine, *time.Time) {
	p, err := policy.Parse([]byte(`
default: deny
rules:
  - {name: pay, tool: pay, effect: allow}
  - {name: wire, tool: wire, effect: require_approval}
`))
	if err != nil {
		t.Fatal(err)
	}
	var al audit.Logger = audit.Discard{}
	if buf != nil {
		al = audit.NewWriter(buf)
	}
	e := New(p, st, al)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e.Now = func() time.Time { return now }
	e.DispatchTimeout = time.Minute
	return e, &now
}

func req(key, tool string, amount int) BeginRequest {
	return BeginRequest{Key: key, Server: "s", Tool: tool, Args: map[string]any{"amount": amount}}
}

func TestReplayRecordedOutcome(t *testing.T) {
	e, _ := newEngine(t, store.NewMemory(), nil)
	r, _ := e.Begin(req("k1", "pay", 5))
	if r.Outcome != OutcomeAllow {
		t.Fatal(r)
	}
	if r2, _ := e.Begin(req("k1", "pay", 5)); r2.Outcome != OutcomeInFlight {
		t.Fatalf("expected in_flight got %+v", r2)
	}
	if _, err := e.Complete("k1", "succeeded", json.RawMessage(`{"id":7}`), ""); err != nil {
		t.Fatal(err)
	}
	r3, _ := e.Begin(req("k1", "pay", 5))
	if r3.Outcome != OutcomeReplay || string(r3.Result) != `{"id":7}` || r3.Status != "succeeded" {
		t.Fatalf("%+v", r3)
	}
}

func TestKeyConflict(t *testing.T) {
	e, _ := newEngine(t, store.NewMemory(), nil)
	e.Begin(req("k", "pay", 5))
	if r, _ := e.Begin(req("k", "pay", 6)); r.Outcome != OutcomeConflict {
		t.Fatal(r)
	}
}

func TestDenyIsRecorded(t *testing.T) {
	e, _ := newEngine(t, store.NewMemory(), nil)
	r, _ := e.Begin(req("k", "rm", 1))
	if r.Outcome != OutcomeDeny || r.Rule != "default" {
		t.Fatal(r)
	}
	if r, _ = e.Begin(req("k", "rm", 1)); r.Outcome != OutcomeDeny {
		t.Fatal(r)
	}
}

func TestUnknownOutcomePausesRetry(t *testing.T) {
	e, now := newEngine(t, store.NewMemory(), nil)
	e.Begin(req("k", "pay", 5))
	*now = now.Add(2 * time.Minute)
	r, _ := e.Begin(req("k", "pay", 5))
	if r.Outcome != OutcomeApproval || r.State != store.Unknown {
		t.Fatalf("%+v", r)
	}
	r, _ = e.Begin(req("k", "pay", 5))
	if r.Outcome != OutcomeApproval {
		t.Fatalf("retry must keep pausing: %+v", r)
	}
	if _, err := e.Resolve("k", Resolution{Action: "approve", Actor: "ops"}); err != nil {
		t.Fatal(err)
	}
	r, _ = e.Begin(req("k", "pay", 5))
	if r.Outcome != OutcomeAllow || r.Attempts != 2 {
		t.Fatalf("%+v", r)
	}
	if r, _ = e.Begin(req("k", "pay", 5)); r.Outcome != OutcomeInFlight {
		t.Fatalf("approval must be single use: %+v", r)
	}
}

func TestUnknownResolvedByHuman(t *testing.T) {
	e, now := newEngine(t, store.NewMemory(), nil)
	e.Begin(req("k", "pay", 5))
	*now = now.Add(time.Hour)
	e.Sweep()
	rec, _ := e.Get("k")
	if rec.State != store.Unknown {
		t.Fatal(rec.State)
	}
	if _, err := e.Resolve("k", Resolution{Action: "resolve", Status: "succeeded", Result: json.RawMessage(`"done"`)}); err != nil {
		t.Fatal(err)
	}
	r, _ := e.Begin(req("k", "pay", 5))
	if r.Outcome != OutcomeReplay || string(r.Result) != `"done"` {
		t.Fatalf("%+v", r)
	}
}

func TestLateCompletionResolvesUnknown(t *testing.T) {
	e, _ := newEngine(t, store.NewMemory(), nil)
	e.Begin(req("k", "pay", 5))
	e.MarkUnknown("k", "timeout")
	if _, err := e.Complete("k", "succeeded", json.RawMessage(`1`), ""); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.Begin(req("k", "pay", 5)); r.Outcome != OutcomeReplay {
		t.Fatal(r)
	}
}

func TestApprovalFlow(t *testing.T) {
	e, _ := newEngine(t, store.NewMemory(), nil)
	r, _ := e.Begin(req("w", "wire", 9000))
	if r.Outcome != OutcomeApproval || r.State != store.Pending {
		t.Fatal(r)
	}
	if len(e.Pending()) != 1 {
		t.Fatal("pending list")
	}
	e.Resolve("w", Resolution{Action: "approve"})
	if r, _ = e.Begin(req("w", "wire", 9000)); r.Outcome != OutcomeAllow {
		t.Fatal(r)
	}
	if _, err := e.Resolve("w", Resolution{Action: "approve"}); err == nil {
		t.Fatal("cannot approve a dispatched call")
	}
}

func TestApprovalDeny(t *testing.T) {
	e, _ := newEngine(t, store.NewMemory(), nil)
	e.Begin(req("w", "wire", 1))
	e.Resolve("w", Resolution{Action: "deny", Reason: "no"})
	if r, _ := e.Begin(req("w", "wire", 1)); r.Outcome != OutcomeDeny {
		t.Fatal(r)
	}
}

func TestNoKey(t *testing.T) {
	e, _ := newEngine(t, store.NewMemory(), nil)
	if r, _ := e.Begin(req("", "pay", 1)); r.Outcome != OutcomeAllow {
		t.Fatal(r)
	}
	if r, _ := e.Begin(req("", "wire", 1)); r.Outcome != OutcomeDeny {
		t.Fatal(r)
	}
}

func TestFileStorePersistsUnknown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.jsonl")
	st, err := store.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	e, now := newEngine(t, st, nil)
	e.Begin(req("k", "pay", 5))
	st.Close()

	st2, err := store.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	e2, now2 := newEngine(t, st2, nil)
	*now2 = now.Add(2 * time.Minute)
	r, _ := e2.Begin(req("k", "pay", 5))
	if r.Outcome != OutcomeApproval || r.State != store.Unknown {
		t.Fatalf("crash mid-dispatch must surface as unknown: %+v", r)
	}
}

func TestAuditLog(t *testing.T) {
	var buf bytes.Buffer
	e, _ := newEngine(t, store.NewMemory(), &buf)
	e.Begin(req("k", "pay", 5))
	e.Complete("k", "failed", nil, "boom")
	e.Begin(req("k", "pay", 5))
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	var events []string
	for _, l := range lines {
		var ev audit.Event
		if err := json.Unmarshal([]byte(l), &ev); err != nil {
			t.Fatal(err)
		}
		events = append(events, ev.Event)
	}
	if strings.Join(events, ",") != "decision,complete,replay" {
		t.Fatal(events)
	}
}

func TestAuditNamesRepeatVersusReplay(t *testing.T) {
	var buf bytes.Buffer
	pol, _ := policy.Parse([]byte("rules:\n  - {name: pay, tool: pay, effect: allow}\n  - {name: wire, tool: wire, effect: require_approval}\n"))
	e := New(pol, store.NewMemory(), audit.NewWriter(&buf))
	e.Begin(BeginRequest{Key: "p", Tool: "wire"})
	e.Begin(BeginRequest{Key: "p", Tool: "wire"})
	e.Begin(BeginRequest{Key: "a", Tool: "pay"})
	e.Begin(BeginRequest{Key: "a", Tool: "pay"})
	e.Complete("a", "succeeded", []byte(`{}`), "")
	e.Begin(BeginRequest{Key: "a", Tool: "pay"})
	out := buf.String()
	if strings.Count(out, `"event":"repeat"`) != 2 || strings.Count(out, `"event":"replay"`) != 1 {
		t.Fatal(out)
	}
}
