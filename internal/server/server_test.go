package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AbdAlrahmanAlQaroot/effectward/internal/engine"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/policy"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/store"
)

func post(t *testing.T, h http.Handler, path string, body any) (int, map[string]any) {
	b, _ := json.Marshal(body)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", path, bytes.NewReader(b)))
	var out map[string]any
	json.Unmarshal(rr.Body.Bytes(), &out)
	return rr.Code, out
}

func TestHTTPFlow(t *testing.T) {
	p, _ := policy.Parse([]byte("rules:\n  - {tool: wire, effect: require_approval}\n  - {tool: pay, effect: allow}\n"))
	h := New(engine.New(p, store.NewMemory(), nil))

	code, out := post(t, h, "/v1/calls/begin", map[string]any{"key": "a", "tool": "pay", "args": map[string]any{"n": 1}})
	if code != 200 || out["outcome"] != "allow" {
		t.Fatal(code, out)
	}
	code, out = post(t, h, "/v1/calls/complete", map[string]any{"key": "a", "status": "succeeded", "result": map[string]any{"ok": true}})
	if code != 200 {
		t.Fatal(code, out)
	}
	_, out = post(t, h, "/v1/calls/begin", map[string]any{"key": "a", "tool": "pay", "args": map[string]any{"n": 1}})
	if out["outcome"] != "replay" {
		t.Fatal(out)
	}
	code, _ = post(t, h, "/v1/calls/begin", map[string]any{"key": "a", "tool": "pay", "args": map[string]any{"n": 2}})
	if code != 409 {
		t.Fatal(code)
	}

	_, out = post(t, h, "/v1/calls/begin", map[string]any{"key": "w", "tool": "wire"})
	if out["outcome"] != "approval_required" {
		t.Fatal(out)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/v1/calls", nil))
	var pend []map[string]any
	json.Unmarshal(rr.Body.Bytes(), &pend)
	if len(pend) != 1 {
		t.Fatal(pend)
	}
	code, _ = post(t, h, "/v1/calls/w/approve", map[string]any{"actor": "me"})
	if code != 200 {
		t.Fatal(code)
	}
	_, out = post(t, h, "/v1/calls/begin", map[string]any{"key": "w", "tool": "wire"})
	if out["outcome"] != "allow" {
		t.Fatal(out)
	}
	code, _ = post(t, h, "/v1/calls/missing/approve", map[string]any{})
	if code != 404 {
		t.Fatal(code)
	}
	code, _ = post(t, h, "/v1/calls/begin", map[string]any{"key": "x"})
	if code != 400 {
		t.Fatal(code)
	}
	code, out = post(t, h, "/v1/decide", map[string]any{"tool": "pay"})
	if code != 200 || out["effect"] != "allow" {
		t.Fatal(code, out)
	}
}
