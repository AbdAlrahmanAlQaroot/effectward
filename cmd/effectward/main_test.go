package main

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AbdAlrahmanAlQaroot/effectward/internal/engine"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/policy"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/store"
)

func writePolicy(t *testing.T, y string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func captureStdout(t *testing.T, f func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	err := f()
	w.Close()
	os.Stdout = old
	b, _ := io.ReadAll(r)
	return string(b), err
}

func TestCheckReportsRulesAndWarnings(t *testing.T) {
	p := writePolicy(t, `
rules:
  - {name: reads, tool: "get_*", effect: allow}
  - {name: prod, server: "prod-*", effect: deny}
`)
	out, err := captureStdout(t, func() error { return runCheck([]string{"--policy", p}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ok: 2 rules, default deny") || !strings.Contains(out, "warning:") {
		t.Fatal(out)
	}
}

func TestCheckCleanPolicyHasNoWarnings(t *testing.T) {
	out, err := captureStdout(t, func() error { return runCheck([]string{"--policy", "../../examples/policy.yaml"}) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "warning:") {
		t.Fatal(out)
	}
}

func TestCheckRejectsInvalidPolicy(t *testing.T) {
	p := writePolicy(t, "rules:\n  - {name: x, effect: maybe}\n")
	if err := runCheck([]string{"--policy", p}); err == nil {
		t.Fatal("expected error")
	}
}

func TestBuildRequiresPolicy(t *testing.T) {
	c := common{}
	if _, _, err := c.build(); err == nil {
		t.Fatal("expected error")
	}
}

func TestBuildWithStateAndAudit(t *testing.T) {
	dir := t.TempDir()
	c := common{
		policy:  writePolicy(t, "rules:\n  - {name: ok, tool: pay, effect: allow}\n"),
		state:   filepath.Join(dir, "state.jsonl"),
		audit:   filepath.Join(dir, "audit.jsonl"),
		timeout: time.Second,
	}
	e, closeFn, err := c.build()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := e.Begin(engine.BeginRequest{Key: "k", Server: "s", Tool: "pay"})
	if err != nil || resp.Outcome != engine.OutcomeAllow {
		t.Fatal(resp, err)
	}
	closeFn()
	if b, _ := os.ReadFile(c.audit); !strings.Contains(string(b), `"decision"`) {
		t.Fatal(string(b))
	}
	if b, _ := os.ReadFile(c.state); !strings.Contains(string(b), `"dispatched"`) {
		t.Fatal(string(b))
	}
}

func TestBuildBadPolicyPath(t *testing.T) {
	c := common{policy: filepath.Join(t.TempDir(), "nope.yaml")}
	if _, _, err := c.build(); err == nil {
		t.Fatal("expected error")
	}
}

func TestServeHTTPServesHealthz(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	pol, _ := policy.Parse([]byte("rules: []\n"))
	e := engine.New(pol, store.NewMemory(), nil)
	shutdown, err := serveHTTP(nil, addr, e)
	if err != nil {
		t.Fatal(err)
	}
	defer shutdown()
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
}

func TestServeHTTPAddressInUse(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	pol, _ := policy.Parse([]byte("rules: []\n"))
	e := engine.New(pol, store.NewMemory(), nil)
	if _, err := serveHTTP(nil, l.Addr().String(), e); err == nil {
		t.Fatal("expected error")
	}
}
