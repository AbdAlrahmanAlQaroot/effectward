package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AbdAlrahmanAlQaroot/effectward/internal/engine"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/policy"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/server"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/store"
)

func TestFakeServer(t *testing.T) {
	if os.Getenv("FAKE_MCP") != "1" {
		t.Skip()
	}
	countFile := os.Getenv("FAKE_COUNT")
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		json.Unmarshal(sc.Bytes(), &m)
		reply := func(result string) {
			fmt.Printf(`{"jsonrpc":"2.0","id":%s,"result":%s}`+"\n", m.ID, result)
		}
		switch m.Method {
		case "initialize":
			reply(`{"protocolVersion":"2025-06-18","capabilities":{}}`)
		case "tools/list":
			reply(`{"tools":[{"name":"pay"},{"name":"slow"},{"name":"fail"}]}`)
		case "tools/call":
			f, _ := os.OpenFile(countFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			f.WriteString(m.Params.Name + "\n")
			f.Close()
			switch m.Params.Name {
			case "slow":
				time.Sleep(600 * time.Millisecond)
				reply(`{"content":[{"type":"text","text":"late"}]}`)
			case "fail":
				reply(`{"isError":true,"content":[{"type":"text","text":"bad"}]}`)
			default:
				reply(`{"content":[{"type":"text","text":"paid"}]}`)
			}
		}
	}
	os.Exit(0)
}

type harness struct {
	t      *testing.T
	in     *io.PipeWriter
	out    *bufio.Reader
	engine *engine.Engine
	count  string
	done   chan error
}

func start(t *testing.T, callTimeout time.Duration) *harness {
	pol, err := policy.Parse([]byte(`
default: deny
rules:
  - {name: ok, tool: "pay", effect: allow}
  - {name: slow, tool: "slow", effect: allow}
  - {name: fail, tool: "fail", effect: allow}
  - {name: wire, tool: "wire", effect: require_approval}
`))
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.New(pol, store.NewMemory(), nil)
	eng.DispatchTimeout = callTimeout
	count := t.TempDir() + "/count"
	t.Setenv("FAKE_MCP", "1")
	t.Setenv("FAKE_COUNT", count)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	p := New(Config{ServerName: "fake", CallTimeout: callTimeout, Engine: eng})
	done := make(chan error, 1)
	go func() {
		err := p.Run(context.Background(), inR, outW, os.Args[0], "-test.run=^TestFakeServer$")
		outW.Close()
		done <- err
	}()
	return &harness{t: t, in: inW, out: bufio.NewReader(outR), engine: eng, count: count, done: done}
}

func (h *harness) send(s string) {
	if _, err := io.WriteString(h.in, s+"\n"); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) recv() map[string]any {
	line, err := h.out.ReadString('\n')
	if err != nil {
		h.t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		h.t.Fatalf("bad line %q", line)
	}
	return m
}

func (h *harness) executions(tool string) int {
	b, _ := os.ReadFile(h.count)
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if l == tool {
			n++
		}
	}
	return n
}

func text(m map[string]any) string {
	r := m["result"].(map[string]any)
	return r["content"].([]any)[0].(map[string]any)["text"].(string)
}

func isErr(m map[string]any) bool {
	b, _ := m["result"].(map[string]any)["isError"].(bool)
	return b
}

func call(id int, name, extra string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":{"amount":5},"_meta":{%s}}}`, id, name, extra)
}

func TestPassthroughAllowDenyAndReplay(t *testing.T) {
	h := start(t, 5*time.Second)
	h.send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if h.recv()["id"].(float64) != 1 {
		t.Fatal("initialize")
	}
	h.send(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if h.recv()["id"].(float64) != 2 {
		t.Fatal("list")
	}

	h.send(call(3, "pay", `"effectward/idempotencyKey":"k1"`))
	if m := h.recv(); text(m) != "paid" {
		t.Fatal(m)
	}
	h.send(call(4, "pay", `"effectward/idempotencyKey":"k1"`))
	if m := h.recv(); text(m) != "paid" || m["id"].(float64) != 4 {
		t.Fatal(m)
	}
	if n := h.executions("pay"); n != 1 {
		t.Fatalf("replay must not re-execute, ran %d", n)
	}

	h.send(call(5, "rm", ``))
	m := h.recv()
	if !isErr(m) || !strings.Contains(text(m), "denied by rule default") {
		t.Fatal(m)
	}
	if h.executions("rm") != 0 {
		t.Fatal("denied call reached the server")
	}

	h.send(call(6, "wire", ``))
	m = h.recv()
	if !isErr(m) || !strings.Contains(text(m), "approval required") {
		t.Fatal(m)
	}
	if len(h.engine.Pending()) != 1 {
		t.Fatal("pending approval not recorded")
	}
	h.in.Close()
	<-h.done
}

func TestTimeoutMarksUnknownAndPausesRetry(t *testing.T) {
	h := start(t, 150*time.Millisecond)
	h.send(call(1, "slow", `"effectward/idempotencyKey":"s1"`))
	m := h.recv()
	if !isErr(m) || !strings.Contains(text(m), "outcome unknown") || m["id"].(float64) != 1 {
		t.Fatal(m)
	}
	rec, _ := h.engine.Get("s1")
	if rec.State != store.Unknown {
		t.Fatal(rec.State)
	}

	h.send(call(2, "slow", `"effectward/idempotencyKey":"s1"`))
	m = h.recv()
	if !isErr(m) || !strings.Contains(text(m), "approval required") {
		t.Fatal(m)
	}
	if n := h.executions("slow"); n != 1 {
		t.Fatalf("retry must not re-execute, ran %d", n)
	}

	time.Sleep(700 * time.Millisecond)
	rec, _ = h.engine.Get("s1")
	if rec.State != store.Succeeded {
		t.Fatalf("late response should resolve unknown, got %s", rec.State)
	}
	h.in.Close()
	<-h.done
}

func TestFailedCallIsRecorded(t *testing.T) {
	h := start(t, 5*time.Second)
	h.send(call(1, "fail", `"effectward/idempotencyKey":"f1"`))
	if m := h.recv(); !isErr(m) || text(m) != "bad" {
		t.Fatal(m)
	}
	rec, _ := h.engine.Get("f1")
	if rec.State != store.Failed {
		t.Fatal(rec.State)
	}
	h.in.Close()
	<-h.done
}

func TestApprovedCallDispatches(t *testing.T) {
	h := start(t, 5*time.Second)
	h.send(call(1, "wire", `"effectward/idempotencyKey":"w1"`))
	h.recv()
	h.engine.Resolve("w1", engine.Resolution{Action: "approve", Actor: "ops"})
	h.send(call(2, "wire", `"effectward/idempotencyKey":"w1"`))
	m := h.recv()
	if _, hasResult := m["result"]; !hasResult || h.executions("wire") != 1 {
		t.Fatal(m)
	}
	h.in.Close()
	<-h.done
}

func TestListenApprovalAPIApprovesProxiedCall(t *testing.T) {
	h := start(t, 5*time.Second)
	api := httptest.NewServer(server.New(h.engine))
	defer api.Close()

	h.send(call(1, "wire", `"effectward/idempotencyKey":"w2"`))
	if m := h.recv(); !isErr(m) || !strings.Contains(text(m), "approval required") {
		t.Fatal(m)
	}

	resp, err := http.Get(api.URL + "/v1/calls")
	if err != nil {
		t.Fatal(err)
	}
	var pending []map[string]any
	json.NewDecoder(resp.Body).Decode(&pending)
	resp.Body.Close()
	if len(pending) != 1 || pending[0]["key"] != "w2" || pending[0]["state"] != "pending_approval" {
		t.Fatal(pending)
	}

	resp, err = http.Post(api.URL+"/v1/calls/w2/approve", "application/json", strings.NewReader(`{"actor":"ops"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}

	h.send(call(2, "wire", `"effectward/idempotencyKey":"w2"`))
	if m := h.recv(); isErr(m) || h.executions("wire") != 1 {
		t.Fatal(m)
	}
	h.in.Close()
	<-h.done
}

func TestListenApprovalAPIDenyBlocksCall(t *testing.T) {
	h := start(t, 5*time.Second)
	api := httptest.NewServer(server.New(h.engine))
	defer api.Close()

	h.send(call(1, "wire", `"effectward/idempotencyKey":"w3"`))
	h.recv()
	resp, err := http.Post(api.URL+"/v1/calls/w3/deny", "application/json", strings.NewReader(`{"actor":"ops","reason":"no"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	h.send(call(2, "wire", `"effectward/idempotencyKey":"w3"`))
	if m := h.recv(); !isErr(m) || h.executions("wire") != 0 {
		t.Fatal(m)
	}
	h.in.Close()
	<-h.done
}
