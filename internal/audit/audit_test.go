package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWriterEmitsOneJSONObjectPerLine(t *testing.T) {
	var buf bytes.Buffer
	l := NewWriter(&buf)
	l.Log(Event{Time: time.Unix(0, 0).UTC(), Event: "decision", Key: "k", Effect: "allow"})
	l.Log(Event{Event: "complete", Key: "k", State: "succeeded"})
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatal(lines)
	}
	var e Event
	if err := json.Unmarshal([]byte(lines[0]), &e); err != nil {
		t.Fatal(err)
	}
	if e.Event != "decision" || e.Key != "k" || e.Effect != "allow" {
		t.Fatal(e)
	}
	if strings.Contains(lines[1], `"tool"`) {
		t.Fatal("empty fields must be omitted", lines[1])
	}
}

func TestOpenAppendsToFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	for i := 0; i < 2; i++ {
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		l.Log(Event{Event: "decision"})
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(path)
	if n := strings.Count(string(b), "\n"); n != 2 {
		t.Fatal(n)
	}
}

func TestOpenBadPath(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "missing", "a.jsonl")); err == nil {
		t.Fatal("expected error")
	}
}

func TestConcurrentLogsStayWholeLines(t *testing.T) {
	var buf bytes.Buffer
	l := NewWriter(&buf)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.Log(Event{Event: "decision", Key: "k"})
		}()
	}
	wg.Wait()
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(line)
		}
	}
}

func TestDiscard(t *testing.T) {
	var d Discard
	d.Log(Event{})
	if d.Close() != nil {
		t.Fatal("close")
	}
}
