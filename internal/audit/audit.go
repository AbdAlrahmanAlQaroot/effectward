package audit

import (
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

type Event struct {
	Time   time.Time `json:"ts"`
	Event  string    `json:"event"`
	Key    string    `json:"key,omitempty"`
	Server string    `json:"server,omitempty"`
	Tool   string    `json:"tool,omitempty"`
	Effect string    `json:"effect,omitempty"`
	Rule   string    `json:"rule,omitempty"`
	State  string    `json:"state,omitempty"`
	Reason string    `json:"reason,omitempty"`
	Actor  string    `json:"actor,omitempty"`
}

type Logger interface {
	Log(e Event)
	Close() error
}

type JSONL struct {
	mu sync.Mutex
	w  io.Writer
	c  io.Closer
}

func Open(path string) (*JSONL, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &JSONL{w: f, c: f}, nil
}

func NewWriter(w io.Writer) *JSONL {
	return &JSONL{w: w}
}

func (l *JSONL) Log(e Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.w.Write(append(b, '\n'))
	if f, ok := l.w.(*os.File); ok {
		f.Sync()
	}
}

func (l *JSONL) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.c != nil {
		return l.c.Close()
	}
	return nil
}

type Discard struct{}

func (Discard) Log(Event)    {}
func (Discard) Close() error { return nil }
