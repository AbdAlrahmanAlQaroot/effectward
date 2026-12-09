package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"
)

type State string

const (
	Pending    State = "pending_approval"
	Approved   State = "approved"
	Dispatched State = "dispatched"
	Succeeded  State = "succeeded"
	Failed     State = "failed"
	Unknown    State = "unknown"
	Denied     State = "denied"
)

type Record struct {
	Key          string          `json:"key"`
	Hash         string          `json:"hash"`
	Server       string          `json:"server"`
	Tool         string          `json:"tool"`
	State        State           `json:"state"`
	Rule         string          `json:"rule,omitempty"`
	Reason       string          `json:"reason,omitempty"`
	Result       json.RawMessage `json:"result,omitempty"`
	Error        string          `json:"error,omitempty"`
	Attempts     int             `json:"attempts"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
	DispatchedAt time.Time       `json:"dispatched_at,omitempty"`
}

type Store interface {
	Get(key string) (Record, bool)
	Put(r Record) error
	List() []Record
	Close() error
}

var ErrClosed = errors.New("store closed")

type Memory struct {
	mu sync.RWMutex
	m  map[string]Record
}

func NewMemory() *Memory {
	return &Memory{m: map[string]Record{}}
}

func (s *Memory) Get(key string) (Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.m[key]
	return r, ok
}

func (s *Memory) Put(r Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[r.Key] = r
	return nil
}

func (s *Memory) List() []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Record, 0, len(s.m))
	for _, r := range s.m {
		out = append(out, r)
	}
	return out
}

func (s *Memory) Close() error { return nil }

type File struct {
	*Memory
	fmu    sync.Mutex
	f      *os.File
	closed bool
}

func OpenFile(path string) (*File, error) {
	mem := NewMemory()
	if in, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(in)
		sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
		for sc.Scan() {
			var r Record
			if json.Unmarshal(sc.Bytes(), &r) == nil && r.Key != "" {
				mem.m[r.Key] = r
			}
		}
		in.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &File{Memory: mem, f: f}, nil
}

func (s *File) Put(r Record) error {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	if s.closed {
		return ErrClosed
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if _, err := s.f.Write(append(b, '\n')); err != nil {
		return err
	}
	if err := s.f.Sync(); err != nil {
		return err
	}
	return s.Memory.Put(r)
}

func (s *File) Close() error {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.f.Close()
}
