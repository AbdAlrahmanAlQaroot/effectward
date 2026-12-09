package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMemoryPutGetList(t *testing.T) {
	s := NewMemory()
	if _, ok := s.Get("a"); ok {
		t.Fatal("unexpected")
	}
	s.Put(Record{Key: "a", State: Pending})
	s.Put(Record{Key: "a", State: Approved})
	s.Put(Record{Key: "b", State: Denied})
	r, ok := s.Get("a")
	if !ok || r.State != Approved {
		t.Fatal(r)
	}
	if len(s.List()) != 2 {
		t.Fatal(s.List())
	}
	if s.Close() != nil {
		t.Fatal("close")
	}
}

func TestFileReloadKeepsLatestRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.jsonl")
	s, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Put(Record{Key: "a", State: Dispatched, Attempts: 1})
	s.Put(Record{Key: "a", State: Succeeded, Attempts: 1, Result: []byte(`{"id":1}`)})
	s.Put(Record{Key: "b", State: Pending})
	s.Close()

	s2, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	a, ok := s2.Get("a")
	if !ok || a.State != Succeeded || string(a.Result) != `{"id":1}` {
		t.Fatal(a)
	}
	if len(s2.List()) != 2 {
		t.Fatal(s2.List())
	}
}

func TestFileSkipsCorruptLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.jsonl")
	os.WriteFile(path, []byte("not json\n{\"key\":\"a\",\"state\":\"denied\"}\n{\"state\":\"x\"}\n"), 0o600)
	s, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if len(s.List()) != 1 {
		t.Fatal(s.List())
	}
	if r, _ := s.Get("a"); r.State != Denied {
		t.Fatal(r)
	}
}

func TestFilePutAfterCloseFails(t *testing.T) {
	s, err := OpenFile(filepath.Join(t.TempDir(), "state.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if err := s.Put(Record{Key: "a"}); err != ErrClosed {
		t.Fatal(err)
	}
	if s.Close() != nil {
		t.Fatal("double close")
	}
}

func TestOpenFileBadPath(t *testing.T) {
	if _, err := OpenFile(filepath.Join(t.TempDir(), "missing", "state.jsonl")); err == nil {
		t.Fatal("expected error")
	}
}
