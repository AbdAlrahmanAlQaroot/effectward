package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/AbdAlrahmanAlQaroot/effectward/internal/engine"
)

type completeRequest struct {
	Key    string          `json:"key"`
	Status string          `json:"status"`
	Result json.RawMessage `json:"result"`
	Error  string          `json:"error"`
}

type decideRequest struct {
	Key    string         `json:"key"`
	Server string         `json:"server"`
	Tool   string         `json:"tool"`
	Args   map[string]any `json:"args"`
}

func New(e *engine.Engine) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		write(w, 200, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/decide", func(w http.ResponseWriter, r *http.Request) {
		var req decideRequest
		if !read(w, r, &req) {
			return
		}
		d := e.Evaluate(req.Server, req.Tool, req.Args)
		write(w, 200, d)
	})
	mux.HandleFunc("POST /v1/calls/begin", func(w http.ResponseWriter, r *http.Request) {
		var req engine.BeginRequest
		if !read(w, r, &req) {
			return
		}
		resp, err := e.Begin(req)
		if err != nil {
			fail(w, err)
			return
		}
		code := 200
		if resp.Outcome == engine.OutcomeConflict {
			code = 409
		}
		write(w, code, resp)
	})
	mux.HandleFunc("POST /v1/calls/complete", func(w http.ResponseWriter, r *http.Request) {
		var req completeRequest
		if !read(w, r, &req) {
			return
		}
		rec, err := e.Complete(req.Key, req.Status, req.Result, req.Error)
		if err != nil {
			fail(w, err)
			return
		}
		write(w, 200, rec)
	})
	mux.HandleFunc("GET /v1/calls", func(w http.ResponseWriter, r *http.Request) {
		write(w, 200, e.Pending())
	})
	mux.HandleFunc("GET /v1/calls/{key}", func(w http.ResponseWriter, r *http.Request) {
		rec, ok := e.Get(r.PathValue("key"))
		if !ok {
			fail(w, engine.ErrNotFound)
			return
		}
		write(w, 200, rec)
	})
	mux.HandleFunc("POST /v1/calls/{key}/{action}", func(w http.ResponseWriter, r *http.Request) {
		action := r.PathValue("action")
		if action != "approve" && action != "deny" && action != "resolve" {
			fail(w, engine.ErrNotFound)
			return
		}
		var res engine.Resolution
		if r.ContentLength != 0 && !read(w, r, &res) {
			return
		}
		res.Action = action
		rec, err := e.Resolve(r.PathValue("key"), res)
		if err != nil {
			fail(w, err)
			return
		}
		write(w, 200, rec)
	})
	return mux
}

func read(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		write(w, 400, map[string]string{"error": "invalid json: " + err.Error()})
		return false
	}
	return true
}

func write(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	code := 500
	switch {
	case errors.Is(err, engine.ErrNotFound):
		code = 404
	case errors.Is(err, engine.ErrState):
		code = 409
	case strings.Contains(err.Error(), "required"), strings.Contains(err.Error(), "must be"), strings.Contains(err.Error(), "action"):
		code = 400
	}
	write(w, code, map[string]string{"error": err.Error()})
}
