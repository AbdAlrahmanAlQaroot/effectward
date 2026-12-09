package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AbdAlrahmanAlQaroot/effectward/internal/audit"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/engine"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/policy"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/proxy"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/server"
	"github.com/AbdAlrahmanAlQaroot/effectward/internal/store"
)

const usage = `effectward: side-effect guard for agent tool calls

usage:
  effectward serve  --policy FILE [--listen ADDR] [--state FILE] [--audit FILE] [--dispatch-timeout DUR]
  effectward proxy  --policy FILE --server-name NAME [--listen ADDR] [--state FILE] [--audit FILE] [--call-timeout DUR] -- COMMAND [ARGS...]
  effectward check  --policy FILE
`

type common struct {
	policy  string
	state   string
	audit   string
	listen  string
	timeout time.Duration
}

func (c *common) bind(fs *flag.FlagSet, defListen string) {
	fs.StringVar(&c.policy, "policy", "", "policy YAML file")
	fs.StringVar(&c.state, "state", "", "idempotency store file (default in-memory)")
	fs.StringVar(&c.audit, "audit", "", "audit log file (JSONL)")
	fs.StringVar(&c.listen, "listen", defListen, "HTTP listen address")
	fs.DurationVar(&c.timeout, "dispatch-timeout", 30*time.Second, "time after dispatch before a call becomes unknown")
}

func (c *common) build() (*engine.Engine, func(), error) {
	if c.policy == "" {
		return nil, nil, errors.New("--policy is required")
	}
	p, err := policy.Load(c.policy)
	if err != nil {
		return nil, nil, err
	}
	var st store.Store = store.NewMemory()
	if c.state != "" {
		st, err = store.OpenFile(c.state)
		if err != nil {
			return nil, nil, err
		}
	}
	var al audit.Logger = audit.Discard{}
	if c.audit != "" {
		al, err = audit.Open(c.audit)
		if err != nil {
			return nil, nil, err
		}
	}
	e := engine.New(p, st, al)
	e.DispatchTimeout = c.timeout
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if np, err := policy.Load(c.policy); err == nil {
				e.SetPolicy(np)
			}
		}
	}()
	return e, func() { st.Close(); al.Close() }, nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "proxy":
		err = runProxy(os.Args[2:])
	case "check":
		err = runCheck(os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "effectward:", err)
		os.Exit(1)
	}
}

func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	file := fs.String("policy", "", "policy YAML file")
	fs.Parse(args)
	p, err := policy.Load(*file)
	if err != nil {
		return err
	}
	fmt.Printf("ok: %d rules, default %s\n", len(p.Rules), p.Default)
	for _, w := range p.Lint() {
		fmt.Println("warning:", w)
	}
	return nil
}

func serveHTTP(ctx context.Context, addr string, e *engine.Engine) (func(), error) {
	srv := &http.Server{Addr: addr, Handler: server.New(e), ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		return nil, err
	case <-time.After(100 * time.Millisecond):
	}
	return func() {
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}, nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	var c common
	c.bind(fs, "127.0.0.1:8787")
	fs.Parse(args)
	e, closeFn, err := c.build()
	if err != nil {
		return err
	}
	defer closeFn()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				e.Sweep()
			}
		}
	}()
	shutdown, err := serveHTTP(ctx, c.listen, e)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "effectward listening on", c.listen)
	<-ctx.Done()
	shutdown()
	return nil
}

func runProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	var c common
	c.bind(fs, "")
	name := fs.String("server-name", "", "server name matched by policy rules")
	callTimeout := fs.Duration("call-timeout", 30*time.Second, "time to wait for a tool response before marking the call unknown")
	fs.Parse(args)
	rest := fs.Args()
	if len(rest) == 0 {
		return errors.New("missing server command after --")
	}
	c.timeout = *callTimeout
	e, closeFn, err := c.build()
	if err != nil {
		return err
	}
	defer closeFn()
	if c.listen != "" {
		shutdown, err := serveHTTP(context.Background(), c.listen, e)
		if err != nil {
			return err
		}
		defer shutdown()
	}
	p := proxy.New(proxy.Config{ServerName: *name, CallTimeout: *callTimeout, Engine: e, Stderr: os.Stderr})
	return p.Run(context.Background(), os.Stdin, os.Stdout, rest[0], rest[1:]...)
}
