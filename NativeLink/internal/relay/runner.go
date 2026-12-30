package relay

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"cakenet.local/link/internal/link"
	"github.com/openziti/sdk-golang/ziti"
	"github.com/sirupsen/logrus"
)

// Only enrollment receipts (not Ziti private keys) survive an unclean exit.
// While the network is running it is the sole writer of the encrypted pair.
type Runner struct {
	api      *api
	label    string
	server   bool
	pending  string
	remember func(string) error
	state    atomic.Value
}

func New(key, pair string, server bool, pending string, save func(string) error) *Runner {
	r := &Runner{api: newAPI(key), label: pair, server: server, pending: pending, remember: save}
	r.state.Store("standby")
	return r
}
func (r *Runner) Status() string { return r.state.Load().(string) }

// Pending is read by the owner only after Network.Stop has joined Run.
func (r *Runner) Pending() string { return r.pending }
func (r *Runner) clean() error {
	if r.pending == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// zrok's disable tears down this environment's shares and frontends.
	first, stop := context.WithTimeout(ctx, 4500*time.Millisecond)
	err := r.api.disable(first, r.pending)
	stop()
	if err != nil && !r.api.absent(ctx, r.pending) {
		if err = r.api.disable(ctx, r.pending); err != nil {
			return err
		}
	}
	if r.remember("") != nil {
		return offline
	}
	r.pending = ""
	return nil
}
func (r *Runner) Run(ctx context.Context, n *link.Node) {
	defer r.api.client.CloseIdleConnections()
	// Keep the SDK's controller and edge diagnostics out of desktop logs.
	logrus.SetOutput(io.Discard)
	delay := 4 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if r.pending != "" {
			r.state.Store("cleanup")
			if r.clean() != nil {
				delay = 30 * time.Second
				continue
			}
		}
		if n.Present("direct") {
			r.state.Store("standby")
			delay = 3 * time.Second
			continue
		}
		r.state.Store("starting")
		started := time.Now()
		err := r.session(ctx, n)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > time.Minute {
			delay = 4 * time.Second
		}
		switch {
		case r.pending != "":
			r.state.Store("cleanup")
			delay = 30 * time.Second
		case err == waiting:
			r.state.Store("waiting")
			delay = 6 * time.Second
		case err == unauthorized:
			r.state.Store("account")
			delay = time.Minute
		case err == nil:
			r.state.Store("starting")
			delay = 3 * time.Second
		default:
			r.state.Store("retry")
			delay = min(max(delay*2, 6*time.Second), 45*time.Second)
		}
	}
}
func (r *Runner) session(ctx context.Context, n *link.Node) error {
	if r.pending != "" {
		return offline
	}
	var token string
	var e error
	label := r.label
	host := "CakeNet Mac"
	if !r.server {
		token, e = r.api.discover(ctx, label)
		if e != nil {
			return e
		}
		label += "-client"
		host = "CakeNet Windows"
	}
	if ctx.Err() != nil || n.Present("direct") {
		return nil
	}
	var env environment
	// Give a started POST a short chance to return its receipt during exit.
	enroll, cancel := context.WithTimeout(context.WithoutCancel(ctx), 12*time.Second)
	defer cancel()
	grace := context.AfterFunc(ctx, func() { time.AfterFunc(2200*time.Millisecond, cancel) })
	e = r.api.call(enroll, "enable", map[string]string{"description": label, "host": host}, &env)
	grace()
	if e != nil {
		return e
	}
	if !idPattern.MatchString(env.Identity) {
		return invalid
	}
	r.pending = env.Identity
	defer r.clean()
	if r.remember(env.Identity) != nil || ctx.Err() != nil {
		return offline
	}
	if r.server {
		token, e = r.api.create(ctx, env.Identity)
	} else {
		e = r.api.access(ctx, env.Identity, token)
	}
	if e != nil {
		return e
	}
	cfg, err := config(env.Cfg)
	if err != nil {
		return invalid
	}
	edge, err := ziti.NewContext(cfg)
	if err != nil {
		return offline
	}
	defer edge.Close()
	// Blocking SDK calls may outlive the UI's cancellation deadline. The SDK
	// context is closed on cancellation and any late socket is discarded.
	return r.bridge(ctx, n, edge, token)
}
func config(raw string) (*ziti.Config, error) {
	var c ziti.Config
	if json.Unmarshal([]byte(raw), &c) != nil {
		return nil, invalid
	}
	// An enrollment must contain inline material. Never resolve key filenames,
	// engine URLs, or additional server credentials from a remote response.
	for _, v := range []string{c.ID.Key, c.ID.Cert, c.ID.CA} {
		if !strings.HasPrefix(v, "pem:") {
			return nil, invalid
		}
	}
	if c.ID.ServerCert != "" || c.ID.ServerKey != "" || len(c.ID.AltServerCerts) > 0 || c.ZtAPI == "" {
		return nil, invalid
	}
	for _, s := range append([]string{c.ZtAPI}, c.ZtAPIs...) {
		u, e := url.Parse(s)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return nil, invalid
		}
	}
	return &c, nil
}
func (r *Runner) bridge(ctx context.Context, n *link.Node, edge ziti.Context, token string) error {
	// If the peer connects directly while discovery is in progress, release
	// the idle backend. Already authenticated streams retain their session.
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan net.Conn)
	go func() {
		var c net.Conn
		if r.server {
			l, err := edge.ListenWithOptions(token, &ziti.ListenOptions{ConnectTimeout: 20 * time.Second, WaitForNEstablishedListeners: 1})
			if err == nil {
				defer l.Close()
				r.state.Store("waiting")
				stop := context.AfterFunc(ctx, func() { l.Close() })
				defer stop()
				c, _ = l.Accept()
			}
		} else {
			c, _ = edge.DialWithOptions(token, &ziti.DialOptions{ConnectTimeout: 20 * time.Second})
		}
		select {
		case result <- c:
			if r.server && c != nil {
				<-ctx.Done()
			}
		case <-ctx.Done():
			if c != nil {
				c.Close()
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if n.Present("direct") {
				return nil
			}
			continue
		case c := <-result:
			if c == nil {
				return offline
			}
			r.state.Store("authenticating")
			return n.Attach(ctx, c, "zrok")
		}
	}
}
