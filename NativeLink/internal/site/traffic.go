package site

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"cakenet.local/link/internal/link"
	"cakenet.local/link/internal/trust"
)

func bridge(ctx context.Context, a, b net.Conn) {
	defer a.Close()
	defer b.Close()
	end := make(chan struct{}, 2)
	pump := func(dst, src net.Conn) { io.CopyBuffer(dst, src, make([]byte, 32<<10)); end <- struct{}{} }
	go pump(a, b)
	go pump(b, a)
	select {
	case <-ctx.Done():
	case <-end:
	}
}

// Only parse a bounded ClientHello with the standard TLS stack. Writes
// (including any local TLS alerts) are discarded. We have no site key and
// never complete the handshake. The browser verifies the actual server.
type hello struct {
	net.Conn
	reader io.Reader
}

func (h *hello) Read(p []byte) (int, error)  { return h.reader.Read(p) }
func (h *hello) Write(p []byte) (int, error) { return len(p), nil }
func (s Site) clientHello(ctx context.Context, client net.Conn) ([]byte, error) {
	var saved bytes.Buffer
	if client.SetReadDeadline(time.Now().Add(9*time.Second)) != nil {
		return nil, Err
	}
	defer client.SetReadDeadline(time.Time{})
	r := io.TeeReader(io.LimitReader(client, 64<<10), &saved)
	matched := false
	check := tls.Server(&hello{client, r}, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(in *tls.ClientHelloInfo) (*tls.Config, error) {
			matched = (trust.PrivateIP(s.Host) && in.ServerName == "") || (!trust.PrivateIP(s.Host) && strings.EqualFold(in.ServerName, s.Host))
			return nil, Err
		},
	})
	check.HandshakeContext(ctx)
	if !matched || saved.Len() == 0 || saved.Len() >= (64<<10) {
		return nil, Err
	}
	return saved.Bytes(), nil
}

func webRequest(s Site, r *http.Request, fromBrowser bool) bool {
	if !s.Matches(r.Host) || r.URL.User != nil || r.URL.Opaque != "" || r.ProtoMajor != 1 || r.URL.Fragment != "" || !strings.HasPrefix(r.URL.Path, "/") {
		return false
	}
	if fromBrowser {
		if r.URL.Scheme != "http" || !s.Matches(r.URL.Host) || !r.URL.IsAbs() {
			return false
		}
	} else if r.URL.IsAbs() || r.URL.Host != "" || !strings.HasPrefix(r.RequestURI, "/") {
		return false
	}
	switch r.Method {
	case "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE":
	default:
		return false
	}
	if u := r.Header.Get("Upgrade"); u != "" && !strings.EqualFold(u, "websocket") {
		return false
	}
	return true
}
func forwardHTTP(s Site, dial link.Dial) *httputil.ReverseProxy {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != s.Address() {
				return nil, Err
			}
			limit, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			return dial(limit)
		},
		DisableCompression:     true,
		DisableKeepAlives:      true,
		MaxConnsPerHost:        12,
		ResponseHeaderTimeout:  90 * time.Second,
		MaxResponseHeaderBytes: 128 << 10,
	}
	return &httputil.ReverseProxy{
		Transport: transport,
		ErrorLog:  log.New(io.Discard, "", 0),
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme = "http"
			r.Out.URL.Host = s.Authority()
			r.Out.Host = s.Authority()
			r.Out.Header.Del("Proxy-Authorization")
			r.Out.Header.Del("Proxy-Connection")
			r.Out.Header.Del("X-Real-IP")
			r.Out.Header.Del("X-Original-URL")
			r.Out.Header.Del("X-Rewrite-URL")
		},
		ModifyResponse: func(r *http.Response) error {
			r.Header.Del("Alt-Svc")
			r.Header.Del("Proxy-Authenticate")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, e error) {
			http.Error(w, "CakeNet · 此网页暂时不可用", http.StatusBadGateway)
		},
	}
}
func server(ctx context.Context, handler http.Handler) *http.Server {
	return &http.Server{
		Handler: handler, BaseContext: func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 35 * time.Second, MaxHeaderBytes: 64 << 10,
		ErrorLog: log.New(io.Discard, "", 0),
	}
}

// single exposes a pre-authenticated stream to net/http, never a TCP port.
type single struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
	used   bool
}

func (l *single) Accept() (net.Conn, error) {
	if l.used {
		<-l.closed
		return nil, net.ErrClosed
	}
	l.used = true
	return l, nil
}
func (l *single) Addr() net.Addr { return l.LocalAddr() }
func (l *single) Close() error {
	l.once.Do(func() { close(l.closed); l.Conn.Close() })
	return nil
}
func (s Site) Serve(dial link.Dial) link.Handler {
	proxy := forwardHTTP(s, dial)
	return func(ctx context.Context, c net.Conn) {
		if s.Scheme == "https" {
			h, err := s.clientHello(ctx, c)
			if err != nil {
				return
			}
			limit, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			backend, err := dial(limit)
			if err != nil {
				return
			}
			defer backend.Close()
			backend.SetWriteDeadline(time.Now().Add(8 * time.Second))
			if _, err = backend.Write(h); err != nil {
				return
			}
			backend.SetWriteDeadline(time.Time{})
			bridge(ctx, c, backend)
			return
		}
		ln := &single{Conn: c, closed: make(chan struct{})}
		closeOnCancel := context.AfterFunc(ctx, func() { ln.Close() })
		defer closeOnCancel()
		srv := server(ctx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !webRequest(s, r, false) {
				http.Error(w, "Forbidden", 403)
				return
			}
			proxy.ServeHTTP(w, r)
		}))
		srv.Serve(ln)
	}
}

// A browser entry serves one approved origin on a randomly assigned
// loopback port. It does not resolve names, follow redirects, accept an
// origin-form browser request, or connect to a browser-supplied address.
type Entry struct {
	Address string
	stop    context.CancelFunc
	done    chan struct{}
	expires time.Time
}

func (e *Entry) Close() { e.stop(); <-e.done }
func (e *Entry) Alive() bool {
	select {
	case <-e.done:
		return false
	default:
		return time.Now().UTC().Before(e.expires)
	}
}

type callerKey struct{}

func (s Site) Entry(parent context.Context, dial link.Dial, admit func(net.Conn) bool) (*Entry, error) {
	if admit == nil || dial == nil {
		return nil, Err
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return nil, e
	}
	// Also expire a disconnected local window if the peer can no longer
	// deliver its updated service list.
	ctx, cancel := context.WithTimeout(parent, 8*time.Hour)
	entry := &Entry{ln.Addr().String(), cancel, make(chan struct{}), time.Now().UTC().Add(8 * time.Hour)}
	pool := make(chan struct{}, 20)
	httpProxy := forwardHTTP(s, dial)
	srv := server(ctx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case pool <- struct{}{}:
			defer func() { <-pool }()
		default:
			http.Error(w, "Busy", 503)
			return
		}
		owner, ok := r.Context().Value(callerKey{}).(func() bool)
		if !ok || !entry.Alive() || !owner() {
			http.Error(w, "CakeNet · 请在获准的独立窗口中打开", 403)
			return
		}
		if s.Scheme == "http" && webRequest(s, r, true) {
			httpProxy.ServeHTTP(w, r)
			return
		}
		if s.Scheme != "https" || r.Method != "CONNECT" || !strings.EqualFold(r.RequestURI, s.Address()) || !strings.EqualFold(r.Host, s.Address()) || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.ProtoMajor != 1 {
			http.Error(w, "CakeNet · 只允许已共享的网站", 403)
			return
		}
		limit, finish := context.WithTimeout(ctx, 10*time.Second)
		defer finish()
		stream, err := dial(limit)
		if err != nil {
			http.Error(w, "CakeNet · 设备未连接或授权已关闭", 502)
			return
		}
		defer stream.Close()
		b, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer b.Close()
		if rw.Reader.Buffered() != 0 {
			return
		}
		if _, err = io.WriteString(b, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		bridge(ctx, b, stream)
	}))
	// The local browser or its own network child must own this exact
	// established TCP connection. Admission is cached for this socket only.
	srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, callerKey{}, sync.OnceValue(func() bool { return admit(c) }))
	}
	go func() {
		defer close(entry.done)
		defer cancel()
		stop := context.AfterFunc(ctx, func() { srv.Close(); ln.Close() })
		defer stop()
		srv.Serve(ln)
	}()
	return entry, nil
}
