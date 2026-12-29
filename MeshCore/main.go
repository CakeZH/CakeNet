// CakeNet's private Tailscale host. The host is an ordinary, per-user child
// process. Only the owning application has its stdin/stdout handles.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cakenet.local/meshcore/dropgate"
	"tailscale.com/client/local"
	_ "tailscale.com/feature/taildrop"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

type request struct {
	Pid                                   uint32
	Birth                                 int64
	Op, Peer, Address, Self, Name, Broker string
	Owner, Size                           int64
	Enable                                bool
}
type result map[string]any
type service struct {
	orca    *orcaSession
	ssh     *sshSession
	dir     string
	server  *tsnet.Server
	client  *local.Client
	desktop desktopSession
}

func makeServer(dir, hostname string) (*tsnet.Server, error) {
	store, err := openStore(dir)
	if err != nil {
		return nil, err
	}
	return &tsnet.Server{Dir: dir, Hostname: hostname, Store: store, Logf: logger.Discard, UserLogf: logger.Discard}, nil
}
func (m *service) start() error {
	if m.server != nil {
		return noPeer
	}
	srv, err := makeServer(m.dir, "cakenet")
	if err != nil {
		return err
	}
	lc, err := srv.LocalClient()
	if err != nil {
		srv.Close()
		return err
	}
	m.server, m.client = srv, lc
	return nil
}
func (m *service) stop() {
	m.stopSSH()
	m.stopOrca()
	dropgate.Set(false)
	m.desktop.stop()
	if m.server != nil {
		m.server.Close()
		m.server = nil
		m.client = nil
	}
}
func reply(out io.Writer, r result) error {
	return json.NewEncoder(out).Encode(r)
}
func validIdentity(lc *local.Client, ctx context.Context, q request) bool {
	s, err := lc.StatusWithoutPeers(ctx)
	return err == nil && s.BackendState == "Running" && live(s.Self) && string(s.Self.ID) == q.Self && int64(s.Self.UserID) == q.Owner
}
func (m *service) process(q request, in *bufio.Reader, out io.Writer) (result, error) {
	ok := result{"ok": true}
	if q.Op == "probe" {
		return result{"ok": true, "protocol": 1, "orca": true, "ssh": true, "routeRefresh": true, "version": "1.106.8", "running": m.server != nil}, nil
	}
	if q.Op == "start" {
		if err := m.start(); err != nil {
			return nil, err
		}
		return ok, nil
	}
	if q.Op == "stop" {
		m.stop()
		return ok, nil
	}
	lc := m.client
	if lc == nil {
		return nil, noPeer
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	switch q.Op {
	case "status":
		st, err := lc.Status(ctx)
		if err != nil {
			return nil, err
		}
		b := statusView(st)
		b["orca"] = m.orca.status()
		b["ssh"] = m.ssh.status()
		if st.BackendState == "Running" && live(st.Self) {
			b["canReceive"] = st.Self.HasCap(nodecap.FileSharing)
			if !st.Self.HasCap(nodecap.FileSharing) {
				dropgate.Set(false)
			}
			b["seconds"] = dropgate.Seconds()
			if files, err := lc.WaitingFiles(ctx); err == nil {
				b["waiting"] = len(files)
			}
		} else {
			dropgate.Set(false)
		}
		return b, nil
	case "auth":
		st, err := lc.StatusWithoutPeers(ctx)
		if err != nil || st.BackendState != "NeedsLogin" || !loginPattern.MatchString(st.AuthURL) {
			return nil, noPeer
		}
		return result{"ok": true, "url": st.AuthURL}, nil
	case "logout":
		if !validIdentity(lc, ctx, q) {
			return nil, noPeer
		}
		if f, err := lc.WaitingFiles(ctx); err != nil || len(f) > 0 {
			return nil, noPeer
		}
		dropgate.Set(false)
		m.stopSSH()
		m.stopOrca()
		if err := lc.Logout(ctx); err != nil {
			return nil, err
		}
		return ok, nil
	case "routeRefresh":
		// Re-evaluate the Windows default after the protected TUN is installed or
		// removed. Do not log out, restart the node or replace its tsnet listeners.
		sys := m.server.Sys()
		sys.NetMon.Get().Poll()
		transport := sys.MagicSock.Get()
		transport.Rebind()
		transport.ReSTUN("default-route-changed")
		return ok, nil
	case "sshStart":
		return m.sshCommand(ctx, q)
	case "sshStop":
		m.stopSSH()
		return ok, nil
	case "orcaStart":
		return m.orcaCommand(ctx, q), nil
	case "orcaStop":
		m.stopOrca()
		return ok, nil
	case "ping":
		return ping(ctx, lc, q)
	case "send":
		if !dropgate.SafeName(q.Name) || q.Size < 0 {
			return nil, noPeer
		}
		st, err := lc.Status(ctx)
		if err != nil {
			return nil, err
		}
		peer, err := verify(st, q, true)
		if err != nil {
			return nil, err
		}
		if err := reply(out, result{"ok": true, "ready": true}); err != nil {
			return nil, err
		}
		stream := &frame{body: io.LimitedReader{R: in, N: q.Size}}
		sendCtx, done := context.WithTimeout(context.Background(), 12*time.Hour)
		defer done()
		var body io.Reader = stream
		if q.Size == 0 {
			body = bytes.NewReader(nil)
		}
		err = lc.PushFile(sendCtx, tailcfg.StableNodeID(peer.ID), q.Size, q.Name, body)
		if endErr := stream.finish(); endErr != nil {
			return nil, endErr
		}
		return ok, err
	case "receive", "list", "fetch", "remove":
		if !validIdentity(lc, ctx, q) {
			return nil, noPeer
		}
		if q.Op == "receive" {
			if q.Enable {
				st, err := lc.StatusWithoutPeers(ctx)
				if err != nil || !live(st.Self) || !st.Self.HasCap(nodecap.FileSharing) || string(st.Self.ID) != q.Self {
					return nil, noPeer
				}
			}
			dropgate.Set(q.Enable)
			return ok, nil
		}
		files, err := lc.WaitingFiles(ctx)
		if err != nil {
			return nil, err
		}
		if q.Op == "list" {
			return result{"ok": true, "files": files}, nil
		}
		if !dropgate.SafeName(q.Name) || q.Size < 0 {
			return nil, noPeer
		}
		for _, f := range files {
			if f.Name != q.Name || f.Size != q.Size {
				continue
			}
			if q.Op == "remove" {
				return ok, lc.DeleteWaitingFile(ctx, f.Name)
			}
			fileCtx, done := context.WithTimeout(context.Background(), time.Hour)
			defer done()
			reader, length, err := lc.GetWaitingFile(fileCtx, f.Name)
			if err != nil {
				return nil, err
			}
			defer reader.Close()
			if length != q.Size {
				return nil, noPeer
			}
			if err = reply(out, result{"ok": true, "ready": true, "size": length}); err != nil {
				return nil, err
			}
			if _, err = io.CopyN(out, reader, length); err != nil {
				return nil, io.ErrUnexpectedEOF
			}
			return ok, nil
		}
	case "desktop", "accept", "allow", "cancelDesktop":
		return m.desktop.step(ctx, m.server, lc, q)
	}
	return nil, noPeer
}

func (m *service) serve(input io.Reader, out io.Writer) {
	defer m.stop()
	in := bufio.NewReaderSize(input, 16384)
	for {
		line, err := in.ReadSlice('\n')
		if err != nil {
			return
		}
		var q request
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF {
			return
		}
		r, err := m.process(q, in, out)
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return
		}
		if err != nil {
			r = result{"ok": false}
		}
		if reply(out, r) != nil || q.Op == "stop" {
			return
		}
	}
}
func main() {
	if len(os.Args) != 2 || os.Args[1] != "--private-link" {
		return
	}
	log.SetOutput(io.Discard)
	for _, v := range os.Environ() {
		k, _, _ := strings.Cut(v, "=")
		if strings.HasPrefix(strings.ToUpper(k), "TS_") || strings.HasPrefix(strings.ToUpper(k), "TSNET_") || strings.HasPrefix(strings.ToUpper(k), "TAILSCALE_") {
			os.Unsetenv(k)
		}
	}
	cwd, err := os.Getwd()
	if err != nil || !filepath.IsAbs(cwd) {
		return
	}
	svc := service{dir: cwd}
	svc.serve(os.Stdin, os.Stdout)
}
