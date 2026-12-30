// Package relay speaks the zrok v2 private-share API. Only the paired
// device transport crosses this boundary. No application port is exposed.
package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const endpoint = "https://api-v2.zrok.io/api/v2/"
const mime = "application/zrok.v1+json"
const target = "CakeNet-pair"

var (
	offline      = errors.New("unavailable")
	unauthorized = errors.New("account")
	waiting      = errors.New("waiting")
	invalid      = errors.New("response")
	tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_.~-]{8,250}$`)
	idPattern    = regexp.MustCompile(`^[a-zA-Z0-9_.~-]{1,160}$`)
)

func Token(text string) string {
	fields := strings.Fields(text)
	if len(fields) == 3 && (fields[0] == "zrok2" || fields[0] == "zrok2.exe") && fields[1] == "enable" {
		fields = fields[2:]
	}
	if len(fields) != 1 || !tokenPattern.MatchString(fields[0]) {
		return ""
	}
	return fields[0]
}
func Pair(windows, mac string) string {
	sum := sha256.Sum256([]byte("CakeNet-zrok-v1/" + windows + "/" + mac))
	return "CakeNet-" + hex.EncodeToString(sum[:12])
}

type api struct {
	key    string
	client *http.Client
}

func newAPI(key string) *api {
	return &api{key: key, client: &http.Client{Timeout: 18 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 2, IdleConnTimeout: 45 * time.Second, TLSHandshakeTimeout: 10 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}
func (a *api) call(ctx context.Context, op string, body any, out any) error {
	method := http.MethodPost
	var data io.Reader
	if op == "overview" {
		method = http.MethodGet
	} else {
		b, e := json.Marshal(body)
		if e != nil {
			return invalid
		}
		data = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint+op, data)
	if err != nil {
		return invalid
	}
	req.Header.Set("X-TOKEN", a.key)
	req.Header.Set("Accept", mime)
	req.Header.Set("Content-Type", mime)
	resp, err := a.client.Do(req)
	if err != nil {
		return offline
	}
	defer resp.Body.Close()
	if op == "disable" && resp.StatusCode == 404 {
		return nil
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return unauthorized
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return offline
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20+1))
	defer clear(b)
	if err != nil || len(b) > 2<<20 || json.Unmarshal(b, out) != nil {
		return invalid
	}
	return nil
}

type environment struct{ Identity, Cfg string }
type share struct {
	ShareToken, BackendMode, ShareMode, Target string
	CreatedAt                                  int64
}
type overview struct {
	Environments []struct {
		Environment struct{ Description, ZID string }
		Shares      []share
	}
}

// A lost response is ambiguous. Only a valid account overview which no
// longer contains this exact environment confirms prior deletion.
func (a *api) absent(ctx context.Context, id string) bool {
	var v overview
	if a.call(ctx, "overview", nil, &v) != nil || v.Environments == nil {
		return false
	}
	for _, env := range v.Environments {
		if env.Environment.ZID == "" || env.Environment.ZID == id {
			return false
		}
	}
	return true
}

func (a *api) discover(ctx context.Context, label string) (string, error) {
	var v overview
	if e := a.call(ctx, "overview", nil, &v); e != nil {
		return "", e
	}
	var selected share
	for _, env := range v.Environments {
		if env.Environment.Description != label {
			continue
		}
		for _, s := range env.Shares {
			if s.Target == target && s.ShareMode == "private" && s.BackendMode == "tcpTunnel" && idPattern.MatchString(s.ShareToken) && (selected.ShareToken == "" || s.CreatedAt > selected.CreatedAt) {
				selected = s
			}
		}
	}
	if selected.ShareToken == "" {
		return "", waiting
	}
	return selected.ShareToken, nil
}
func (a *api) create(ctx context.Context, id string) (string, error) {
	var resp struct{ ShareToken string }
	err := a.call(ctx, "share", map[string]string{"envZId": id, "shareMode": "private", "backendMode": "tcpTunnel", "target": target, "authScheme": "none", "permissionMode": "closed"}, &resp)
	if err != nil {
		return "", err
	}
	if !idPattern.MatchString(resp.ShareToken) {
		return "", invalid
	}
	return resp.ShareToken, nil
}
func (a *api) access(ctx context.Context, id, token string) error {
	var resp struct{ FrontendToken, BackendMode string }
	if err := a.call(ctx, "access", map[string]string{"envZId": id, "shareToken": token}, &resp); err != nil {
		return err
	}
	if resp.BackendMode != "tcpTunnel" || !idPattern.MatchString(resp.FrontendToken) {
		return invalid
	}
	return nil
}
func (a *api) disable(ctx context.Context, id string) error {
	if !idPattern.MatchString(id) {
		return invalid
	}
	return a.call(ctx, "disable", map[string]string{"identity": id}, nil)
}
