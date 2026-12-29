// Package dropgate adds a local, short-lived consent check before the
// unmodified Taildrop authorization and transfer checks. Default is closed.
package dropgate

import (
	"net/http"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
)

const Window = 10 * time.Minute
const MaxFile int64 = 2 << 30

var until atomic.Pointer[time.Time]
var busy atomic.Bool

func Set(enabled bool) {
	if !enabled {
		until.Store(nil)
		return
	}
	end := time.Now().Add(Window)
	until.Store(&end)
}
func Seconds() int {
	if end := until.Load(); end != nil {
		return max(0, int(time.Until(*end).Seconds()))
	}
	return 0
}
func SafeName(name string) bool {
	if name == "" || len(name) > 255 || strings.TrimSpace(name) != name || strings.HasSuffix(name, ".") || name == "-" ||
		strings.ContainsAny(name, "<>:\"/\\|?*") {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// Apply only to the upstream incoming file handler. Restrict the session to
// untagged devices belonging to this same user, even on shared tailnets.
func Begin(sameUser bool, w http.ResponseWriter, r *http.Request) (func(), bool) {
	if !sameUser || Seconds() == 0 {
		http.Error(w, "receipt closed", http.StatusForbidden)
		return nil, false
	}
	name, ok := strings.CutPrefix(r.URL.Path, "/v0/put/")
	if !ok || !SafeName(name) {
		http.Error(w, "invalid name", http.StatusBadRequest)
		return nil, false
	}
	if r.Method != "PUT" {
		return func() {}, true
	}
	if r.ContentLength > MaxFile {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return nil, false
	}
	if !busy.CompareAndSwap(false, true) {
		http.Error(w, "busy", http.StatusConflict)
		return nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxFile)
	return func() { busy.Store(false) }, true
}
