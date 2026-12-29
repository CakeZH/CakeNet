package dropgate

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLocalConsent(t *testing.T) {
	Set(false)
	defer Set(false)
	request := func() *http.Request {
		return httptest.NewRequest("PUT", "/v0/put/example.txt", strings.NewReader("ok"))
	}
	attempt := func(same bool, r *http.Request) (func(), bool) { return Begin(same, httptest.NewRecorder(), r) }
	if _, ok := attempt(true, request()); ok {
		t.Fatal("default open")
	}
	Set(true)
	if Seconds() < 590 || Seconds() > 600 {
		t.Fatal("time bound")
	}
	if _, ok := attempt(false, request()); ok {
		t.Fatal("different owner")
	}
	r := request()
	r.ContentLength = MaxFile + 1
	if _, ok := attempt(true, r); ok {
		t.Fatal("unbounded receive")
	}
	done, ok := attempt(true, request())
	if !ok {
		t.Fatal("consent lost")
	}
	if _, ok = attempt(true, request()); ok {
		t.Fatal("overlapping incoming file")
	}
	done()
	past := time.Now().Add(-time.Second)
	until.Store(&past)
	if _, ok = attempt(true, request()); ok {
		t.Fatal("expired consent")
	}
	for _, bad := range []string{"", "../oops", "a\\b", "x:y", "x\u202e.jpg", "a. ", "bad\x00"} {
		if SafeName(bad) {
			t.Fatal("malformed name")
		}
	}
}
