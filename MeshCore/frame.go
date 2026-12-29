package main

import (
	"io"
	"sync"
)

// net/http may finish a rejected response while the body writer is still
// active. A command boundary belongs to one reader even on that error path.
type frame struct {
	mu    sync.Mutex
	body  io.LimitedReader
	ended bool
}

func (f *frame) Read(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ended {
		return 0, io.EOF
	}
	return f.body.Read(b)
}
func (f *frame) finish() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ended = true
	if f.body.N == 0 {
		return nil
	}
	_, _ = io.Copy(io.Discard, &f.body)
	if f.body.N != 0 {
		return io.ErrUnexpectedEOF
	}
	return noPeer
}
