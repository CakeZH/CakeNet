package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"tailscale.com/ipn"
)

// This store never asks the installed client for its keys. All ipn values,
// including the machine and node identities, are protected as a single blob.
type localStore struct {
	mu      sync.Mutex
	path    string
	records map[ipn.StateKey][]byte
}

const maxState = 16 << 20

var badState = errors.New("state unavailable")

func dpapi(b []byte, protect bool) ([]byte, error) {
	if len(b) == 0 || len(b) > maxState {
		return nil, badState
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	runtime.KeepAlive(b)
	if err != nil || out.Data == nil {
		return nil, badState
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	data := unsafe.Slice(out.Data, int(out.Size))
	defer clear(data)
	if len(data) == 0 || len(data) > maxState {
		return nil, badState
	}
	return bytes.Clone(data), nil
}

func openStore(dir string) (*localStore, error) {
	s := &localStore{path: filepath.Join(dir, "device.dpapi"), records: make(map[ipn.StateKey][]byte)}
	info, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxState {
		return nil, badState
	}
	f, err := os.Open(s.path)
	if err != nil {
		return nil, badState
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, maxState+1))
	if err != nil {
		return nil, badState
	}
	plain, err := dpapi(buf, false)
	if err != nil {
		return nil, badState
	}
	defer clear(plain)
	if json.Unmarshal(plain, &s.records) != nil || s.records == nil {
		return nil, badState
	}
	return s, nil
}
func (s *localStore) ReadState(id ipn.StateKey) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.records[id]
	if !ok {
		return nil, ipn.ErrStateNotExist
	}
	return bytes.Clone(v), nil
}
func (s *localStore) WriteState(id ipn.StateKey, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	values := make(map[ipn.StateKey][]byte, len(s.records)+1)
	for k, v := range s.records {
		if k != id {
			values[k] = v
		}
	}
	if value != nil {
		values[id] = bytes.Clone(value)
	}
	plain, err := json.Marshal(values)
	if err != nil {
		return badState
	}
	defer clear(plain)
	cipher, err := dpapi(plain, true)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), "device-*.part")
	if err != nil {
		return badState
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(cipher); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil || os.Rename(f.Name(), s.path) != nil {
		return badState
	}
	clear(s.records[id])
	s.records = values
	return nil
}
