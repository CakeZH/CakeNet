package main

import (
	"bytes"
	"cakenet.local/link/internal/trust"
	"encoding/json"
	"errors"
	"path/filepath"

	"golang.org/x/sys/windows"
	"os"
	"runtime"
	"unsafe"
)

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

func (s settings) save(dir string) error {
	if !s.valid() {
		return badState
	}
	data, e := json.Marshal(s)
	if e != nil {
		return badState
	}
	defer clear(data)
	sealed, e := dpapi(data, true)
	if e != nil || len(sealed) > maxState {
		return badState
	}
	defer clear(sealed)
	f, e := os.CreateTemp(dir, ".cakenet-*.tmp")
	if e != nil {
		return badState
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(sealed); e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil || closeErr != nil || os.Rename(f.Name(), filepath.Join(dir, "direct.v1")) != nil {
		return badState
	}
	return nil
}
func load(dir string) (settings, error) {
	path := filepath.Join(dir, "direct.v1")
	info, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) {
		id, err := trust.New(trust.Device)
		if err != nil {
			return settings{}, badState
		}
		s := settings{Identity: id}
		return s, s.save(dir)
	}
	if e != nil || !info.Mode().IsRegular() || info.Size() > maxState || info.Size() <= 0 {
		return settings{}, badState
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		return settings{}, badState
	}
	defer clear(raw)
	data, e := dpapi(raw, false)
	if e != nil {
		return settings{}, badState
	}
	defer clear(data)
	var s settings
	if json.Unmarshal(data, &s) != nil || !s.valid() {
		return settings{}, badState
	}
	return s, nil
}
