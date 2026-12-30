package main

import (
	"cakenet.local/link/internal/trust"
	"encoding/json"
	"errors"
	"github.com/go-macos/keychain"
)

const keychainName = "CakeNet Direct"
const account = "device-pair.v1"

func (s settings) save(_ string) error {
	if !s.valid() {
		return badState
	}
	data, e := json.Marshal(s)
	if e != nil {
		return badState
	}
	defer clear(data)
	if keychain.Set(keychainName, account, data) != nil {
		return badState
	}
	return nil
}
func load(dir string) (settings, error) {
	raw, e := keychain.Get(keychainName, account)
	if errors.Is(e, keychain.ErrNotFound) {
		id, e := trust.New(trust.Device)
		if e != nil {
			return settings{}, badState
		}
		s := settings{Identity: id}
		return s, s.save(dir)
	}
	defer clear(raw)
	var s settings
	if e != nil || len(raw) > maxState || json.Unmarshal(raw, &s) != nil || !s.valid() {
		return settings{}, badState
	}
	return s, nil
}
