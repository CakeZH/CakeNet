package main

import (
	"archive/zip"
	"bytes"
	"testing"
)

func TestBundle(t *testing.T) {
	p, e := bundleInfo("0.12.0-preview.1")
	if e != nil || !bytes.Contains(p, []byte("<string>0.12.0</string>")) || !bytes.Contains(p, []byte("NSLocalNetworkUsageDescription")) || !bytes.Contains(p, []byte("<string>13.0</string>")) {
		t.Fatal("bundle")
	}
	for _, v := range []string{"", "../../0.1.0", "1.2", "0.12.0-preview.0", "0.12.0<tag>"} {
		if _, e := bundleInfo(v); e == nil {
			t.Fatal("bad version", v)
		}
	}
	file := part{exe, []byte("code"), 0755}
	data, e := pack([]part{file, {plist, p, 0644}})
	if e != nil {
		t.Fatal(e)
	}
	z, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil || len(z.File) != 2 || z.File[0].Mode() != 0755 || z.File[1].Mode() != 0644 || z.File[0].Name != exe || z.File[1].Name != plist {
		t.Fatal("permissions")
	}
	for _, files := range [][]part{nil, {file, file}, {{"../untrusted", p, 0644}}, {{"file\\outside", p, 0644}}, {{"", p, 0644}}, {{exe, nil, 0755}}, {{exe, p, 0777}}} {
		if _, e := pack(files); e == nil {
			t.Fatal("invalid input")
		}
	}
	if _, e := universal([]byte("invalid"), nil); e == nil {
		t.Fatal("bad architecture")
	}
	for _, b := range [][]byte{nil, {0, 0, 1, 0, 1, 0}, make([]byte, 35)} {
		if _, e := icns(b); e == nil {
			t.Fatal("bad icon")
		}
	}
}
