// Command packmac builds a macOS Universal 2 app from two vetted thin files.
// File modes are explicitly Unix, even when this command runs on Windows.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"image/png"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const base = "CakeNet.app/Contents/"
const exe = base + "MacOS/CakeNet"
const plist = base + "Info.plist"
const icon = base + "Resources/CakeNet.icns"

var release = regexp.MustCompile(`^([0-9]{1,3})\.([0-9]{1,2})\.([0-9]{1,2})(?:-preview\.([1-9][0-9]?))?$`)
var bad = errors.New("invalid build input or archive")
var be = binary.BigEndian
var le = binary.LittleEndian

func bundleInfo(version string) ([]byte, error) {
	v := release.FindStringSubmatch(version)
	if v == nil {
		return nil, bad
	}
	short := strings.Join(v[1:4], ".")
	// A prerelease sequence is numeric in CFBundleVersion. The complete
	// human-readable version remains on the package and in the resources.
	build := v[4]
	if build == "" {
		build = "99"
	}
	patch, _ := strconv.Atoi(v[3])
	minor, _ := strconv.Atoi(v[2])
	major, _ := strconv.Atoi(v[1])
	build = fmt.Sprintf("%d.%d.%s", major*100+minor+1, patch, build)
	data := []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>CFBundleDevelopmentRegion</key><string>zh_CN</string>
<key>CFBundleExecutable</key><string>CakeNet</string>
<key>CFBundleIdentifier</key><string>org.cakenet.direct</string>
<key>CFBundleName</key><string>CakeNet</string>
<key>CFBundleDisplayName</key><string>CakeNet</string>
<key>CFBundleIconFile</key><string>CakeNet.icns</string>
<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>%s</string>
<key>CFBundleVersion</key><string>%s</string>
<key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>LSUIElement</key><true/>
<key>NSHighResolutionCapable</key><true/>
<key>NSLocalNetworkUsageDescription</key><string>CakeNet 在你开启代理时使用临时网络接口，并可通过你选择的本机地址与已配对的 Windows 直连。</string>
</dict>
</plist>
`, short, build))
	if e := xml.Unmarshal(data, new(struct{})); e != nil {
		return nil, e
	}
	return data, nil
}

func icns(ico []byte) ([]byte, error) {
	if len(ico) < 6 || le.Uint32(ico) != 65536 {
		return nil, bad
	}
	count := int(le.Uint16(ico[4:]))
	if count < 1 || count > 64 || 6+count*16 > len(ico) {
		return nil, bad
	}
	images := map[int][]byte{}
	for i := 0; i < count; i++ {
		row := ico[6+i*16:]
		n, off := int(le.Uint32(row[8:])), int(le.Uint32(row[12:]))
		if n < 8 || off < 6+count*16 || off > len(ico) || n > len(ico)-off {
			return nil, bad
		}
		img := ico[off : off+n]
		cfg, e := png.DecodeConfig(bytes.NewReader(img))
		if e != nil || cfg.Width != cfg.Height || byte(cfg.Width) != row[0] || row[0] != row[1] {
			return nil, bad
		}
		images[cfg.Width] = img
	}
	out := []byte("icns\x00\x00\x00\x00")
	for _, m := range []struct {
		tag  string
		size int
	}{{"icp4", 16}, {"icp5", 32}, {"icp6", 64}, {"ic07", 128}, {"ic08", 256}, {"ic11", 32}, {"ic12", 64}, {"ic13", 256}} {
		b := images[m.size]
		if len(b) == 0 {
			return nil, bad
		}
		out = append(out, m.tag...)
		out = be.AppendUint32(out, uint32(len(b)+8))
		out = append(out, b...)
	}
	be.PutUint32(out[4:], uint32(len(out)))
	return out, nil
}

func universal(amd, arm []byte) ([]byte, error) {
	out := be.AppendUint32(nil, 0xcafebabe)
	out = be.AppendUint32(out, 2)
	out = append(out, make([]byte, 40)...)
	for i, b := range [][]byte{amd, arm} {
		f, e := macho.NewFile(bytes.NewReader(b))
		if e != nil {
			return nil, e
		}
		cpu := []macho.Cpu{macho.CpuAmd64, macho.CpuArm64}[i]
		if f.Cpu != cpu || f.Magic != macho.Magic64 || f.Type != macho.TypeExec || len(b) > 128<<20 || f.Section("__text") == nil {
			return nil, bad
		}
		// 16 KiB alignment preserves the original Mach-O load commands and
		// any linker-produced signature for each individual architecture.
		const alignment = 1 << 14
		start := (len(out) + alignment - 1) & ^(alignment - 1)
		h := out[8+20*i : 8+20*(i+1)]
		for j, v := range []uint32{uint32(f.Cpu), f.SubCpu, uint32(start), uint32(len(b)), 14} {
			be.PutUint32(h[4*j:], v)
		}
		out = append(out, make([]byte, start-len(out))...)
		out = append(out, b...)
	}
	fat, e := macho.NewFatFile(bytes.NewReader(out))
	if e != nil || len(fat.Arches) != 2 {
		return nil, bad
	}
	for i, part := range fat.Arches {
		if part.Offset%16384 != 0 || !bytes.Equal(out[part.Offset:part.Offset+part.Size], [][]byte{amd, arm}[i]) {
			return nil, bad
		}
	}
	return out, nil
}

type part struct {
	name string
	data []byte
	mode fs.FileMode
}

func pack(files []part) ([]byte, error) {
	var b bytes.Buffer
	if len(files) == 0 {
		return nil, bad
	}
	w := zip.NewWriter(&b)
	seen := map[string]bool{}
	for _, p := range files {
		h := &zip.FileHeader{Name: p.name, Method: zip.Deflate, Modified: time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)}
		h.SetMode(p.mode)
		if !fs.ValidPath(p.name) || p.name == "." || strings.ContainsAny(p.name, "\\:") || seen[p.name] || len(p.data) == 0 || p.mode != 0644 && p.mode != 0755 {
			return nil, bad
		}
		seen[p.name] = true
		dst, e := w.CreateHeader(h)
		if e != nil {
			return nil, e
		}
		if _, e = dst.Write(p.data); e != nil {
			return nil, e
		}
	}
	if e := w.Close(); e != nil {
		return nil, e
	}
	z, e := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if e != nil || len(z.File) != len(files) {
		return nil, bad
	}
	for i, entry := range z.File {
		ref := files[i]
		if entry.Mode() != ref.mode || entry.Name != ref.name || entry.CreatorVersion>>8 != 3 {
			return nil, bad
		}
		f, e := entry.Open()
		if e != nil {
			return nil, e
		}
		sum := sha256.New()
		_, e = io.Copy(sum, f)
		f.Close()
		check := sha256.Sum256(ref.data)
		if e != nil || !bytes.Equal(check[:], sum.Sum(nil)) {
			return nil, bad
		}
	}
	return b.Bytes(), nil
}

func read(path string, limit int64) ([]byte, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Size() > limit || info.Size() == 0 {
		return nil, bad
	}
	return os.ReadFile(path)
}
func run(version, amd, arm, output string) error {
	info, e := bundleInfo(version)
	if e != nil {
		return e
	}
	a, e := read(amd, 128<<20)
	if e != nil {
		return e
	}
	b, e := read(arm, 128<<20)
	if e != nil {
		return e
	}
	binary, e := universal(a, b)
	if e != nil {
		return e
	}
	ico, e := read("../FlowRoute/UI/Ink.ico", 4<<20)
	if e != nil {
		return e
	}
	ink, e := icns(ico)
	if e != nil {
		return e
	}
	files := []part{{exe, binary, 0755}, {plist, info, 0644}, {icon, ink, 0644}, {base + "Resources/Version.txt", []byte(version + "\n"), 0644}}
	for _, arch := range []struct {
		name, exe string
		cpu       macho.Cpu
	}{{"amd64", amd, macho.CpuAmd64}, {"arm64", arm, macho.CpuArm64}} {
		for _, prefix := range []string{"xray-", "network-"} {
			name := prefix + arch.name
			code, e := read(filepath.Join(filepath.Dir(arch.exe), name), 128<<20)
			if e != nil {
				return e
			}
			f, e := macho.NewFile(bytes.NewReader(code))
			if e != nil || f.Cpu != arch.cpu || f.Type != macho.TypeExec || f.Section("__text") == nil {
				return bad
			}
			digest := sha256.Sum256(code)
			host := a
			if arch.cpu == macho.CpuArm64 {
				host = b
			}
			if !bytes.Contains(host, []byte(hex.EncodeToString(digest[:]))) {
				return bad
			}
			files = append(files, part{base + "Helpers/" + name, code, 0755})
		}
	}
	for _, file := range []string{"LICENSE", "PRIVACY.md", "SECURITY.md", "Licenses/README.md", "Licenses/Xray-MPL-2.0.txt", "Licenses/Domain-List-Community.txt", "Licenses/Embedded-Notices.txt", "docs/DIRECT.md", "docs/MACOS.md"} {
		d, e := read("../"+file, 2<<20)
		if e != nil {
			return e
		}
		files = append(files, part{file, d, 0644})
	}
	data, e := pack(files)
	if e != nil {
		return e
	}
	name := "CakeNet-" + version + "-macOS-universal.zip"
	path := filepath.Join(output, name)
	if e = os.WriteFile(path, data, 0644); e != nil {
		return e
	}
	stored, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(stored, data) {
		return bad
	}
	sum := fmt.Sprintf("%x  %s\n", sha256.Sum256(stored), name)
	if e = os.WriteFile(filepath.Join(output, "SHA256SUMS.txt"), []byte(sum), 0644); e != nil {
		return e
	}
	fmt.Printf("Verified %d entries, Universal 2 package (arm64 + amd64), executable permissions, sizes and checksums\n%s", len(files), sum)
	return nil
}
func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: packmac VERSION AMD64 ARM64 OUT")
		os.Exit(2)
	}
	if e := run(os.Args[1], os.Args[2], os.Args[3], os.Args[4]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
