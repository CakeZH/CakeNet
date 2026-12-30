package macproxy

import (
	"context"
	"crypto/rand"
	"fmt"
	"time"
)

// Windows browser-test adapter only. This package is never linked into the
// shipping Windows helper. No device, system setting or external network.
func BrowserFixture(dir string) (*Controller, error) {
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	v, l, e := OpenVault(dir, key)
	if e != nil {
		return nil, e
	}
	b := backend{save: v.save,
		validate: func(ctx context.Context, p []incoming) error {
			if len(p) == 0 {
				return errInput
			}
			return nil
		},
		probe: func(ctx context.Context, items []target, report func(string, int)) {
			for i, t := range items {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Millisecond):
				}
				value := 21 + (i*23)%800
				if i%8 == 0 {
					value = -1
				}
				report(t.ID, value)
			}
		},
		download: func(ctx context.Context, g Group, path []Spec) (parsed, Usage, error) {
			return parsed{Items: []incoming{{Name: "订阅节点", Spec: Spec{Protocol: "socks", Host: "demo.example.test", Port: 443, Header: "none", Network: "raw", Security: "none"}}}}, Usage{Total: 5 << 30}, nil
		},
		run: func(ctx context.Context, hops []Spec, p Policy, notify report) string {
			notify("on", "已开启")
			<-ctx.Done()
			return ""
		},
		copy: func(context.Context, string) error { return nil }, app: func(context.Context) string { return "/Applications/Orca.app/" },
		database: func(ctx context.Context) (snapshot, error) {
			snap := snapshot{}
			for g := 0; g < 2; g++ {
				group := sourceGroup{Key: fmt.Sprint(g), Name: []string{"工作线路", "备用线路"}[g]}
				for i := g; i < 171; i += 2 {
					v, e := single(fmt.Sprintf("socks://demo:private-value@edge%d.test:443#Sample-%03d", i, i+1))
					if e != nil {
						return snapshot{}, e
					}
					group.Items = append(group.Items, v)
				}
				snap.Groups = append(snap.Groups, group)
			}
			return snap, nil
		},
	}
	return newController(b, l), nil
}
