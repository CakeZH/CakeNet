package main

import (
	"runtime"

	"github.com/ebitengine/purego"
)

// A session-scoped supplemental resolver. The empty match domain and the
// lowest order select this resolver for ordinary unscoped queries. Avoid
// modifying the user's persistent Wi-Fi, Ethernet or VPN DNS preferences.
const resolverXML = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>ServerAddresses</key><array><string>198.18.254.2</string></array>
<key>SupplementalMatchDomains</key><array><string></string></array>
<key>SupplementalMatchOrders</key><array><integer>1</integer></array>
<key>SupplementalMatchDomainsNoSearch</key><integer>1</integer>
</dict></plist>`

func installDNS() (cleanup func(), err error) {
	defer func() {
		if recover() != nil {
			cleanup = nil
			err = invalid
		}
	}()
	cf, e := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if e != nil {
		return nil, invalid
	}
	sc, e := purego.Dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if e != nil {
		return nil, invalid
	}
	var str func(uintptr, string, uint32) uintptr
	var data func(uintptr, *byte, int) uintptr
	var plist func(uintptr, uintptr, uintptr, uintptr, uintptr) uintptr
	var create func(uintptr, uintptr, uintptr, uintptr) uintptr
	var temporary func(uintptr, uintptr, uintptr) uint8
	var release func(uintptr)
	purego.RegisterLibFunc(&str, cf, "CFStringCreateWithCString")
	purego.RegisterLibFunc(&data, cf, "CFDataCreate")
	purego.RegisterLibFunc(&plist, cf, "CFPropertyListCreateWithData")
	purego.RegisterLibFunc(&release, cf, "CFRelease")
	purego.RegisterLibFunc(&create, sc, "SCDynamicStoreCreate")
	purego.RegisterLibFunc(&temporary, sc, "SCDynamicStoreAddTemporaryValue")
	const utf8 = 0x08000100
	name := str(0, "CakeNet DNS", utf8)
	if name == 0 {
		return nil, invalid
	}
	defer release(name)
	key := str(0, "State:/Network/Service/org.cakenet.direct.tun/DNS", utf8)
	if key == 0 {
		return nil, invalid
	}
	defer release(key)
	xml := []byte(resolverXML)
	raw := data(0, &xml[0], len(xml))
	runtime.KeepAlive(xml)
	if raw == 0 {
		return nil, invalid
	}
	defer release(raw)
	value := plist(0, raw, 0, 0, 0)
	if value == 0 {
		return nil, invalid
	}
	defer release(value)
	session := create(0, name, 0, 0)
	if session == 0 {
		return nil, invalid
	}
	if temporary(session, key, value) == 0 {
		release(session)
		return nil, invalid
	}
	return func() { release(session) }, nil
}
