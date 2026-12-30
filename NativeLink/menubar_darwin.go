package main

import (
	"github.com/go-macos/objc"
	"runtime"
)

func init() { runtime.LockOSThread() }

// Main-thread AppKit menu. Keep the UI reachable after the browser tab
// closes and provide a local stop action even if the browser is offline.
func menu(open, quit, stopProxy func(), phase func() string, start func() <-chan struct{}) error {
	if err := objc.Load(objc.Foundation, objc.AppKit); err != nil {
		return err
	}
	var err error
	objc.AutoreleasePool(func() {
		app := objc.App()
		sel := objc.Sel
		var finished <-chan struct{}
		var button, stopItem objc.ID
		last := ""
		ready := func() bool {
			select {
			case <-finished:
				return true
			default:
				return false
			}
		}
		target, e := objc.RegisterClass("CakeNetMenuDelegate", objc.GetClass("NSObject"), []objc.MethodDef{
			{Cmd: sel("openPanel:"), Fn: func(self objc.ID, _ objc.SEL, sender objc.ID) { go open() }},
			{Cmd: sel("stopProxy:"), Fn: func(self objc.ID, _ objc.SEL, sender objc.ID) { go stopProxy() }},
			{Cmd: sel("endSession:"), Fn: func(self objc.ID, _ objc.SEL, sender objc.ID) { quit() }},
			{Cmd: sel("applicationShouldHandleReopen:hasVisibleWindows:"), Fn: func(self objc.ID, _ objc.SEL, sender objc.ID, visible bool) bool { go open(); return true }},
			{Cmd: sel("applicationShouldTerminate:"), Fn: func(self objc.ID, _ objc.SEL, sender objc.ID) uint64 {
				if ready() {
					return 1
				}
				quit()
				return 0
			}},
			{Cmd: sel("watchShutdown:"), Fn: func(self objc.ID, _ objc.SEL, sender objc.ID) {
				if state := phase(); state != "" && state != last {
					last = state
					title := map[string]string{"on": "CakeNet · 已开启", "paused": "CakeNet · 已暂停", "starting": "CakeNet …", "stopping": "CakeNet …"}[state]
					if title == "" {
						title = "CakeNet"
					}
					button.Send(sel("setTitle:"), objc.NSString(title))
					stopItem.Send(sel("setHidden:"), state == "off" || state == "unavailable")
				}
				if ready() {
					app.Send(sel("terminate:"), objc.ID(0))
				}
			}},
		})
		if e != nil {
			err = e
			return
		}
		delegate := objc.ID(target).Send(sel("new"))
		app.Send(sel("setDelegate:"), delegate)
		bar := objc.ClassID("NSStatusBar").Send(sel("systemStatusBar"))
		item := bar.Send(sel("statusItemWithLength:"), float64(-1))
		item.Send(sel("retain"))
		button = item.Send(sel("button"))
		button.Send(sel("setTitle:"), objc.NSString("CakeNet"))
		menu := objc.ClassID("NSMenu").Send(sel("new"))
		for _, a := range [][2]string{{"打开 CakeNet", "openPanel:"}, {"关闭代理", "stopProxy:"}, {"退出并停止代理与共享", "endSession:"}} {
			action := menu.Send(sel("addItemWithTitle:action:keyEquivalent:"), objc.NSString(a[0]), sel(a[1]), objc.NSString(""))
			action.Send(sel("setTarget:"), delegate)
			if a[1] == "stopProxy:" {
				stopItem = action
				action.Send(sel("setHidden:"), true)
			}
		}
		item.Send(sel("setMenu:"), menu)
		timer := objc.ClassID("NSTimer").Send(sel("scheduledTimerWithTimeInterval:target:selector:userInfo:repeats:"), float64(0.5), delegate, sel("watchShutdown:"), objc.ID(0), true)
		if app == 0 || delegate == 0 || item == 0 || menu == 0 || timer == 0 {
			err = noPeer
			return
		}
		finished = start()
		objc.RunApp(1)
		quit()
		<-finished
	})
	return err
}
