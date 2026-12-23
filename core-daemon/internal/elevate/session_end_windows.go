//go:build windows

package elevate

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmDestroy         = 0x0002
	wmClose           = 0x0010
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wsOverlapped      = 0x00000000
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     windows.Handle
	hIcon         windows.Handle
	hCursor       windows.Handle
	hbrBackground windows.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       windows.Handle
}

type winMsg struct {
	hwnd    windows.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	ptX     int32
	ptY     int32
}

var (
	user32DLL           = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassEx = user32DLL.NewProc("RegisterClassExW")
	procCreateWindowEx  = user32DLL.NewProc("CreateWindowExW")
	procDestroyWindow   = user32DLL.NewProc("DestroyWindow")
	procDefWindowProc   = user32DLL.NewProc("DefWindowProcW")
	procGetMessage      = user32DLL.NewProc("GetMessageW")
	procTranslateMsg    = user32DLL.NewProc("TranslateMessage")
	procDispatchMsg     = user32DLL.NewProc("DispatchMessageW")
	procPostMessage     = user32DLL.NewProc("PostMessageW")
	procPostQuitMessage = user32DLL.NewProc("PostQuitMessage")

	kernel32ModDLL    = windows.NewLazySystemDLL("kernel32.dll")
	procGetModuleHand = kernel32ModDLL.NewProc("GetModuleHandleW")

	sessionClassOnce sync.Once
	sessionClassErr  error
	sessionClassName *uint16

	sessionWatchersMu sync.RWMutex
	sessionWatchers   = make(map[windows.Handle]*SessionEndWatcher)
)

// SessionEndWatcher owns a hidden top-level Win32 window (not HWND_MESSAGE, which
// does not receive broadcast shutdown messages) to catch WM_QUERYENDSESSION and
// WM_ENDSESSION in non-service interactive core processes (including detached CORE mode).
type SessionEndWatcher struct {
	hwnd       windows.Handle
	onEnd      func()
	endOnce    sync.Once
	closeOnce  sync.Once
	inCallback atomic.Bool
	done       chan struct{}
}

func sessionWatcherWndProc(hwnd windows.Handle, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmQueryEndSession:
		// Never destructively clear proxy here: the user may still cancel shutdown.
		return 1
	case wmEndSession:
		if wParam != 0 {
			sessionWatchersMu.RLock()
			w := sessionWatchers[hwnd]
			sessionWatchersMu.RUnlock()
			if w != nil {
				w.triggerEnd()
			}
		}
		return 0
	case wmClose:
		_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
		return 0
	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProc.Call(uintptr(hwnd), uintptr(msg), wParam, lParam)
	return ret
}

func ensureSessionWatcherClass() error {
	sessionClassOnce.Do(func() {
		name, err := windows.UTF16PtrFromString("HacBoxSessionEndWatcher")
		if err != nil {
			sessionClassErr = err
			return
		}
		sessionClassName = name
		hInst, _, _ := procGetModuleHand.Call(0)
		wc := wndClassExW{
			cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			lpfnWndProc:   syscall.NewCallback(sessionWatcherWndProc),
			hInstance:     windows.Handle(hInst),
			lpszClassName: sessionClassName,
		}
		atom, _, callErr := procRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))
		if atom == 0 && !isClassAlreadyExists(callErr) {
			sessionClassErr = fmt.Errorf("RegisterClassExW failed: %w", callErr)
		}
	})
	return sessionClassErr
}

func isClassAlreadyExists(err error) bool {
	if errno, ok := err.(syscall.Errno); ok {
		return errno == windows.ERROR_CLASS_ALREADY_EXISTS
	}
	return false
}

// StartSessionEndWatcher spawns a dedicated locked OS thread hosting an invisible
// top-level window that triggers onEnd synchronously when Windows confirms session end.
func StartSessionEndWatcher(onEnd func()) (*SessionEndWatcher, error) {
	if onEnd == nil {
		return nil, nil
	}
	if err := ensureSessionWatcherClass(); err != nil {
		return nil, err
	}

	w := &SessionEndWatcher{
		onEnd: onEnd,
		done:  make(chan struct{}),
	}
	ready := make(chan error, 1)

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(w.done)

		hInst, _, _ := procGetModuleHand.Call(0)
		hwndRaw, _, callErr := procCreateWindowEx.Call(
			0,
			uintptr(unsafe.Pointer(sessionClassName)),
			0,
			wsOverlapped,
			0, 0, 0, 0,
			0, // Top-level (not HWND_MESSAGE) so WM_QUERYENDSESSION/WM_ENDSESSION are delivered
			0,
			hInst,
			0,
		)
		if hwndRaw == 0 {
			ready <- fmt.Errorf("CreateWindowExW failed: %w", callErr)
			return
		}
		hwnd := windows.Handle(hwndRaw)
		w.hwnd = hwnd
		sessionWatchersMu.Lock()
		sessionWatchers[hwnd] = w
		sessionWatchersMu.Unlock()
		defer func() {
			sessionWatchersMu.Lock()
			delete(sessionWatchers, hwnd)
			sessionWatchersMu.Unlock()
		}()

		ready <- nil

		var m winMsg
		for {
			ret, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(ret) <= 0 {
				break
			}
			_, _, _ = procTranslateMsg.Call(uintptr(unsafe.Pointer(&m)))
			_, _, _ = procDispatchMsg.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()

	if err := <-ready; err != nil {
		return nil, err
	}
	return w, nil
}

func (w *SessionEndWatcher) triggerEnd() {
	if w == nil || w.onEnd == nil {
		return
	}
	w.endOnce.Do(func() {
		w.inCallback.Store(true)
		defer w.inCallback.Store(false)
		w.onEnd()
	})
}

// Close destroys the hidden session-end window and stops its message loop.
func (w *SessionEndWatcher) Close() {
	if w == nil {
		return
	}
	w.closeOnce.Do(func() {
		if w.hwnd != 0 {
			_, _, _ = procPostMessage.Call(uintptr(w.hwnd), wmClose, 0, 0)
		}
		if w.inCallback.Load() {
			return
		}
		select {
		case <-w.done:
		case <-time.After(500 * time.Millisecond):
		}
	})
}
