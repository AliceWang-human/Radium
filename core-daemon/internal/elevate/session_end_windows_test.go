//go:build windows

package elevate

import (
	"sync/atomic"
	"testing"
	"unsafe"
)

func TestSessionEndWatcherStructLayoutsAndCallbacks(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		if got := unsafe.Sizeof(wndClassExW{}); got != 80 {
			t.Fatalf("sizeof(wndClassExW) = %d, want 80", got)
		}
		if got := unsafe.Sizeof(winMsg{}); got != 48 {
			t.Fatalf("sizeof(winMsg) = %d, want 48", got)
		}
	}

	var calls atomic.Int32
	var w *SessionEndWatcher
	var err error
	w, err = StartSessionEndWatcher(func() {
		calls.Add(1)
		// Calling Close() reentrantly inside callback must never deadlock.
		w.Close()
	})
	if err != nil {
		t.Fatalf("StartSessionEndWatcher: %v", err)
	}
	defer w.Close()
	if w.hwnd == 0 {
		t.Fatal("expected non-zero hidden HWND")
	}

	// WM_QUERYENDSESSION returns TRUE without invoking destructive cleanup.
	if ret := sessionWatcherWndProc(w.hwnd, wmQueryEndSession, 0, 0); ret != 1 {
		t.Fatalf("WM_QUERYENDSESSION returned %d, want 1", ret)
	}
	if calls.Load() != 0 {
		t.Fatalf("WM_QUERYENDSESSION must not trigger shutdown cleanup (calls=%d)", calls.Load())
	}

	// WM_ENDSESSION with wParam=0 (cancelled shutdown) must not trigger cleanup.
	if ret := sessionWatcherWndProc(w.hwnd, wmEndSession, 0, 0); ret != 0 {
		t.Fatalf("WM_ENDSESSION(0) returned %d, want 0", ret)
	}
	if calls.Load() != 0 {
		t.Fatalf("cancelled WM_ENDSESSION must not trigger cleanup (calls=%d)", calls.Load())
	}

	// WM_ENDSESSION with wParam=1 triggers synchronous cleanup strictly once.
	if ret := sessionWatcherWndProc(w.hwnd, wmEndSession, 1, 0); ret != 0 {
		t.Fatalf("WM_ENDSESSION(1) returned %d, want 0", ret)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 cleanup call, got %d", calls.Load())
	}
	// Duplicate WM_ENDSESSION is idempotent.
	_ = sessionWatcherWndProc(w.hwnd, wmEndSession, 1, 0)
	if calls.Load() != 1 {
		t.Fatalf("expected idempotent cleanup (1 call), got %d", calls.Load())
	}
}
