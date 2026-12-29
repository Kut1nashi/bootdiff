//go:build windows

package collect

import (
	"runtime"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

var (
	kernel32                      = syscall.NewLazyDLL("kernel32.dll")
	procExpandEnvironmentStringsW = kernel32.NewProc("ExpandEnvironmentStringsW")
	procMultiByteToWideChar       = kernel32.NewProc("MultiByteToWideChar")
)

const cpACP = 0

// ExpandEnv expands Windows %VAR% references using kernel32 ExpandEnvironmentStringsW.
func ExpandEnv(s string) string {
	if s == "" || !containsPercent(s) {
		return s
	}
	src, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		return s
	}
	buf := make([]uint16, len(s)+256)
	for {
		n, _, _ := procExpandEnvironmentStringsW.Call(
			uintptr(unsafe.Pointer(src)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
		)
		runtime.KeepAlive(src)
		runtime.KeepAlive(buf)
		if n == 0 {
			return s
		}
		if int(n) <= len(buf) {
			return syscall.UTF16ToString(buf[:n])
		}
		buf = make([]uint16, n)
	}
}

func containsPercent(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			return true
		}
	}
	return false
}

// decodeConsoleBytes returns a valid UTF-8 string. If raw is already valid UTF-8
// it is returned directly; otherwise it is decoded using the active Windows ANSI code page (CP_ACP).
func decodeConsoleBytes(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	needed, _, _ := procMultiByteToWideChar.Call(
		uintptr(cpACP),
		0,
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		0,
		0,
	)
	runtime.KeepAlive(raw)
	if needed == 0 {
		return string(raw)
	}
	wbuf := make([]uint16, needed)
	written, _, _ := procMultiByteToWideChar.Call(
		uintptr(cpACP),
		0,
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		uintptr(unsafe.Pointer(&wbuf[0])),
		needed,
	)
	runtime.KeepAlive(raw)
	runtime.KeepAlive(wbuf)
	if written == 0 {
		return string(raw)
	}
	return string(utf16.Decode(wbuf[:written]))
}
