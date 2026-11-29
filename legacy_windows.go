//go:build windows

package main

import (
	"syscall"
	"unicode/utf16"
	"unsafe"
)

var wideCharToMultiByte = syscall.NewLazyDLL("kernel32.dll").NewProc("WideCharToMultiByte")

// oemForm is the password in the console's OEM code page: KACU 1's
// PowerShell wrote it to openssl that way, so a password with a letter
// outside ASCII (é, €) became those bytes, not UTF-8.
func oemForm(s string) (string, bool) {
	ascii := true
	for _, r := range s {
		if r > 0x7f {
			ascii = false
		}
	}
	if ascii || s == "" {
		return "", false
	}
	u := utf16.Encode([]rune(s))
	const cpOEM = 1
	n, _, _ := wideCharToMultiByte.Call(cpOEM, 0, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)), 0, 0, 0, 0)
	if n == 0 {
		return "", false
	}
	buf := make([]byte, n)
	wideCharToMultiByte.Call(cpOEM, 0, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)), uintptr(unsafe.Pointer(&buf[0])), n, 0, 0)
	return string(buf), true
}
