//go:build !windows

package main

// oemForm: KACU 1 ran on Windows only, so elsewhere there is no OEM form.
func oemForm(string) (string, bool) { return "", false }
