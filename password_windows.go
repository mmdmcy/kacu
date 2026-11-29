//go:build windows

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

var setConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

var consoleIn *bufio.Reader

// terminalAsk reads a password from the console without showing it.
func terminalAsk(prompt string) (string, error) {
	h := syscall.Handle(os.Stdin.Fd())
	var mode uint32
	if err := syscall.GetConsoleMode(h, &mode); err != nil {
		return "", errors.New("no terminal to ask the password on: give it with --password-stdin")
	}
	const echoInput = 0x0004
	setConsoleMode.Call(uintptr(h), uintptr(mode&^echoInput))
	defer setConsoleMode.Call(uintptr(h), uintptr(mode))
	fmt.Fprint(os.Stderr, prompt)
	if consoleIn == nil {
		consoleIn = bufio.NewReader(os.Stdin)
	}
	line, err := consoleIn.ReadString('\n')
	fmt.Fprintln(os.Stderr)
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
