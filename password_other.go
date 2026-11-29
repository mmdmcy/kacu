//go:build !windows

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

var terminalIn *bufio.Reader

// terminalAsk reads a password from the terminal without showing it
// (stty -echo while it is typed).
func terminalAsk(prompt string) (string, error) {
	fi, err := os.Stdin.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return "", errors.New("no terminal to ask the password on: give it with --password-stdin")
	}
	stty := func(arg string) error {
		cmd := exec.Command("stty", arg)
		cmd.Stdin = os.Stdin
		return cmd.Run()
	}
	if err := stty("-echo"); err != nil {
		return "", fmt.Errorf("could not hide the typing (stty): %w", err)
	}
	defer stty("echo")
	fmt.Fprint(os.Stderr, prompt)
	if terminalIn == nil {
		terminalIn = bufio.NewReader(os.Stdin)
	}
	line, err := terminalIn.ReadString('\n')
	fmt.Fprintln(os.Stderr)
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
