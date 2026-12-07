package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// configName is the settings file in a vault's folder. A small TOML subset:
// key = "string" (or 'literal'), iterations = number, # comments.
const configName = "kacu.toml"

const defaultIterations = 600000

type config struct {
	Dir        string // the vault's folder, where kacu.toml is
	Workspace  string // where the files are while the vault is open
	Archive    string // the encrypted archive
	List       string // the names in the vault, one a line, relative to Workspace
	Added      string // the folder in Workspace that `kacu add` puts files under
	Backup     string // a folder that gets a copy of the archive after each change; empty for none
	Iterations int    // PBKDF2 rounds
}

func defaultConfig(dir string) config {
	return config{Dir: dir, Archive: "vault.tar.enc", List: "list.txt", Added: "kacu-added", Iterations: defaultIterations}
}

func loadConfig(dir string) (config, error) {
	c := defaultConfig(dir)
	c.Iterations = 0
	data, err := os.ReadFile(filepath.Join(dir, configName))
	if errors.Is(err, os.ErrNotExist) {
		return c, fmt.Errorf("no %s in %s: make a vault with kacu init, or name one with --vault DIR (or KACU_VAULT)", configName, dir)
	}
	if err != nil {
		return c, err
	}
	if err := parseConfig(string(data), &c); err != nil {
		return c, err
	}
	if c.Workspace == "" {
		return c, fmt.Errorf("%s names no workspace", configName)
	}
	if c.Iterations < 1 {
		return c, fmt.Errorf("%s names no iterations (the PBKDF2 rounds the archive was made with)", configName)
	}
	if _, err := cleanMember(c.Added); err != nil {
		// Not quoted: kacu health shows this, and the folder is in the workspace.
		why := "not a name KACU takes"
		var ne *nameError
		if errors.As(err, &ne) {
			why += ": " + ne.why
		}
		return c, fmt.Errorf("%s: added is %s", configName, why)
	}
	for _, name := range []string{c.Archive, c.List} {
		if name == "" {
			return c, fmt.Errorf("%s: archive and list may not be empty", configName)
		}
	}
	return c, c.checkPlaces()
}

// checkPlaces: the vault's own files may not be in its workspace, or a lock
// could take the archive for a plain file and remove it.
func (c config) checkPlaces() error {
	ws := c.path(c.Workspace)
	for _, p := range []string{c.Dir, c.path(c.Archive), c.path(c.List)} {
		if within(p, ws) {
			return fmt.Errorf("%s is inside the workspace %s; the vault's folder, archive and list must be outside it", p, ws)
		}
	}
	return nil
}

func parseConfig(text string, c *config) error {
	for n, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf("%s line %d: not key = value", configName, n+1)
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		if key == "iterations" {
			num, _, _ := strings.Cut(val, "#")
			v, err := strconv.Atoi(strings.TrimSpace(num))
			if err != nil {
				return fmt.Errorf("%s line %d: iterations is a number", configName, n+1)
			}
			c.Iterations = v
			continue
		}
		s, err := parseString(val)
		if err != nil {
			return fmt.Errorf("%s line %d: %v", configName, n+1, err)
		}
		switch key {
		case "workspace":
			c.Workspace = s
		case "archive":
			c.Archive = s
		case "list":
			c.List = s
		case "added":
			c.Added = s
		case "backup":
			c.Backup = s
		default:
			return fmt.Errorf("%s line %d: unknown key %q", configName, n+1, key)
		}
	}
	return nil
}

func parseString(v string) (string, error) {
	rest := func(r string) error {
		r = strings.TrimSpace(r)
		if r != "" && !strings.HasPrefix(r, "#") {
			return fmt.Errorf("text after the closing quote: %q", r)
		}
		return nil
	}
	switch {
	case strings.HasPrefix(v, "'"):
		end := strings.Index(v[1:], "'")
		if end < 0 {
			return "", errors.New("no closing '")
		}
		return v[1 : end+1], rest(v[end+2:])
	case strings.HasPrefix(v, `"`):
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			switch v[i] {
			case '\\':
				if i+1 >= len(v) || (v[i+1] != '\\' && v[i+1] != '"') {
					return "", errors.New(`only \\ and \" are escapes; use / or 'single quotes' for a path`)
				}
				b.WriteByte(v[i+1])
				i++
			case '"':
				return b.String(), rest(v[i+1:])
			default:
				b.WriteByte(v[i])
			}
		}
		return "", errors.New(`no closing "`)
	}
	return "", errors.New("a value is written in quotes")
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func (c config) text() string {
	var b strings.Builder
	b.WriteString("# KACU vault settings (kacu help explains each).\n")
	fmt.Fprintf(&b, "workspace = %s\n", quote(c.Workspace))
	fmt.Fprintf(&b, "archive = %s\n", quote(c.Archive))
	fmt.Fprintf(&b, "list = %s\n", quote(c.List))
	fmt.Fprintf(&b, "added = %s\n", quote(c.Added))
	fmt.Fprintf(&b, "backup = %s\n", quote(c.Backup))
	fmt.Fprintf(&b, "iterations = %d\n", c.Iterations)
	return b.String()
}

// path resolves a setting against the vault's folder.
func (c config) path(p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(c.Dir, p)
}
