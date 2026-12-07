package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// The vaults kacu knows on this computer: one folder a line in vaults.txt in
// the user's config folder (%APPDATA%\kacu on Windows, ~/.config/kacu on
// Linux, ~/Library/Application Support/kacu on a Mac). kacu init -y adds the
// vault it makes; kacu vaults add DIR -y one made before. kacu health reads
// them. The file holds folders only, never what is in a vault.
var vaultsFile = func() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "kacu", "vaults.txt"), nil
}

// sameDir compares two folders as the file system does: without case on
// Windows and macOS.
func sameDir(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// knownVaults are the folders in vaults.txt, in its order; none when it is
// missing.
func knownVaults() ([]string, error) {
	p, err := vaultsFile()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = appendDir(out, line)
	}
	return out, nil
}

func appendDir(list []string, dir string) []string {
	for _, d := range list {
		if sameDir(d, dir) {
			return list
		}
	}
	return append(list, dir)
}

// writeVaults writes the list of known vaults.
func writeVaults(dirs []string) error {
	p, err := vaultsFile()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	text := "# The vaults kacu knows here, one folder a line (kacu vaults add DIR -y, kacu vaults forget DIR -y).\n"
	for _, d := range dirs {
		text += d + "\n"
	}
	return writeAtomic(p, []byte(text))
}

// rememberVault adds dir to the known vaults; true when it was not known yet.
func rememberVault(dir string) (bool, error) {
	known, err := knownVaults()
	if err != nil {
		return false, err
	}
	more := appendDir(known, dir)
	if len(more) == len(known) {
		return false, nil
	}
	return true, writeVaults(more)
}

// vaults: kacu vaults lists the known vaults; kacu vaults add DIR -y and
// kacu vaults forget DIR -y change the list (never a vault itself).
func vaults(o options) (result, error) {
	r := result{Action: "vaults"}
	p, err := vaultsFile()
	if err != nil {
		return r, err
	}
	known, err := knownVaults()
	if err != nil {
		return r, err
	}
	if len(o.args) == 0 {
		r.Done, r.Known = true, known
		r.Summary = fmt.Sprintf("%d vault(s) known here (%s)", len(known), p)
		if len(known) == 0 {
			r.Summary = "no vault known here: kacu init makes one, kacu vaults add DIR -y adds one made before"
		}
		return r, nil
	}
	if len(o.args) != 2 || (o.args[0] != "add" && o.args[0] != "forget") {
		return r, usageError("kacu vaults [add DIR | forget DIR] -y")
	}
	dir, err := filepath.Abs(o.args[1])
	if err != nil {
		return r, err
	}
	r.Action = "vaults " + o.args[0]
	var next []string
	switch o.args[0] {
	case "add":
		if _, err := loadConfig(dir); err != nil {
			return r, err
		}
		next = appendDir(known, dir)
		r.Summary = "remember the vault " + dir + " in " + p
	case "forget":
		for _, d := range known {
			if !sameDir(d, dir) {
				next = append(next, d)
			}
		}
		r.Summary = "forget the vault " + dir + " in " + p + " (the vault itself stays as it is)"
	}
	if len(next) == len(known) {
		r.Done, r.Known = true, known
		r.Summary = "nothing to change: " + dir + " is already "
		if o.args[0] == "add" {
			r.Summary += "known"
		} else {
			r.Summary += "not known"
		}
		return r, nil
	}
	if !o.yes || o.plan {
		r.Known = next
		if o.plan {
			return r, nil
		}
		return r, errApproval
	}
	if err := writeVaults(next); err != nil {
		return r, err
	}
	r.Done, r.Known = true, next
	if o.args[0] == "add" {
		r.Summary = "remembered the vault " + dir
	} else {
		r.Summary = "forgot the vault " + dir
	}
	return r, nil
}

// finding is one thing kacu health found worth a person's look: about a
// vault's folder, never a file in it.
type finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Subject  string `json:"subject"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	Fix      string `json:"fix"`
}

// health reads every vault kacu knows (or the one --vault names), without a
// password: an open vault, a lost archive and a backup copy that is not the
// archive are findings. It fails only when it could not look.
func health(o options) (result, error) {
	r := result{Action: "health", Done: true, Findings: []finding{}, Vaults: []Status{}}
	var dirs []string
	if o.vault != "" {
		dirs = []string{o.vault}
	} else {
		known, err := knownVaults()
		if err != nil {
			return result{Action: "health"}, err
		}
		dirs = known
		if env := os.Getenv("KACU_VAULT"); env != "" {
			dirs = appendDir(dirs, env)
		}
	}
	closed := 0
	for _, d := range dirs {
		dir, err := filepath.Abs(d)
		if err == nil {
			var s Status
			s, err = vaultHealth(dir, &r.Findings)
			if err == nil {
				r.Vaults = append(r.Vaults, s)
				if s.State == "closed" {
					closed++
				}
			}
		}
		if err != nil {
			r.Findings = append(r.Findings, finding{Code: "unreadable", Severity: "warn", Subject: d,
				Title: "the vault " + d + " cannot be read", Detail: err.Error(),
				Fix: "kacu status --vault " + quoteArg(d) + "; kacu vaults forget " + quoteArg(d) + " -y if it is gone for good"})
		}
	}
	switch {
	case len(dirs) == 0:
		r.Summary = "no vault known here (kacu init makes one, kacu vaults add DIR -y adds one made before)"
	default:
		r.Summary = fmt.Sprintf("%d vault(s), %d closed; %d finding(s)", len(dirs), closed, len(r.Findings))
	}
	r.Detail = r.Summary
	return r, nil
}

// vaultHealth is one vault's status, without the names of its files, and
// what it found.
func vaultHealth(dir string, found *[]finding) (Status, error) {
	c, err := loadConfig(dir)
	if err != nil {
		return Status{}, err
	}
	v := vault{c}
	s, err := v.status()
	if err != nil {
		return Status{}, err
	}
	s.PresentNames = nil
	q := quoteArg(dir)
	add := func(code, severity, title, detail, fix string) {
		*found = append(*found, finding{Code: code, Severity: severity, Subject: dir, Title: title, Detail: detail, Fix: fix})
	}
	switch s.State {
	case "open", "partly-open":
		add("open", "warn",
			fmt.Sprintf("the vault %s is open: %d of its %d file(s) are plain in %s", dir, s.Present, s.Files, s.Workspace),
			"a backup or sync program that copies that folder copies them as they are",
			"kacu lock -y --vault "+q+" when done (or Lock in KACU's window)")
	case "missing":
		add("missing", "critical", "the vault "+dir+" has lost its archive", s.Next, "kacu status --vault "+q)
	}
	if s.Backup != "" && s.State != "new" {
		switch {
		case strings.HasPrefix(s.BackupState, "missing"), strings.HasPrefix(s.BackupState, "differs"):
			add("backup", "warn", "the vault "+dir+"'s backup copy in "+s.Backup+" is not its archive now",
				"backup: "+s.BackupState, "kacu backup -y --vault "+q)
		case s.BackupState == "unreadable":
			add("backup", "warn", "the vault "+dir+"'s backup copy in "+s.Backup+" cannot be read",
				"", "kacu status --vault "+q)
		}
	}
	return s, nil
}

// quoteArg quotes a folder for a command line when it has a space.
func quoteArg(s string) string {
	if strings.ContainsAny(s, " \t'\"") {
		return `"` + s + `"`
	}
	return s
}
