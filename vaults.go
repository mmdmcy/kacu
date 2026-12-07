package main

import (
	"bytes"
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

// shareOrDevice: on Windows a path that starts with two slashes, either way
// round, is a share on another computer (\\host\share, //host/share) or a
// device path (\\?\, \\.\). Opening a share sends the Windows sign-in's hash
// to that computer, so kacu never reaches one from vaults.txt or KACU_VAULT.
func shareOrDevice(p string) bool {
	slash := func(c byte) bool { return c == '\\' || c == '/' }
	return runtime.GOOS == "windows" && len(p) >= 2 && slash(p[0]) && slash(p[1])
}

const whyShare = `a share or device path (\\host\share, \\?\, \\.\), which kacu does not open from its list or KACU_VAULT`

// skippedLine is a line of vaults.txt that names no folder kacu reads.
type skippedLine struct {
	line      int
	text, why string
}

// vaultLine is a line of vaults.txt as kacu reads it: the folder it names,
// or "" for a blank line or a comment.
func vaultLine(raw string) string {
	line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
	if strings.HasPrefix(line, "#") {
		return ""
	}
	return line
}

// readVaults is the folders in vaults.txt, in its order, and the lines it
// skipped: a share or device path, or a path that is not a full one (it
// would be read against whatever folder kacu runs in). None when the file
// is missing.
func readVaults() ([]string, []skippedLine, error) {
	p, err := vaultsFile()
	if err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var out []string
	var skipped []skippedLine
	for i, raw := range strings.Split(string(data), "\n") {
		line := vaultLine(raw)
		switch {
		case line == "":
		case shareOrDevice(line):
			skipped = append(skipped, skippedLine{i + 1, line, whyShare})
		case !filepath.IsAbs(line):
			skipped = append(skipped, skippedLine{i + 1, line, "not a full path"})
		default:
			out = appendDir(out, line)
		}
	}
	return out, skipped, nil
}

// knownVaults are the folders in vaults.txt kacu reads.
func knownVaults() ([]string, error) {
	dirs, _, err := readVaults()
	return dirs, err
}

func appendDir(list []string, dir string) []string {
	for _, d := range list {
		if sameDir(d, dir) {
			return list
		}
	}
	return append(list, dir)
}

// rawVaults is vaults.txt as it is, and the line end it uses.
func rawVaults(p string) (string, string, error) {
	data, err := os.ReadFile(p)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", "", err
	}
	nl := "\n"
	if bytes.Contains(data, []byte("\r\n")) {
		nl = "\r\n"
	}
	return string(data), nl, nil
}

// addVault puts dir on a line of its own at the end of vaults.txt; every
// line before it, comments and blank lines too, stays as it is. A new file
// starts with a comment saying what it is.
func addVault(dir string) error {
	p, err := vaultsFile()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, nl, err := rawVaults(p)
	if err != nil {
		return err
	}
	if raw == "" {
		raw = "# The vaults kacu knows here, one folder a line (kacu vaults add DIR -y, kacu vaults forget DIR -y)." + nl
	} else if !strings.HasSuffix(raw, "\n") {
		raw += nl
	}
	return writeAtomic(p, []byte(raw+dir+nl))
}

// dropVaults takes the lines that drop says yes to out of vaults.txt, and
// nothing else.
func dropVaults(drop func(line string) bool) error {
	p, err := vaultsFile()
	if err != nil {
		return err
	}
	raw, _, err := rawVaults(p)
	if err != nil {
		return err
	}
	var keep []string
	for _, line := range strings.SplitAfter(raw, "\n") {
		if l := vaultLine(strings.TrimSuffix(line, "\n")); l != "" && drop(l) {
			continue
		}
		keep = append(keep, line)
	}
	return writeAtomic(p, []byte(strings.Join(keep, "")))
}

// rememberVault adds dir to the known vaults; true when it was not known yet.
func rememberVault(dir string) (bool, error) {
	if shareOrDevice(dir) {
		return false, errors.New(whyShare)
	}
	known, err := knownVaults()
	if err != nil {
		return false, err
	}
	if len(appendDir(known, dir)) == len(known) {
		return false, nil
	}
	return true, addVault(dir)
}

// vaults: kacu vaults lists the known vaults; kacu vaults add DIR -y and
// kacu vaults forget DIR -y change the list (never a vault itself).
func vaults(o options) (result, error) {
	r := result{Action: "vaults"}
	p, err := vaultsFile()
	if err != nil {
		return r, err
	}
	known, skipped, err := readVaults()
	if err != nil {
		return r, err
	}
	for _, s := range skipped {
		r.Notes = append(r.Notes, skippedNote(p, s))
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
	arg := o.args[1]
	if o.args[0] == "add" && shareOrDevice(arg) {
		return r, fmt.Errorf("%s is %s", arg, whyShare)
	}
	dir, err := filepath.Abs(arg)
	if err != nil {
		return r, err
	}
	r.Action = "vaults " + o.args[0]
	var next []string
	changed := false
	var write func() error
	switch o.args[0] {
	case "add":
		if shareOrDevice(dir) {
			return r, fmt.Errorf("%s is %s", dir, whyShare)
		}
		if _, err := loadConfig(dir); err != nil {
			return r, err
		}
		next = appendDir(known, dir)
		changed = len(next) != len(known)
		write = func() error { return addVault(dir) }
		r.Summary = "remember the vault " + dir + " in " + p
	case "forget":
		// A skipped line goes as it is written too: forget is how it leaves.
		match := func(line string) bool { return sameDir(line, dir) || sameDir(line, arg) }
		for _, d := range known {
			if match(d) {
				changed = true
			} else {
				next = append(next, d)
			}
		}
		for _, s := range skipped {
			changed = changed || match(s.text)
		}
		write = func() error { return dropVaults(match) }
		r.Summary = "forget the vault " + dir + " in " + p + " (the vault itself stays as it is)"
	}
	if !changed {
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
	if err := write(); err != nil {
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
		p, err := vaultsFile()
		if err != nil {
			return result{Action: "health"}, err
		}
		known, skipped, err := readVaults()
		if err != nil {
			return result{Action: "health"}, err
		}
		dirs = known
		for _, s := range skipped {
			r.Findings = append(r.Findings, finding{Code: "skipped", Severity: "warn", Subject: p,
				Title:  fmt.Sprintf("%s line %d was skipped: %s", p, s.line, s.why),
				Detail: fmt.Sprintf("the line reads %q", s.text),
				Fix:    "kacu vaults forget " + quoteArg(s.text) + " -y, or take the line out of " + p})
		}
		if env := os.Getenv("KACU_VAULT"); shareOrDevice(env) {
			r.Findings = append(r.Findings, finding{Code: "skipped", Severity: "warn", Subject: "KACU_VAULT",
				Title:  "KACU_VAULT was skipped: " + whyShare,
				Detail: fmt.Sprintf("KACU_VAULT reads %q", env),
				Fix:    "set KACU_VAULT to a folder on this computer, or unset it"})
		} else if env != "" {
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
				Title: "the vault " + d + " cannot be read", Detail: healthDetail(err),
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

// healthDetail is why a vault could not be read, without a name from its
// list: a bad list line is said by its number. The other errors health can
// meet name the vault's own folders and settings only; a name error that
// still gets here is said without its name.
func healthDetail(err error) string {
	var le *listError
	if errors.As(err, &le) {
		return le.safe()
	}
	var ne *nameError
	var fe *foldError
	if errors.As(err, &ne) || errors.As(err, &fe) {
		return "a name in the vault is not one KACU takes (kacu status --vault DIR says which)"
	}
	return err.Error()
}

// skippedNote says a skipped vaults.txt line in one line.
func skippedNote(p string, s skippedLine) string {
	return fmt.Sprintf("%s line %d was skipped: %s (it reads %q)", p, s.line, s.why, s.text)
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
