package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

type vault struct{ c config }

func (v vault) workspace() string   { return v.c.path(v.c.Workspace) }
func (v vault) archivePath() string { return v.c.path(v.c.Archive) }
func (v vault) listPath() string    { return v.c.path(v.c.List) }
func (v vault) prevPath() string    { return v.archivePath() + ".prev" }
func (v vault) recoveryPath() string {
	return filepath.Join(v.c.Dir, "RECOVERY.txt")
}
func (v vault) plainPath(name string) string {
	return filepath.Join(v.workspace(), filepath.FromSlash(name))
}

// Status is what `kacu status` says; it needs no password.
type Status struct {
	Vault          string   `json:"vault"`
	State          string   `json:"state"`
	Files          int      `json:"files"`
	Present        int      `json:"present"`
	PresentNames   []string `json:"present_names,omitempty"`
	Workspace      string   `json:"workspace"`
	Archive        string   `json:"archive"`
	ArchiveBytes   int64    `json:"archive_bytes"`
	ArchiveChanged string   `json:"archive_changed,omitempty"`
	Backup         string   `json:"backup,omitempty"`
	BackupState    string   `json:"backup_state"`
	Next           string   `json:"next"`
}

// The states: new (nothing in it yet), open (every file plain in the
// workspace), closed (all encrypted, none plain), partly-open (some plain),
// missing (files listed, not in the workspace, and no archive).
func (v vault) status() (Status, error) {
	s := Status{Vault: v.c.Dir, Workspace: v.workspace(), Archive: v.archivePath(), BackupState: "off"}
	names, err := v.readList()
	if err != nil {
		return s, err
	}
	s.Files = len(names)
	for _, n := range names {
		if _, err := os.Lstat(v.plainPath(n)); err == nil {
			s.Present++
			s.PresentNames = append(s.PresentNames, n)
		}
	}
	fi, err := os.Stat(v.archivePath())
	hasArchive := err == nil
	if hasArchive {
		s.ArchiveBytes = fi.Size()
		s.ArchiveChanged = fi.ModTime().Format(time.RFC3339)
	}
	switch {
	case !hasArchive && s.Files == 0:
		s.State, s.Next = "new", "kacu add FILE -y, then kacu lock -y"
	case !hasArchive && s.Present == s.Files:
		s.State, s.Next = "open", "kacu lock -y encrypts them (asks the password twice: a new vault)"
	case !hasArchive:
		s.State, s.Next = "missing", "listed files are not in the workspace and there is no archive: put them back, or take their lines out of "+v.listPath()
	case s.Present == 0:
		s.State, s.Next = "closed", "kacu unlock -y puts the files back; kacu get NAME --to PATH -y takes out one"
	case s.Present == s.Files:
		s.State, s.Next = "open", "kacu lock -y when done"
	default:
		s.State, s.Next = "partly-open", "kacu lock -y encrypts what is plain and keeps the archive's copy of the rest"
	}
	if v.c.Backup != "" {
		s.Backup = v.c.path(v.c.Backup)
		s.BackupState = v.backupState()
	}
	return s, nil
}

func (v vault) backupState() string {
	if !fileExists(v.archivePath()) {
		return "nothing yet"
	}
	copyPath := filepath.Join(v.c.path(v.c.Backup), filepath.Base(v.archivePath()))
	a, err1 := os.ReadFile(v.archivePath())
	b, err2 := os.ReadFile(copyPath)
	switch {
	case err1 != nil:
		return "unreadable"
	case errors.Is(err2, fs.ErrNotExist):
		return "missing: kacu backup -y"
	case err2 != nil:
		return "unreadable"
	case sha256.Sum256(a) == sha256.Sum256(b):
		return "same"
	}
	return "differs: kacu backup -y"
}

func (v vault) readList() ([]string, error) {
	data, err := os.ReadFile(v.listPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, err := cleanMember(strings.ReplaceAll(line, `\`, "/"))
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", v.listPath(), i+1, err)
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out, nil
}

// writeList writes the names, keeping the file's own line ending; the old
// list stays beside it until the new one is in place.
func (v vault) writeList(names []string) error {
	nl := "\n"
	if old, err := os.ReadFile(v.listPath()); err == nil && bytes.Contains(old, []byte("\r\n")) {
		nl = "\r\n"
	} else if err != nil && runtime.GOOS == "windows" {
		nl = "\r\n"
	}
	text := strings.Join(names, nl)
	if text != "" {
		text += nl
	}
	return writeAtomic(v.listPath(), []byte(text))
}

func (v vault) addToList(names []string) error {
	have, err := v.readList()
	if err != nil {
		return err
	}
	in := map[string]bool{}
	for _, n := range have {
		in[n] = true
	}
	changed := false
	for _, n := range names {
		if !in[n] {
			have, in[n], changed = append(have, n), true, true
		}
	}
	if !changed {
		return nil
	}
	return v.writeList(have)
}

// open decrypts the archive. KACU 1 handed openssl the password with a
// carriage return after it (Windows' line end), in the console's code page,
// so an archive it wrote opens only with that; legacy says so, and the next
// write uses the password alone.
func (v vault) open(password string) (entries []entry, legacy bool, err error) {
	data, err := os.ReadFile(v.archivePath())
	if err != nil {
		return nil, false, err
	}
	forms := []string{password, password + "\r"}
	if oem, ok := oemForm(password); ok {
		forms = append(forms, oem+"\r")
	}
	var firstErr error
	for i, pw := range forms {
		plain, err := decrypt(data, pw, v.c.Iterations)
		if err == nil {
			entries, _, err = unpackTar(plain)
		}
		if err == nil {
			return entries, i > 0, nil
		}
		if firstErr == nil || !errors.Is(err, errBadPassword) {
			firstErr = err
		}
	}
	return nil, false, firstErr
}

// seal writes a new archive of entries: encrypted into a part file, read
// back and checked file by file, then put in place; the archive before is
// kept as ARCHIVE.prev.
func (v vault) seal(entries []entry, password string) error {
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	plain, err := packTar(entries)
	if err != nil {
		return err
	}
	enc, err := encrypt(plain, password, v.c.Iterations)
	if err != nil {
		return err
	}
	ap := v.archivePath()
	part := ap + ".part"
	if err := writeFileSync(part, enc); err != nil {
		return err
	}
	back, err := os.ReadFile(part)
	if err == nil {
		var p []byte
		if p, err = decrypt(back, password, v.c.Iterations); err == nil {
			var got []entry
			if got, _, err = unpackTar(p); err == nil {
				err = sameEntries(entries, got)
			}
		}
	}
	if err != nil {
		os.Remove(part)
		return fmt.Errorf("the new archive did not read back the same, nothing changed: %w", err)
	}
	if fileExists(ap) {
		if err := os.Remove(v.prevPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			os.Remove(part)
			return err
		}
		if err := renameRetry(ap, v.prevPath()); err != nil {
			os.Remove(part)
			return err
		}
	}
	if err := renameRetry(part, ap); err != nil {
		if fileExists(v.prevPath()) && !fileExists(ap) {
			renameRetry(v.prevPath(), ap)
		}
		return err
	}
	return v.writeRecovery()
}

func sameEntries(want, got []entry) error {
	if len(want) != len(got) {
		return fmt.Errorf("%d files written, %d read back", len(want), len(got))
	}
	m := map[string][32]byte{}
	for _, e := range got {
		m[e.Name] = e.sum()
	}
	for _, e := range want {
		if s, ok := m[e.Name]; !ok || s != e.sum() {
			return fmt.Errorf("%s did not read back the same", e.Name)
		}
	}
	return nil
}

// copyBackup copies the archive and RECOVERY.txt to the backup folder; never
// the list, which names what is inside.
func (v vault) copyBackup() (string, error) {
	if v.c.Backup == "" {
		return "", nil
	}
	dir := v.c.path(v.c.Backup)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return dir, err
	}
	for _, src := range []string{v.archivePath(), v.recoveryPath()} {
		data, err := os.ReadFile(src)
		if errors.Is(err, fs.ErrNotExist) && src == v.recoveryPath() {
			continue
		}
		if err != nil {
			return dir, err
		}
		if err := writeAtomic(filepath.Join(dir, filepath.Base(src)), data); err != nil {
			return dir, err
		}
	}
	return dir, nil
}

func (v vault) writeRecovery() error {
	if fileExists(v.recoveryPath()) {
		return nil
	}
	return writeAtomic(v.recoveryPath(), []byte(recoveryText(filepath.Base(v.archivePath()), v.c.Iterations)))
}

func recoveryText(archive string, iter int) string {
	return fmt.Sprintf(`KACU vault: opening it without KACU

%[1]s is encrypted with AES-256-CBC, its key made from your password with
PBKDF2-SHA256 in %[2]d rounds: OpenSSL's own format. Any computer with
OpenSSL (Git for Windows brings it; Linux and macOS have it) opens it:

  openssl enc -d -aes-256-cbc -pbkdf2 -iter %[2]d -md sha256 -in %[1]s -out vault.tar
  tar -xf vault.tar
  sha256sum -c KACU-MANIFEST.sha256

openssl asks for the password; the last line checks every file. Delete
vault.tar and the files when you are done with them.

An archive last written by KACU 1 (the PowerShell version, before 2.0)
used the password with a carriage return after it: there, openssl opens it
only with -pass "pass:PASSWORD"$'\r' typed in bash. KACU 2 opens it, and its
next lock, add or passwd writes it with the password alone.
`, archive, iter)
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func writeFileSync(p string, data []byte) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// writeAtomic writes beside the file, then renames over it.
func writeAtomic(p string, data []byte) error {
	part := p + ".part"
	if err := writeFileSync(part, data); err != nil {
		os.Remove(part)
		return err
	}
	if err := renameRetry(part, p); err != nil {
		os.Remove(part)
		return err
	}
	return nil
}

// renameRetry: on Windows a virus scanner or a sync program can hold a file
// just written for a moment, and the rename is refused; it is tried again.
func renameRetry(from, to string) error {
	err := os.Rename(from, to)
	for try := 1; err != nil && runtime.GOOS == "windows" && errors.Is(err, fs.ErrPermission) && try <= 10; try++ {
		time.Sleep(time.Duration(try) * 100 * time.Millisecond)
		err = os.Rename(from, to)
	}
	return err
}
