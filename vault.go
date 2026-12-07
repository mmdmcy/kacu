package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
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
	case !hasArchive && fileExists(v.prevPath()):
		s.State, s.Next = "missing", v.lostArchive().Error()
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
	if _, err := os.Stat(copyPath); errors.Is(err, fs.ErrNotExist) {
		return "missing: kacu backup -y"
	}
	same, err := sameFile(v.archivePath(), copyPath)
	switch {
	case err != nil:
		return "unreadable"
	case same:
		return "same"
	}
	return "differs: kacu backup -y"
}

// sameFile compares two files by size, then a piece at a time, so neither
// is read into memory whole.
func sameFile(a, b string) (bool, error) {
	fa, err := os.Open(a)
	if err != nil {
		return false, err
	}
	defer fa.Close()
	fb, err := os.Open(b)
	if err != nil {
		return false, err
	}
	defer fb.Close()
	sa, err := fa.Stat()
	if err != nil {
		return false, err
	}
	sb, err := fb.Stat()
	if err != nil {
		return false, err
	}
	if sa.Size() != sb.Size() {
		return false, nil
	}
	bufA, bufB := make([]byte, 64<<10), make([]byte, 64<<10)
	for {
		na, errA := io.ReadFull(fa, bufA)
		nb, errB := io.ReadFull(fb, bufB)
		if na != nb || !bytes.Equal(bufA[:na], bufB[:nb]) {
			return false, nil
		}
		endA := errors.Is(errA, io.EOF) || errors.Is(errA, io.ErrUnexpectedEOF)
		endB := errors.Is(errB, io.EOF) || errors.Is(errB, io.ErrUnexpectedEOF)
		switch {
		case errA != nil && !endA:
			return false, errA
		case errB != nil && !endB:
			return false, errB
		case endA != endB:
			return false, nil
		case endA:
			return true, nil
		}
	}
}

func listName(raw string) (string, bool, error) {
	line := strings.TrimSuffix(raw, "\r")
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", false, nil
	}
	name, err := cleanMember(strings.ReplaceAll(line, `\`, "/"))
	return name, true, err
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
		name, ok, err := listName(raw)
		if err != nil {
			return nil, &listError{v.listPath(), i + 1, err}
		}
		if ok && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	if err := sameOnWindows(out); err != nil {
		return nil, &listError{v.listPath(), 0, err}
	}
	return out, nil
}

// listError is a list that cannot be read: a bad line (line > 0), or two
// names that would be one file on Windows (line 0). Error names what is in
// the line, for the person at the vault; safe does not, for kacu health,
// whose findings leave the screen (JSON, a monitoring tool).
type listError struct {
	path string
	line int
	err  error
}

func (e *listError) Error() string {
	if e.line == 0 {
		return fmt.Sprintf("%s: %v", e.path, e.err)
	}
	return fmt.Sprintf("%s line %d: %v", e.path, e.line, e.err)
}

func (e *listError) Unwrap() error { return e.err }

func (e *listError) safe() string {
	if e.line == 0 {
		return e.path + " names two files that would be one on Windows; rename one"
	}
	s := fmt.Sprintf("%s line %d is not a valid name", e.path, e.line)
	var ne *nameError
	if errors.As(e.err, &ne) {
		s += ": " + ne.why
	}
	return s
}

// rawList is the list file as it is, and the line end it uses.
func (v vault) rawList() (string, string, error) {
	data, err := os.ReadFile(v.listPath())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", "", err
	}
	nl := "\n"
	if bytes.Contains(data, []byte("\r\n")) || (len(data) == 0 && runtime.GOOS == "windows") {
		nl = "\r\n"
	}
	return string(data), nl, nil
}

// addToList adds the names it lacks at the end; comments, blank lines and
// the order the person gave stay as they are.
func (v vault) addToList(names []string) error {
	have, err := v.readList()
	if err != nil {
		return err
	}
	in := map[string]bool{}
	for _, n := range have {
		in[n] = true
	}
	var add []string
	for _, n := range names {
		if !in[n] {
			in[n] = true
			add = append(add, n)
		}
	}
	if len(add) == 0 {
		return nil
	}
	raw, nl, err := v.rawList()
	if err != nil {
		return err
	}
	if raw != "" && !strings.HasSuffix(raw, "\n") {
		raw += nl
	}
	return writeAtomic(v.listPath(), []byte(raw+strings.Join(add, nl)+nl))
}

// dropFromList takes the lines naming name out, and nothing else.
func (v vault) dropFromList(name string) error {
	raw, _, err := v.rawList()
	if err != nil {
		return err
	}
	var keep []string
	for _, line := range strings.SplitAfter(raw, "\n") {
		if n, ok, _ := listName(strings.TrimSuffix(line, "\n")); ok && n == name {
			continue
		}
		keep = append(keep, line)
	}
	return writeAtomic(v.listPath(), []byte(strings.Join(keep, "")))
}

// safePlain is where name lives in the workspace. A folder on the way that
// is a link or a junction is refused, so nothing is written, read or
// removed outside the workspace; so is a file there that is not plain.
func (v vault) safePlain(name string) (string, error) {
	cur := v.workspace()
	parts := strings.Split(name, "/")
	for _, part := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return "", err
		}
		if !fi.IsDir() || fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			return "", fmt.Errorf("%s is a link, a junction or not a folder; KACU does not follow it out of the workspace", cur)
		}
	}
	full := v.plainPath(name)
	if fi, err := os.Lstat(full); err == nil && !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a plain file (a folder or a link)", full)
	}
	return full, nil
}

// removeEmptyParents takes away the folders a locked file leaves empty, up
// to the workspace, so their names do not stay visible either.
func (v vault) removeEmptyParents(name string) {
	for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
		if os.Remove(v.plainPath(dir)) != nil {
			return
		}
	}
}

func (v vault) lostArchive() error {
	return fmt.Errorf("the archive %s is missing but its previous version %s is there: rename it back before anything else", v.archivePath(), v.prevPath())
}

// open decrypts the archive. KACU 1 handed openssl the password with a
// carriage return after it (Windows' line end), in the console's code page,
// so an archive it wrote opens only with that; legacy says so, and the next
// write uses the password alone.
func (v vault) open(password string) (entries []entry, legacy bool, err error) {
	data, err := os.ReadFile(v.archivePath())
	if errors.Is(err, fs.ErrNotExist) && fileExists(v.prevPath()) {
		return nil, false, v.lostArchive()
	}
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
	tmp, err := writeTemp(ap, enc)
	if err != nil {
		return err
	}
	back, err := os.ReadFile(tmp)
	if err == nil {
		var p []byte
		if p, err = decrypt(back, password, v.c.Iterations); err == nil {
			var got []entry
			if got, _, err = unpackTar(p); err == nil {
				err = sameEntries(entries, got)
			}
		}
	}
	if err == nil {
		err = beforeReplace()
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("the new archive was not put in place, nothing changed: %w", err)
	}
	// The archive before is copied to .prev, then the new one is renamed over
	// it in one step: at no moment is there no archive.
	if old, err := os.ReadFile(ap); err == nil {
		if err := writeAtomic(v.prevPath(), old); err != nil {
			os.Remove(tmp)
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		os.Remove(tmp)
		return err
	}
	if err := renameRetry(tmp, ap); err != nil {
		os.Remove(tmp)
		return err
	}
	return v.writeRecovery()
}

// beforeReplace is a test's way to fail a write at its last step.
var beforeReplace = func() error { return nil }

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

// writeTemp writes data into a new file of its own beside p (never one
// that exists: a file of the vault's may be called NAME.part) and returns
// its name.
func writeTemp(p string, data []byte) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".kacu-*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

// writeAtomic writes beside the file, then renames over it.
func writeAtomic(p string, data []byte) error {
	tmp, err := writeTemp(p, data)
	if err != nil {
		return err
	}
	if err := renameRetry(tmp, p); err != nil {
		os.Remove(tmp)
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
