package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

type result struct {
	Action  string       `json:"action"`
	Done    bool         `json:"done"`
	Summary string       `json:"summary"`
	Files   []string     `json:"files,omitempty"`
	Notes   []string     `json:"notes,omitempty"`
	Backup  string       `json:"backup,omitempty"`
	Members []memberInfo `json:"members,omitempty"`
	Status  *Status      `json:"status,omitempty"`
	// Known: kacu vaults' folders. Detail, Findings and Vaults: kacu
	// health's (each vault's status without the names of its files).
	Known    []string  `json:"known,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	Findings []finding `json:"findings,omitempty"`
	Vaults   []Status  `json:"vaults,omitempty"`
}

type memberInfo struct {
	Name    string `json:"name"`
	Bytes   int    `json:"bytes"`
	Changed string `json:"changed"`
}

// askFunc asks for passwords: one per prompt, from stdin's lines or the
// terminal.
type askFunc func(prompts ...string) ([]string, error)

const minPassword = 8

var errWrongForWrite = errors.New("the password does not open the current archive (KACU writes with the password the archive already has; kacu passwd changes it)")

func newPassword(ask askFunc, first string) (string, error) {
	pws, err := ask(first, "the same again: ")
	if err != nil {
		return "", err
	}
	if pws[0] != pws[1] {
		return "", errors.New("the two passwords differ; nothing changed")
	}
	if len([]rune(pws[0])) < minPassword {
		return "", fmt.Errorf("a password has at least %d characters; nothing changed", minPassword)
	}
	return pws[0], nil
}

// needArchive says why there is nothing to open, before a password is asked.
func (v vault) needArchive() error {
	if fileExists(v.archivePath()) {
		return nil
	}
	if fileExists(v.prevPath()) {
		return v.lostArchive()
	}
	return errors.New("there is no archive yet, so nothing is locked; the first kacu lock makes it and sets the password")
}

func (v vault) currentPassword(ask askFunc) (string, []entry, bool, error) {
	if err := v.needArchive(); err != nil {
		return "", nil, false, err
	}
	pws, err := ask("password: ")
	if err != nil {
		return "", nil, false, err
	}
	entries, legacy, err := v.open(pws[0])
	return pws[0], entries, legacy, err
}

func legacyNote(written bool) string {
	if written {
		return "this archive was last written by KACU 1, which added a carriage return to the password; it is now written with the password alone, so openssl opens it as RECOVERY.txt says"
	}
	return "this archive was last written by KACU 1, which added a carriage return to the password: openssl alone opens it only with that; the next kacu lock, add or passwd fixes it"
}

func (v vault) plainNames() ([]string, []string, error) {
	names, err := v.readList()
	if err != nil {
		return nil, nil, err
	}
	var plain []string
	for _, n := range names {
		if _, err := os.Lstat(v.plainPath(n)); err == nil {
			plain = append(plain, n)
		}
	}
	return names, plain, nil
}

func (v vault) lockPlan() (result, error) {
	_, plain, err := v.plainNames()
	r := result{Action: "lock", Files: plain}
	if err != nil {
		return r, err
	}
	if !fileExists(v.archivePath()) && fileExists(v.prevPath()) {
		return r, v.lostArchive()
	}
	if len(plain) == 0 {
		if fileExists(v.archivePath()) {
			return r, errors.New("nothing to lock: no file of the vault is plain in the workspace (it is closed)")
		}
		return r, errors.New("nothing to lock: the vault is empty (kacu add FILE -y first)")
	}
	for _, n := range plain {
		p, err := v.safePlain(n)
		if err != nil {
			return r, err
		}
		if err := lockable(p); err != nil {
			return r, err
		}
	}
	r.Summary = fmt.Sprintf("encrypt %d file(s) into %s, check it reads back, then remove them from %s", len(plain), v.archivePath(), v.workspace())
	return r, nil
}

// lockable: a plain file, and on Windows not held open by another program
// (Word, say), which would stop its removal after the archive is written.
func lockable(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a plain file (a folder or a link); KACU locks files only", p)
	}
	flag := os.O_RDONLY
	if runtime.GOOS == "windows" {
		flag = os.O_RDWR
	}
	f, err := os.OpenFile(p, flag, 0)
	if err != nil {
		return fmt.Errorf("%s is open in another program or read-only; close it and lock again: %w", p, err)
	}
	return f.Close()
}

func (v vault) lock(ask askFunc) (result, error) {
	r, err := v.lockPlan()
	if err != nil {
		return r, err
	}
	names, plain, err := v.plainNames()
	if err != nil {
		return r, err
	}
	var password string
	all := map[string]entry{}
	legacy := false
	if fileExists(v.archivePath()) {
		var old []entry
		password, old, legacy, err = v.currentPassword(ask)
		if errors.Is(err, errBadPassword) {
			return r, errWrongForWrite
		}
		if err != nil {
			return r, err
		}
		for _, e := range old {
			all[e.Name] = e
		}
	} else if password, err = newPassword(ask, "new password: "); err != nil {
		return r, err
	}
	isPlain := map[string]bool{}
	for _, n := range plain {
		isPlain[n] = true
	}
	for _, n := range names {
		if _, ok := all[n]; !ok && !isPlain[n] {
			return r, fmt.Errorf("%s is listed but neither in the workspace nor in the archive; put it back or take its line out of %s", n, v.listPath())
		}
	}
	for _, n := range plain {
		p, err := v.safePlain(n)
		if err != nil {
			return r, err
		}
		fi, err := os.Stat(p)
		if err != nil {
			return r, err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return r, err
		}
		all[n] = entry{Name: n, Data: data, ModTime: fi.ModTime()}
	}
	entries, kept := sortedEntries(all, isPlain)
	if err := v.seal(entries, password); err != nil {
		return r, err
	}
	var left []string
	for _, n := range plain {
		if err := os.Remove(v.plainPath(n)); err != nil {
			left = append(left, n)
			continue
		}
		v.removeEmptyParents(n)
	}
	if err := v.addToList(entryNames(entries)); err != nil {
		return r, err
	}
	r.Done = true
	r.Summary = fmt.Sprintf("locked: %d file(s) encrypted in %s", len(entries), v.archivePath())
	if len(kept) > 0 {
		r.Notes = append(r.Notes, "kept from the archive (not plain in the workspace): "+strings.Join(kept, ", "))
	}
	if legacy {
		r.Notes = append(r.Notes, legacyNote(true))
	}
	r.Backup, r.Notes = v.backupAfter(r.Notes)
	if len(left) > 0 {
		return r, fmt.Errorf("locked, but these stayed plain in the workspace (remove them by hand): %s", strings.Join(left, ", "))
	}
	return r, nil
}

func sortedEntries(all map[string]entry, fresh map[string]bool) ([]entry, []string) {
	var entries []entry
	var kept []string
	for n, e := range all {
		entries = append(entries, e)
		if !fresh[n] {
			kept = append(kept, n)
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	sort.Strings(kept)
	return entries, kept
}

func entryNames(entries []entry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Name
	}
	return out
}

func (v vault) backupAfter(notes []string) (string, []string) {
	dir, err := v.copyBackup()
	if err != nil {
		return dir, append(notes, "the backup copy failed, the vault itself is fine: "+err.Error())
	}
	return dir, notes
}

func (v vault) unlock(ask askFunc) (result, error) {
	r := result{Action: "unlock"}
	_, entries, legacy, err := v.currentPassword(ask)
	if err != nil {
		return r, err
	}
	var differ []string
	for _, e := range entries {
		p, err := v.safePlain(e.Name)
		if err != nil {
			return r, err
		}
		have, err := os.ReadFile(p)
		if err == nil {
			if (entry{Data: have}).sum() != e.sum() {
				differ = append(differ, e.Name)
			}
			continue
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return r, err
		}
		if err := writePlain(p, e); err != nil {
			return r, err
		}
		r.Files = append(r.Files, e.Name)
	}
	if err := v.addToList(entryNames(entries)); err != nil {
		return r, err
	}
	r.Done = true
	r.Summary = fmt.Sprintf("open: %d file(s) put back in %s", len(r.Files), v.workspace())
	if len(differ) > 0 {
		r.Notes = append(r.Notes, "left as they were, because the workspace copy differs from the archive's (kacu lock keeps the workspace copy): "+strings.Join(differ, ", "))
	}
	if legacy {
		r.Notes = append(r.Notes, legacyNote(false))
	}
	return r, nil
}

func writePlain(p string, e entry) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if err := writeAtomic(p, e.Data); err != nil {
		return err
	}
	if !e.ModTime.IsZero() {
		os.Chtimes(p, e.ModTime, e.ModTime)
	}
	return nil
}

type addItem struct {
	entry
	source string
}

// collect turns files and folders into vault entries under the added folder:
// FILE as ADDED/FILE, a folder's files as ADDED/FOLDER/....
func (v vault) collect(paths []string) ([]addItem, []string, error) {
	var items []addItem
	var skipped []string
	vaultDir, _ := filepath.Abs(v.c.Dir)
	for _, raw := range paths {
		src, err := filepath.Abs(raw)
		if err != nil {
			return nil, nil, err
		}
		if within(src, vaultDir) {
			return nil, nil, fmt.Errorf("%s is inside the vault's own folder", src)
		}
		fi, err := os.Lstat(src)
		if err != nil {
			return nil, nil, err
		}
		base := filepath.Base(src)
		switch {
		case fi.Mode().IsRegular():
			it, err := readItem(src, path.Join(v.c.Added, base))
			if err != nil {
				return nil, nil, err
			}
			items = append(items, it)
		case fi.IsDir():
			err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() {
					return nil
				}
				if !d.Type().IsRegular() {
					skipped = append(skipped, p)
					return nil
				}
				rel, err := filepath.Rel(src, p)
				if err != nil {
					return err
				}
				it, err := readItem(p, path.Join(v.c.Added, base, filepath.ToSlash(rel)))
				if err != nil {
					return err
				}
				items = append(items, it)
				return nil
			})
			if err != nil {
				return nil, nil, err
			}
		default:
			return nil, nil, fmt.Errorf("%s is not a file or a folder", src)
		}
	}
	if len(items) == 0 {
		return nil, nil, errors.New("no file to add")
	}
	seen := map[string]int{}
	for i, it := range items {
		if j, ok := seen[fold(it.Name)]; ok {
			return nil, nil, fmt.Errorf("%s and %s would both be %s in the vault; rename one", items[j].source, it.source, it.Name)
		}
		seen[fold(it.Name)] = i
	}
	return items, skipped, nil
}

func itemEntries(items []addItem) []entry {
	out := make([]entry, len(items))
	for i, it := range items {
		out[i] = it.entry
	}
	return out
}

func within(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func readItem(src, name string) (addItem, error) {
	clean, err := cleanMember(name)
	if err != nil {
		return addItem{}, err
	}
	fi, err := os.Stat(src)
	if err != nil {
		return addItem{}, err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return addItem{}, err
	}
	return addItem{entry{Name: clean, Data: data, ModTime: fi.ModTime()}, src}, nil
}

// addIntoArchive: the vault is closed (or partly open), so the files go
// straight into the archive; otherwise they are copied into the workspace and
// the next lock seals them.
func (v vault) addIntoArchive() (bool, error) {
	s, err := v.status()
	if err != nil {
		return false, err
	}
	return s.State == "closed" || s.State == "partly-open", nil
}

func (v vault) addPlan(paths []string) (result, error) {
	r := result{Action: "add"}
	items, _, err := v.collect(paths)
	if err != nil {
		return r, err
	}
	for _, it := range items {
		r.Files = append(r.Files, it.Name)
	}
	into, err := v.addIntoArchive()
	if err != nil {
		return r, err
	}
	if into {
		r.Summary = fmt.Sprintf("add %d file(s) into the closed archive %s; the originals stay where they are", len(items), v.archivePath())
	} else {
		r.Summary = fmt.Sprintf("copy %d file(s) into %s (the vault is open; kacu lock seals them); the originals stay where they are", len(items), v.plainPath(v.c.Added))
	}
	return r, nil
}

func (v vault) add(paths []string, ask askFunc) (result, error) {
	r, err := v.addPlan(paths)
	if err != nil {
		return r, err
	}
	items, skipped, _ := v.collect(paths)
	into, _ := v.addIntoArchive()
	r.Files = nil
	var already []string
	listed, err := v.readList()
	if err != nil {
		return r, err
	}
	// A file already in the workspace under the name, listed or not, decides
	// what the next lock stores; it must be the same.
	for _, it := range items {
		p, err := v.safePlain(it.Name)
		if err != nil {
			return r, err
		}
		if have, err := os.ReadFile(p); err == nil && (entry{Data: have}).sum() != it.sum() {
			return r, fmt.Errorf("%s is in the vault's workspace already with other content; rename %s first", it.Name, it.source)
		}
	}
	if into {
		password, old, legacy, err := v.currentPassword(ask)
		if errors.Is(err, errBadPassword) {
			return r, errWrongForWrite
		}
		if err != nil {
			return r, err
		}
		all := map[string]entry{}
		for _, e := range old {
			all[e.Name] = e
		}
		if err := sameOnWindows(append(append(entryNames(old), listed...), entryNamesOf(itemEntries(items))...)); err != nil {
			return r, err
		}
		for _, it := range items {
			if have, ok := all[it.Name]; ok {
				if have.sum() != it.sum() {
					return r, fmt.Errorf("%s is in the vault already with other content; rename %s first", it.Name, it.source)
				}
				already = append(already, it.Name)
				continue
			}
			all[it.Name] = it.entry
			r.Files = append(r.Files, it.Name)
		}
		if len(r.Files) > 0 {
			entries, _ := sortedEntries(all, nil)
			if err := v.seal(entries, password); err != nil {
				return r, err
			}
			if err := v.addToList(entryNames(entries)); err != nil {
				return r, err
			}
			if legacy {
				r.Notes = append(r.Notes, legacyNote(true))
			}
			r.Backup, r.Notes = v.backupAfter(r.Notes)
		}
	} else {
		if err := sameOnWindows(append(listed, entryNamesOf(itemEntries(items))...)); err != nil {
			return r, err
		}
		var names []string
		for _, it := range items {
			names = append(names, it.Name)
			if fileExists(v.plainPath(it.Name)) {
				already = append(already, it.Name)
				continue
			}
			if err := writePlain(v.plainPath(it.Name), it.entry); err != nil {
				return r, err
			}
			r.Files = append(r.Files, it.Name)
		}
		if err := v.addToList(names); err != nil {
			return r, err
		}
		r.Notes = append(r.Notes, "the vault is open: kacu lock -y seals them")
	}
	r.Done = true
	r.Summary = fmt.Sprintf("added %d file(s)", len(r.Files))
	if len(already) > 0 {
		r.Notes = append(r.Notes, "in the vault already, the same: "+strings.Join(already, ", "))
	}
	if len(skipped) > 0 {
		r.Notes = append(r.Notes, "skipped, not plain files (links): "+strings.Join(skipped, ", "))
	}
	var sources []string
	for _, it := range items {
		sources = append(sources, it.source)
	}
	r.Notes = append(r.Notes, "the originals are still where they were; delete them yourself once you have checked the vault (kacu get): "+strings.Join(sources, ", "))
	return r, nil
}

func (v vault) get(name, to string, ask askFunc) (result, error) {
	r := result{Action: "get"}
	clean, err := cleanMember(strings.ReplaceAll(name, `\`, "/"))
	if err != nil {
		return r, err
	}
	if to == "" {
		return r, errors.New("kacu get NAME --to PATH: name where the file goes")
	}
	dest, err := filepath.Abs(to)
	if err != nil {
		return r, err
	}
	// Like cp: into a folder that exists, or one named with a trailing
	// separator (made if missing); otherwise PATH is the file's own name.
	folder := strings.HasSuffix(to, "/") || strings.HasSuffix(to, string(filepath.Separator))
	if fi, err := os.Stat(dest); err == nil && fi.IsDir() || folder {
		dest = filepath.Join(dest, path.Base(clean))
	}
	if fileExists(dest) {
		return r, fmt.Errorf("%s exists already; name another place", dest)
	}
	_, entries, legacy, err := v.currentPassword(ask)
	if err != nil {
		return r, err
	}
	for _, e := range entries {
		if e.Name == clean {
			if err := writePlain(dest, e); err != nil {
				return r, err
			}
			r.Done = true
			r.Files = []string{dest}
			r.Summary = fmt.Sprintf("took out %s: %s (a plain copy: delete it when done)", clean, dest)
			if legacy {
				r.Notes = append(r.Notes, legacyNote(false))
			}
			return r, nil
		}
	}
	return r, fmt.Errorf("%s is not in the vault (kacu list shows what is)", clean)
}

func (v vault) list(ask askFunc) (result, error) {
	r := result{Action: "list"}
	_, entries, legacy, err := v.currentPassword(ask)
	if err != nil {
		return r, err
	}
	for _, e := range entries {
		r.Members = append(r.Members, memberInfo{Name: e.Name, Bytes: len(e.Data), Changed: e.ModTime.Format(time.RFC3339)})
	}
	r.Done = true
	r.Summary = fmt.Sprintf("%d file(s) in %s", len(entries), v.archivePath())
	if legacy {
		r.Notes = append(r.Notes, legacyNote(false))
	}
	return r, nil
}

func (v vault) remove(name string, ask askFunc) (result, error) {
	r := result{Action: "remove"}
	clean, err := cleanMember(strings.ReplaceAll(name, `\`, "/"))
	if err != nil {
		return r, err
	}
	password, entries, legacy, err := v.currentPassword(ask)
	if errors.Is(err, errBadPassword) {
		return r, errWrongForWrite
	}
	if err != nil {
		return r, err
	}
	var keep []entry
	for _, e := range entries {
		if e.Name != clean {
			keep = append(keep, e)
		}
	}
	if len(keep) == len(entries) {
		return r, fmt.Errorf("%s is not in the vault (kacu list shows what is)", clean)
	}
	if err := v.seal(keep, password); err != nil {
		return r, err
	}
	if err := v.dropFromList(clean); err != nil {
		return r, err
	}
	r.Done = true
	r.Files = []string{clean}
	r.Summary = fmt.Sprintf("removed %s from the vault (the archive before is %s)", clean, v.prevPath())
	if fileExists(v.plainPath(clean)) {
		r.Notes = append(r.Notes, "a plain copy is still at "+v.plainPath(clean)+"; it is no longer in the vault, so lock leaves it there")
	}
	if legacy {
		r.Notes = append(r.Notes, legacyNote(true))
	}
	r.Backup, r.Notes = v.backupAfter(r.Notes)
	return r, nil
}

func (v vault) passwd(ask askFunc) (result, error) {
	r := result{Action: "passwd"}
	if err := v.needArchive(); err != nil {
		return r, err
	}
	pws, err := ask("current password: ", "new password: ", "the same again: ")
	if err != nil {
		return r, err
	}
	if pws[1] != pws[2] {
		return r, errors.New("the two new passwords differ; nothing changed")
	}
	if len([]rune(pws[1])) < minPassword {
		return r, fmt.Errorf("a password has at least %d characters; nothing changed", minPassword)
	}
	entries, _, err := v.open(pws[0])
	if err != nil {
		return r, err
	}
	if err := v.seal(entries, pws[1]); err != nil {
		return r, err
	}
	r.Done = true
	r.Summary = fmt.Sprintf("the password of %s is changed (%d file(s)); the archive before, with the old password, is %s until the next change", v.archivePath(), len(entries), v.prevPath())
	r.Backup, r.Notes = v.backupAfter(r.Notes)
	return r, nil
}

func (v vault) backup() (result, error) {
	r := result{Action: "backup"}
	if v.c.Backup == "" {
		return r, fmt.Errorf("%s names no backup folder", filepath.Join(v.c.Dir, configName))
	}
	if !fileExists(v.archivePath()) {
		return r, errors.New("there is no archive yet; kacu lock makes it")
	}
	dir, err := v.copyBackup()
	if err != nil {
		return r, err
	}
	r.Done, r.Backup = true, dir
	r.Summary = "copied the archive and RECOVERY.txt to " + dir
	return r, nil
}

func initVault(o options) (result, error) {
	r := result{Action: "init"}
	dir, err := o.vaultDir()
	if err == nil {
		dir, err = filepath.Abs(dir)
	}
	if err != nil {
		return r, err
	}
	if fileExists(filepath.Join(dir, configName)) {
		return r, fmt.Errorf("%s exists already", filepath.Join(dir, configName))
	}
	if o.workspace == "" {
		return r, errors.New("kacu init --workspace DIR: name the folder whose files the vault holds")
	}
	c := defaultConfig(dir)
	if c.Workspace, err = filepath.Abs(o.workspace); err != nil {
		return r, err
	}
	if o.backup != "" {
		if c.Backup, err = filepath.Abs(o.backup); err != nil {
			return r, err
		}
	}
	for _, s := range []struct {
		val string
		to  *string
	}{{o.archive, &c.Archive}, {o.list, &c.List}, {o.added, &c.Added}} {
		if s.val != "" {
			*s.to = s.val
		}
	}
	if o.iter > 0 {
		c.Iterations = o.iter
	}
	if _, err := cleanMember(c.Added); err != nil {
		return r, fmt.Errorf("--added: %w", err)
	}
	if err := c.checkPlaces(); err != nil {
		return r, err
	}
	r.Summary = fmt.Sprintf("make the vault %s: workspace %s, archive %s; kacu remembers it for kacu health", dir, c.Workspace, c.path(c.Archive))
	if !o.yes || o.plan {
		return r, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return r, err
	}
	if err := writeAtomic(filepath.Join(dir, configName), []byte(c.text())); err != nil {
		return r, err
	}
	if err := (vault{c}).writeRecovery(); err != nil {
		return r, err
	}
	r.Done = true
	r.Summary = "made the vault " + dir + " (kacu add FILE -y, then kacu lock -y)"
	// kacu health reads the vaults kacu knows: the new one is one of them.
	if shareOrDevice(dir) {
		r.Notes = append(r.Notes, "not remembered for kacu health: "+dir+" is "+whyShare)
	} else if _, err := rememberVault(dir); err != nil {
		r.Notes = append(r.Notes, "not remembered for kacu health ("+err.Error()+"): kacu vaults add "+quoteArg(dir)+" -y")
	}
	return r, nil
}
