package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const pw = "correct horse battery"

func TestDecryptsWhatOpenSSLWrote(t *testing.T) {
	want, _ := os.ReadFile("testdata/plain.txt")
	for _, c := range []struct {
		file, password string
	}{{"testdata/openssl.enc", "kacu-test"}, {"testdata/openssl-cr.enc", "kacu-test\r"}} {
		data, err := os.ReadFile(c.file)
		if err != nil {
			t.Fatal(err)
		}
		got, err := decrypt(data, c.password, 1000)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: %q, %v", c.file, got, err)
		}
	}
	data, _ := os.ReadFile("testdata/openssl-cr.enc")
	if _, err := decrypt(data, "kacu-test", 1000); err == nil {
		t.Fatal("the archive made with a carriage return opened without it")
	}
}

func TestEncryptRoundTripAndWrongPassword(t *testing.T) {
	for _, size := range []int{0, 1, 15, 16, 17, 4096} {
		plain := bytes.Repeat([]byte{'k'}, size)
		enc, err := encrypt(plain, pw, 1000)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := decrypt(enc, pw, 1000); err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("size %d: %v", size, err)
		}
		if got, err := decrypt(enc, "wrong password", 1000); err == nil && bytes.Equal(got, plain) {
			t.Fatalf("size %d: the wrong password opened it", size)
		}
	}
	if _, err := decrypt([]byte("not an archive at all, really not"), pw, 1000); err == nil {
		t.Fatal("garbage decrypted")
	}
}

func TestCleanMemberRefusesUnsafeNames(t *testing.T) {
	for _, bad := range []string{"", "/etc/passwd", "../x", "a/../../x", `a\b`, "C:/x", "a//b", "a/./b", "x\n", manifestName} {
		if _, err := cleanMember(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	for _, good := range []string{"a.txt", "./a/b c.md", "map/ü.pdf"} {
		if _, err := cleanMember(good); err != nil {
			t.Errorf("%q refused: %v", good, err)
		}
	}
}

func TestManifestFindsAnAlteredFile(t *testing.T) {
	data, err := packTar([]entry{{Name: "a.txt", Data: []byte("one")}})
	if err != nil {
		t.Fatal(err)
	}
	altered := bytes.Replace(data, []byte("one"), []byte("two"), 1)
	if _, _, err := unpackTar(altered); err == nil || !strings.Contains(err.Error(), "manifest") {
		t.Fatalf("altered file not found: %v", err)
	}
	if got, found, err := unpackTar(data); err != nil || !found || string(got[0].Data) != "one" {
		t.Fatalf("%v %v %v", got, found, err)
	}
}

type box struct {
	t                 *testing.T
	vault, ws, backup string
	lastOut, lastErr  string
}

func newBox(t *testing.T) *box {
	root := t.TempDir()
	b := &box{t: t, vault: filepath.Join(root, "vault"), ws: filepath.Join(root, "work"), backup: filepath.Join(root, "backup")}
	os.MkdirAll(b.ws, 0o700)
	if code := b.run("", "init", "--workspace", b.ws, "--backup", b.backup, "--iter", "1000", "-y"); code != 0 {
		t.Fatalf("init: %d %s %s", code, b.lastOut, b.lastErr)
	}
	return b
}

func (b *box) run(stdin string, args ...string) int {
	var out, errOut bytes.Buffer
	args = append([]string{"--vault", b.vault, "--password-stdin"}, args...)
	noTerm := func(string) (string, error) { return "", errors.New("no terminal in a test") }
	code := run(args, strings.NewReader(stdin), &out, &errOut, noTerm)
	b.lastOut, b.lastErr = out.String(), errOut.String()
	return code
}

func (b *box) must(stdin string, args ...string) {
	b.t.Helper()
	if code := b.run(stdin, args...); code != 0 {
		b.t.Fatalf("kacu %v: exit %d\n%s%s", args, code, b.lastOut, b.lastErr)
	}
}

func (b *box) write(name, text string) string {
	p := filepath.Join(b.ws, filepath.FromSlash(name))
	os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		b.t.Fatal(err)
	}
	return p
}

func (b *box) list(names ...string) {
	os.WriteFile(filepath.Join(b.vault, "list.txt"), []byte(strings.Join(names, "\r\n")+"\r\n"), 0o600)
}

func (b *box) state() Status {
	b.t.Helper()
	b.must("", "status", "-o", "json")
	var s struct{ Status Status }
	if err := json.Unmarshal([]byte(b.lastOut), &s); err != nil {
		b.t.Fatal(err, b.lastOut)
	}
	return s.Status
}

func (b *box) members() []string {
	b.t.Helper()
	b.must(pw+"\n", "list", "-o", "json")
	var r result
	json.Unmarshal([]byte(b.lastOut), &r)
	var names []string
	for _, m := range r.Members {
		names = append(names, m.Name)
	}
	return names
}

func TestLockAndUnlockGiveTheSameFilesBack(t *testing.T) {
	b := newBox(t)
	old := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	p := b.write("notes/a.md", "alpha")
	os.Chtimes(p, old, old)
	b.write("b.txt", "bravo")
	b.list("notes/a.md", "b.txt")
	if s := b.state(); s.State != "open" {
		t.Fatalf("state %s", s.State)
	}
	if code := b.run(pw+"\nsomething else\n", "lock", "-y"); code != 1 || !strings.Contains(b.lastErr, "differ") {
		t.Fatalf("a new vault took two different passwords: %d %s", code, b.lastErr)
	}
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	s := b.state()
	if s.State != "closed" || s.Present != 0 || s.BackupState != "same" {
		t.Fatalf("after lock: %+v", s)
	}
	if fileExists(p) {
		t.Fatal("the plain file stayed")
	}
	if !fileExists(filepath.Join(b.backup, "RECOVERY.txt")) {
		t.Fatal("no RECOVERY.txt beside the backup copy")
	}
	if code := b.run("wrong password\n", "unlock", "-y"); code != 1 || fileExists(p) {
		t.Fatalf("the wrong password unlocked: %d", code)
	}
	b.must(pw+"\n", "unlock", "-y")
	got, _ := os.ReadFile(p)
	fi, _ := os.Stat(p)
	if string(got) != "alpha" || !fi.ModTime().Equal(old) {
		t.Fatalf("got %q, changed %v", got, fi.ModTime())
	}
	if s := b.state(); s.State != "open" {
		t.Fatalf("after unlock: %s", s.State)
	}
}

func TestLockRefusesAnotherPassword(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "alpha")
	b.list("a.txt")
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	before, _ := os.ReadFile(filepath.Join(b.vault, "vault.tar.enc"))
	b.must(pw+"\n", "unlock", "-y")
	if code := b.run("a typo password\n", "lock", "-y"); code != 1 || !strings.Contains(b.lastErr, "does not open the current archive") {
		t.Fatalf("lock took another password: %d %s", code, b.lastErr)
	}
	after, _ := os.ReadFile(filepath.Join(b.vault, "vault.tar.enc"))
	if !bytes.Equal(before, after) || !fileExists(filepath.Join(b.ws, "a.txt")) {
		t.Fatal("a refused lock changed something")
	}
}

func TestAddGoesIntoAClosedArchive(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "alpha")
	b.list("a.txt")
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	outside := t.TempDir()
	codes := filepath.Join(outside, "codes.txt")
	os.WriteFile(codes, []byte("1234"), 0o600)
	os.MkdirAll(filepath.Join(outside, "certs", "sub"), 0o700)
	os.WriteFile(filepath.Join(outside, "certs", "sub", "c.pem"), []byte("cert"), 0o600)
	b.must(pw+"\n", "add", codes, filepath.Join(outside, "certs"), "-y")
	got := strings.Join(b.members(), " ")
	if got != "a.txt kacu-added/certs/sub/c.pem kacu-added/codes.txt" {
		t.Fatalf("members: %s", got)
	}
	if !fileExists(codes) {
		t.Fatal("the original was removed")
	}
	if s := b.state(); s.State != "closed" || s.Files != 3 || s.BackupState != "same" {
		t.Fatalf("%+v", s)
	}
	b.must(pw+"\n", "add", codes, "-y")
	if !strings.Contains(b.lastOut, "the same") {
		t.Fatalf("adding the same file again: %s", b.lastOut)
	}
	os.WriteFile(codes, []byte("5678"), 0o600)
	if code := b.run(pw+"\n", "add", codes, "-y"); code != 1 || !strings.Contains(b.lastErr, "other content") {
		t.Fatalf("a clash was taken: %d %s", code, b.lastErr)
	}
	if code := b.run("wrong password\n", "add", codes, "-y"); code != 1 {
		t.Fatal("add took the wrong password")
	}
}

func TestAddWhileOpenCopiesIntoTheWorkspace(t *testing.T) {
	b := newBox(t)
	src := filepath.Join(t.TempDir(), "x.txt")
	os.WriteFile(src, []byte("x"), 0o600)
	b.must("", "add", src, "-y")
	if !fileExists(filepath.Join(b.ws, "kacu-added", "x.txt")) {
		t.Fatal("not copied")
	}
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	if fileExists(filepath.Join(b.ws, "kacu-added")) {
		t.Fatal("the empty added folder stayed")
	}
	if got := strings.Join(b.members(), " "); got != "kacu-added/x.txt" {
		t.Fatal(got)
	}
}

func TestLockKeepsTheArchiveCopyOfAFileNotPlain(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "alpha")
	b.write("b.txt", "bravo")
	b.list("a.txt", "b.txt")
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	b.must(pw+"\n", "unlock", "-y")
	os.Remove(filepath.Join(b.ws, "b.txt"))
	b.write("a.txt", "alpha 2")
	if s := b.state(); s.State != "partly-open" {
		t.Fatal(s.State)
	}
	b.must(pw+"\n", "lock", "-y")
	if !strings.Contains(b.lastOut, "kept from the archive") {
		t.Fatal(b.lastOut)
	}
	b.must(pw+"\n", "unlock", "-y")
	a, _ := os.ReadFile(filepath.Join(b.ws, "a.txt"))
	bb, _ := os.ReadFile(filepath.Join(b.ws, "b.txt"))
	if string(a) != "alpha 2" || string(bb) != "bravo" {
		t.Fatalf("%q %q", a, bb)
	}
}

func TestUnlockLeavesADifferentWorkspaceFile(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "alpha")
	b.write("b.txt", "bravo")
	b.list("a.txt", "b.txt")
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	b.write("a.txt", "edited elsewhere")
	b.must(pw+"\n", "unlock", "-y")
	a, _ := os.ReadFile(filepath.Join(b.ws, "a.txt"))
	if string(a) != "edited elsewhere" || !strings.Contains(b.lastOut, "left as they were") {
		t.Fatalf("%q %s", a, b.lastOut)
	}
}

// writeLegacy makes an archive as KACU 1 did: a plain tar, no manifest, the
// password with a carriage return.
func writeLegacy(t *testing.T, b *box, files map[string]string) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, text := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(text)), Typeflag: tar.TypeReg})
		tw.Write([]byte(text))
	}
	tw.Close()
	enc, err := encrypt(buf.Bytes(), pw+"\r", 1000)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(b.vault, "vault.tar.enc"), enc, 0o600)
}

func TestAKACU1ArchiveOpensAndTheNextLockFixesIt(t *testing.T) {
	b := newBox(t)
	writeLegacy(t, b, map[string]string{"docs/a.md": "alpha"})
	b.list("docs/a.md")
	b.must(pw+"\n", "unlock", "-y")
	if !strings.Contains(b.lastOut, "KACU 1") {
		t.Fatalf("no word of the old password form: %s", b.lastOut)
	}
	b.must(pw+"\n", "lock", "-y")
	data, _ := os.ReadFile(filepath.Join(b.vault, "vault.tar.enc"))
	if _, err := decrypt(data, pw, 1000); err != nil {
		t.Fatalf("still not openable with the password alone: %v", err)
	}
	prev, _ := os.ReadFile(filepath.Join(b.vault, "vault.tar.enc.prev"))
	if _, err := decrypt(prev, pw+"\r", 1000); err != nil {
		t.Fatal("the archive before was not kept")
	}
}

func TestAnArchiveWithAnUnsafeNameIsRefused(t *testing.T) {
	b := newBox(t)
	writeLegacy(t, b, map[string]string{"../escaped.txt": "x"})
	if code := b.run(pw+"\n", "unlock", "-y"); code != 1 || !strings.Contains(b.lastErr, "unsafe name") {
		t.Fatalf("%d %s", code, b.lastErr)
	}
	if fileExists(filepath.Join(filepath.Dir(b.ws), "escaped.txt")) {
		t.Fatal("a file was written outside the workspace")
	}
}

func TestGetRemoveAndPasswd(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "alpha")
	b.write("b.txt", "bravo")
	b.list("a.txt", "b.txt")
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	out := t.TempDir()
	b.must(pw+"\n", "get", "b.txt", "--to", out, "-y")
	if got, _ := os.ReadFile(filepath.Join(out, "b.txt")); string(got) != "bravo" {
		t.Fatalf("%q", got)
	}
	if code := b.run(pw+"\n", "get", "b.txt", "--to", out, "-y"); code != 1 {
		t.Fatal("get wrote over a file")
	}
	newDir := filepath.Join(t.TempDir(), "new") + string(filepath.Separator)
	b.must(pw+"\n", "get", "b.txt", "--to", newDir, "-y")
	if got, _ := os.ReadFile(filepath.Join(newDir, "b.txt")); string(got) != "bravo" {
		t.Fatalf("a trailing separator did not mean a folder: %q", got)
	}
	named := filepath.Join(t.TempDir(), "copy.txt")
	b.must(pw+"\n", "get", "b.txt", "--to", named, "-y")
	if got, _ := os.ReadFile(named); string(got) != "bravo" {
		t.Fatalf("PATH was not the file's name: %q", got)
	}
	b.must(pw+"\n", "remove", "b.txt", "-y")
	if got := strings.Join(b.members(), " "); got != "a.txt" {
		t.Fatal(got)
	}
	if s := b.state(); s.Files != 1 {
		t.Fatalf("list still has %d", s.Files)
	}
	if code := b.run(pw+"\nnew password one\nnew password two\n", "passwd", "-y"); code != 1 {
		t.Fatal("passwd took two different new passwords")
	}
	b.must(pw+"\nnew password one\nnew password one\n", "passwd", "-y")
	if code := b.run(pw+"\n", "unlock", "-y"); code != 1 {
		t.Fatal("the old password still opens it")
	}
	b.must("new password one\n", "unlock", "-y")
}

func TestAChangeWithoutYesOnlyShowsItsPlan(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "alpha")
	b.list("a.txt")
	if code := b.run("", "lock"); code != exitApprove || !strings.Contains(b.lastOut, "would encrypt") {
		t.Fatalf("%d %s", code, b.lastOut)
	}
	if code := b.run("", "lock", "-n"); code != 0 {
		t.Fatalf("-n: %d", code)
	}
	if fileExists(filepath.Join(b.vault, "vault.tar.enc")) || !fileExists(filepath.Join(b.ws, "a.txt")) {
		t.Fatal("a plan changed something")
	}
	if code := b.run("", "frobnicate"); code != exitUsage {
		t.Fatalf("unknown command: %d", code)
	}
}

func TestAFailedWriteKeepsTheArchive(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "alpha")
	b.list("a.txt")
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	before, _ := os.ReadFile(filepath.Join(b.vault, "vault.tar.enc"))
	beforeReplace = func() error { return errors.New("the disk is full") }
	defer func() { beforeReplace = func() error { return nil } }()
	src := filepath.Join(t.TempDir(), "x.txt")
	os.WriteFile(src, []byte("x"), 0o600)
	if code := b.run(pw+"\n", "add", src, "-y"); code != 1 {
		t.Fatal("add succeeded without its part file")
	}
	after, _ := os.ReadFile(filepath.Join(b.vault, "vault.tar.enc"))
	if !bytes.Equal(before, after) {
		t.Fatal("the archive changed")
	}
	if s := b.state(); s.Files != 1 {
		t.Fatalf("the list changed: %d", s.Files)
	}
	left, _ := filepath.Glob(filepath.Join(b.vault, ".vault.tar.enc.kacu-*"))
	if len(left) > 0 {
		t.Fatalf("a temporary file stayed: %v", left)
	}
}

func TestUnlockNeverWritesOverAFileCalledNamePart(t *testing.T) {
	b := newBox(t)
	b.write("a", "alpha")
	b.write("a.part", "original part")
	b.list("a", "a.part")
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	b.must(pw+"\n", "unlock", "-y")
	b.write("a.part", "edited part")
	os.Remove(filepath.Join(b.ws, "a"))
	b.must(pw+"\n", "unlock", "-y")
	got, _ := os.ReadFile(filepath.Join(b.ws, "a.part"))
	a, _ := os.ReadFile(filepath.Join(b.ws, "a"))
	if string(got) != "edited part" || string(a) != "alpha" {
		t.Fatalf("a.part %q, a %q", got, a)
	}
}

func TestNamesThatAreOneFileOnWindowsAreRefused(t *testing.T) {
	for _, bad := range []string{"x.", "x ", "dir./y", "CON", "nul.txt", "com1", "a<b", "a?b"} {
		if _, err := cleanMember(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	b := newBox(t)
	one, two := filepath.Join(t.TempDir(), "Foo.txt"), filepath.Join(t.TempDir(), "foo.txt")
	os.WriteFile(one, []byte("first"), 0o600)
	os.WriteFile(two, []byte("second"), 0o600)
	b.must("", "add", one, "-y")
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	if code := b.run(pw+"\n", "add", two, "-y"); code != 1 || !strings.Contains(b.lastErr, "same file on Windows") {
		t.Fatalf("a name differing only in case was taken: %d %s", code, b.lastErr)
	}
}

func TestTheVaultMayNotBeInItsWorkspace(t *testing.T) {
	root := t.TempDir()
	var out, errOut bytes.Buffer
	noTerm := func(string) (string, error) { return "", errors.New("no terminal") }
	code := run([]string{"--vault", filepath.Join(root, "v"), "init", "--workspace", root, "-y"}, strings.NewReader(""), &out, &errOut, noTerm)
	if code != 1 || !strings.Contains(errOut.String(), "inside the workspace") || fileExists(filepath.Join(root, "v", configName)) {
		t.Fatalf("%d %s", code, errOut.String())
	}
}

func TestAddRefusesAStrayFileInTheWorkspace(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "alpha")
	b.list("a.txt")
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	b.write("kacu-added/x.txt", "stray")
	src := filepath.Join(t.TempDir(), "x.txt")
	os.WriteFile(src, []byte("the real one"), 0o600)
	if code := b.run(pw+"\n", "add", src, "-y"); code != 1 || !strings.Contains(b.lastErr, "workspace already") {
		t.Fatalf("%d %s", code, b.lastErr)
	}
}

func TestPlanWithYesChangesNothing(t *testing.T) {
	b := newBox(t)
	src := filepath.Join(t.TempDir(), "x.txt")
	os.WriteFile(src, []byte("x"), 0o600)
	if code := b.run("", "add", src, "-n", "-y"); code != 0 || fileExists(filepath.Join(b.ws, "kacu-added", "x.txt")) {
		t.Fatalf("-n -y changed something: %d", code)
	}
	root := t.TempDir()
	var out, errOut bytes.Buffer
	noTerm := func(string) (string, error) { return "", errors.New("no terminal") }
	if code := run([]string{"--vault", filepath.Join(root, "v"), "init", "--workspace", filepath.Join(root, "w"), "-n"}, strings.NewReader(""), &out, &errOut, noTerm); code != 0 || fileExists(filepath.Join(root, "v")) {
		t.Fatalf("init -n: %d", code)
	}
}

func TestTheListKeepsCommentsAndBlankLines(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "alpha")
	b.write("b.txt", "bravo")
	os.WriteFile(filepath.Join(b.vault, "list.txt"), []byte("# my notes\r\n\r\na.txt\r\nb.txt\r\n"), 0o600)
	src := filepath.Join(t.TempDir(), "c.txt")
	os.WriteFile(src, []byte("c"), 0o600)
	b.must("", "add", src, "-y")
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	b.must(pw+"\n", "remove", "b.txt", "-y")
	got, _ := os.ReadFile(filepath.Join(b.vault, "list.txt"))
	if string(got) != "# my notes\r\n\r\na.txt\r\nkacu-added/c.txt\r\n" {
		t.Fatalf("%q", got)
	}
}

func TestLockLeavesNoEmptyFolderNames(t *testing.T) {
	b := newBox(t)
	dir := filepath.Join(t.TempDir(), "certs")
	os.MkdirAll(filepath.Join(dir, "sub"), 0o700)
	os.WriteFile(filepath.Join(dir, "sub", "c.pem"), []byte("c"), 0o600)
	b.must("", "add", dir, "-y")
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	if fileExists(filepath.Join(b.ws, "kacu-added")) {
		t.Fatal("folder names stayed in the workspace")
	}
}

func TestDoubleDashAndJSONOnAUsageError(t *testing.T) {
	var out, errOut bytes.Buffer
	noTerm := func(string) (string, error) { return "", errors.New("no terminal") }
	if code := run([]string{"--bogus", "-o", "json"}, strings.NewReader(""), &out, &errOut, noTerm); code != exitUsage || !strings.Contains(out.String(), `"exit": 2`) {
		t.Fatalf("%d %q", code, out.String())
	}
	b := newBox(t)
	dash := filepath.Join(t.TempDir(), "-dash.txt")
	os.WriteFile(dash, []byte("d"), 0o600)
	wd, _ := os.Getwd()
	os.Chdir(filepath.Dir(dash))
	defer os.Chdir(wd)
	b.must("", "add", "-y", "--", "-dash.txt")
	if !fileExists(filepath.Join(b.ws, "kacu-added", "-dash.txt")) {
		t.Fatal("a name starting with - was not taken after --")
	}
}

func TestALinkedFolderIsNotFollowed(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "alpha")
	b.list("a.txt", "kacu-added/x.txt")
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(b.ws, "kacu-added")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	os.WriteFile(filepath.Join(outside, "x.txt"), []byte("outside"), 0o600)
	if code := b.run(pw+"\n"+pw+"\n", "lock", "-y"); code != 1 || !strings.Contains(b.lastErr, "link") {
		t.Fatalf("lock went through a link: %d %s", code, b.lastErr)
	}
	if !fileExists(filepath.Join(outside, "x.txt")) {
		t.Fatal("a file outside the workspace was removed")
	}
}

func TestAMissingArchiveWithItsPreviousOneIsNamed(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "alpha")
	b.list("a.txt")
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	b.must(pw+"\n", "unlock", "-y")
	b.must(pw+"\n", "lock", "-y")
	os.Rename(filepath.Join(b.vault, "vault.tar.enc"), filepath.Join(b.vault, "elsewhere.enc"))
	if s := b.state(); s.State != "missing" || !strings.Contains(s.Next, "rename it back") {
		t.Fatalf("%+v", s)
	}
	if code := b.run(pw+"\n", "unlock", "-y"); code != 1 || !strings.Contains(b.lastErr, "rename it back") {
		t.Fatalf("%d %s", code, b.lastErr)
	}
}

func TestConfigParsing(t *testing.T) {
	var c config
	err := parseConfig("# x\nworkspace = 'C:\\Users\\a b'\narchive = \"v \\\"q\\\".enc\" # c\niterations = 300000\n", &c)
	if err != nil || c.Workspace != `C:\Users\a b` || c.Archive != `v "q".enc` || c.Iterations != 300000 {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{"workspace = x", "nope = 'x'", "iterations = many", `archive = "a\n"`, "workspace = 'x' y"} {
		if err := parseConfig(bad, &config{}); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	round := defaultConfig("d")
	round.Workspace, round.Backup = `C:\Users\it's "here"`, "b"
	var back config
	if err := parseConfig(round.text(), &back); err != nil || back.Workspace != round.Workspace {
		t.Fatalf("%v %q", err, back.Workspace)
	}
}

func TestNothingToOpenSaysSoBeforeAskingAPassword(t *testing.T) {
	b := newBox(t)
	b.write("a.txt", "alpha")
	b.list("a.txt")
	for _, cmd := range [][]string{{"unlock", "-y"}, {"list"}, {"get", "a.txt", "--to", t.TempDir(), "-y"}, {"passwd", "-y"}} {
		// No password lines on stdin: a prompt would fail with another message.
		if code := b.run("", cmd...); code != 1 || !strings.Contains(b.lastErr, "no archive yet") {
			t.Fatalf("%v: %d %s", cmd, code, b.lastErr)
		}
	}
}
