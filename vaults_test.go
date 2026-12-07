package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestMain keeps every test's vault list in a folder of its own, never the
// user's.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "kacu-vaults-")
	if err != nil {
		panic(err)
	}
	vaultsFile = func() (string, error) { return filepath.Join(dir, "vaults.txt"), nil }
	os.Unsetenv("KACU_VAULT")
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// freshVaults gives a test an empty vault list of its own.
func freshVaults(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "kacu", "vaults.txt")
	old := vaultsFile
	vaultsFile = func() (string, error) { return p, nil }
	t.Cleanup(func() { vaultsFile = old })
	return p
}

func (b *box) health() result {
	b.t.Helper()
	b.lastOut = ""
	var out, errOut strings.Builder
	code := run([]string{"health", "-o", "json"}, strings.NewReader(""), &out, &errOut, nil)
	if code != 0 {
		b.t.Fatalf("health: exit %d\n%s%s", code, out.String(), errOut.String())
	}
	b.lastOut = out.String()
	var r result
	if err := json.Unmarshal([]byte(b.lastOut), &r); err != nil {
		b.t.Fatal(err, b.lastOut)
	}
	return r
}

func codes(r result) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Severity+" "+f.Code)
	}
	return out
}

func TestInitRemembersTheVaultAndVaultsAddsAndForgets(t *testing.T) {
	p := freshVaults(t)
	b := newBox(t)
	if got, _ := knownVaults(); len(got) != 1 || !sameDir(got[0], b.vault) {
		t.Fatalf("init did not remember its vault: %v", got)
	}
	// Forget without -y only shows its plan (exit 3) and changes nothing.
	if code := b.run("", "vaults", "forget", b.vault); code != exitApprove {
		t.Fatalf("forget without -y: exit %d %s", code, b.lastOut)
	}
	if got, _ := knownVaults(); len(got) != 1 {
		t.Fatalf("a plan changed the list: %v", got)
	}
	b.must("", "vaults", "forget", b.vault, "-y")
	if got, _ := knownVaults(); len(got) != 0 {
		t.Fatalf("not forgotten: %v", got)
	}
	// A folder that is no vault is refused; the vault itself comes back.
	if code := b.run("", "vaults", "add", t.TempDir(), "-y"); code != exitFail {
		t.Fatalf("a folder without kacu.toml was taken: exit %d", code)
	}
	b.must("", "vaults", "add", b.vault, "-y")
	b.must("", "vaults", "add", b.vault, "-y")
	b.must("", "vaults", "-o", "json")
	var r result
	json.Unmarshal([]byte(b.lastOut), &r)
	if len(r.Known) != 1 {
		t.Fatalf("added twice or not at all: %s", b.lastOut)
	}
	if _, err := os.Stat(b.vault); err != nil {
		t.Fatal("forget touched the vault:", err)
	}
	if data, _ := os.ReadFile(p); !strings.Contains(string(data), b.vault) {
		t.Fatalf("vaults.txt: %q", data)
	}
}

func TestHealthFindsAnOpenVaultAStaleBackupAndALostArchive(t *testing.T) {
	freshVaults(t)
	b := newBox(t)
	if r := b.health(); len(r.Findings) != 0 || len(r.Vaults) != 1 || r.Vaults[0].State != "new" {
		t.Fatalf("a new vault: %+v", r)
	}
	b.write("secret-name.txt", "one")
	b.list("secret-name.txt")
	r := b.health()
	if got := strings.Join(codes(r), ","); got != "warn open" {
		t.Fatalf("open: %s\n%s", got, b.lastOut)
	}
	// What health says names the vault's folder, never a file in it.
	if strings.Contains(b.lastOut, "secret-name") {
		t.Fatalf("health named a file in the vault:\n%s", b.lastOut)
	}
	b.must(pw+"\n"+pw+"\n", "lock", "-y")
	if r := b.health(); len(r.Findings) != 0 || r.Vaults[0].State != "closed" {
		t.Fatalf("closed with its backup: %s", b.lastOut)
	}
	// The backup copy no longer the archive.
	copyPath := filepath.Join(b.backup, filepath.Base(b.state().Archive))
	os.WriteFile(copyPath, []byte("older"), 0o600)
	if got := strings.Join(codes(b.health()), ","); got != "warn backup" {
		t.Fatalf("stale backup: %s\n%s", got, b.lastOut)
	}
	os.Remove(copyPath)
	if got := strings.Join(codes(b.health()), ","); got != "warn backup" {
		t.Fatalf("missing backup: %s", got)
	}
	// The archive gone, its previous one beside it.
	b.must("", "backup", "-y")
	archive := b.state().Archive
	os.WriteFile(archive+".prev", []byte("x"), 0o600)
	os.Remove(archive)
	if got := strings.Join(codes(b.health()), ","); !strings.HasPrefix(got, "critical missing") {
		t.Fatalf("lost archive: %s\n%s", got, b.lastOut)
	}
}

func TestHealthWithoutVaultsAndWithOneGone(t *testing.T) {
	freshVaults(t)
	var out strings.Builder
	if code := run([]string{"health", "-o", "json"}, strings.NewReader(""), &out, &out, nil); code != 0 {
		t.Fatalf("exit %d %s", code, out.String())
	}
	var r result
	json.Unmarshal([]byte(out.String()), &r)
	if len(r.Findings) != 0 || !strings.HasPrefix(r.Detail, "no vault known here") {
		t.Fatalf("%s", out.String())
	}
	gone := filepath.Join(t.TempDir(), "gone")
	addVault(gone)
	out.Reset()
	if code := run([]string{"health", "-o", "json"}, strings.NewReader(""), &out, &out, nil); code != 0 {
		t.Fatalf("a vault gone failed health itself: exit %d", code)
	}
	json.Unmarshal([]byte(out.String()), &r)
	if got := strings.Join(codes(r), ","); got != "warn unreadable" {
		t.Fatalf("%s\n%s", got, out.String())
	}
}

func TestHealthReadsKACUVault(t *testing.T) {
	b := newBox(t)
	freshVaults(t)
	t.Setenv("KACU_VAULT", b.vault)
	if r := b.health(); len(r.Vaults) != 1 {
		t.Fatalf("KACU_VAULT not read: %s", b.lastOut)
	}
}

// A bad line in a vault's list makes health say which line, never what is
// in it: health's findings go to JSON and a monitoring tool.
func TestHealthNamesNoFileFromABadList(t *testing.T) {
	freshVaults(t)
	b := newBox(t)
	listPath := filepath.Join(b.vault, "list.txt")
	for _, c := range []struct{ list, want string }{
		{"fine.txt\nC:/clients/Jansen-secret.txt\n", "line 2 is not a valid name: an absolute path"},
		{"clients/../Jansen-secret.txt\n", "line 1 is not a valid name"},
		{"clients/Jansen-secret.txt\nclients/jansen-SECRET.txt\n", "two files that would be one on Windows"},
	} {
		os.WriteFile(listPath, []byte(c.list), 0o600)
		r := b.health()
		if got := strings.Join(codes(r), ","); got != "warn unreadable" {
			t.Fatalf("%q: %s\n%s", c.list, got, b.lastOut)
		}
		if !strings.Contains(r.Findings[0].Detail, c.want) {
			t.Errorf("%q: detail %q, want %q", c.list, r.Findings[0].Detail, c.want)
		}
		for _, part := range []string{"Jansen", "jansen", "secret", "SECRET", "clients", "fine"} {
			if strings.Contains(b.lastOut, part) {
				t.Errorf("%q: health named %q from the list:\n%s", c.list, part, b.lastOut)
			}
		}
		// The person at the vault still sees the line.
		if code := b.run("", "status"); code == 0 || !strings.Contains(b.lastErr+b.lastOut, "ecret") {
			t.Errorf("%q: status did not name the bad line: %d %s%s", c.list, code, b.lastOut, b.lastErr)
		}
	}
	os.WriteFile(listPath, nil, 0o600)
	// A bad added folder in kacu.toml is not quoted either.
	cfg := filepath.Join(b.vault, configName)
	data, _ := os.ReadFile(cfg)
	os.WriteFile(cfg, bytes.Replace(data, []byte(`added = "kacu-added"`), []byte(`added = "Jansen-secret/.."`), 1), 0o600)
	if r := b.health(); len(r.Findings) != 1 || strings.Contains(b.lastOut, "Jansen") {
		t.Fatalf("added: %s", b.lastOut)
	}
}

const noHost = `\\kacu-test.invalid\share\vault`

// vaults.txt lines kacu does not read are skipped and said; comments and
// blank lines stay when a vault is added or forgotten.
func TestVaultsSkipsBadLinesAndKeepsComments(t *testing.T) {
	p := freshVaults(t)
	os.MkdirAll(filepath.Dir(p), 0o700)
	mine := "# my own note\n\n# relative, skipped:\nsome/vault\n"
	want := 1
	if runtime.GOOS == "windows" {
		mine += noHost + "\n" + `//kacu-test.invalid/share` + "\n" + `\\?\C:\x` + "\n" + `\\.\pipe\x` + "\n" + `/\kacu-test.invalid\s` + "\n"
		want = 6
	}
	os.WriteFile(p, []byte(mine), 0o600)
	b := newBox(t)
	data, _ := os.ReadFile(p)
	if string(data) != mine+b.vault+"\n" {
		t.Fatalf("init did not keep the file as it was:\n%s", data)
	}
	r := b.health()
	skipped := 0
	for _, f := range r.Findings {
		if f.Code == "skipped" {
			skipped++
		}
	}
	if skipped != want || len(r.Vaults) != 1 || !strings.Contains(b.lastOut, "line 4 was skipped: not a full path") {
		t.Fatalf("skipped %d, want %d:\n%s", skipped, want, b.lastOut)
	}
	b.must("", "vaults", "forget", b.vault, "-y")
	if data, _ := os.ReadFile(p); string(data) != mine {
		t.Fatalf("forget changed more than its line:\n%s", data)
	}
	b.must("", "vaults", "forget", "some/vault", "-y")
	if data, _ := os.ReadFile(p); strings.Contains(string(data), "some/vault") || !strings.HasPrefix(string(data), "# my own note\n\n# relative, skipped:\n") {
		t.Fatalf("a skipped line was not forgotten, or more went:\n%s", data)
	}
	b.must("", "vaults", "add", b.vault, "-y")
	if data, _ := os.ReadFile(p); !strings.HasPrefix(string(data), "# my own note\n") || !strings.HasSuffix(string(data), b.vault+"\n") {
		t.Fatalf("add:\n%s", data)
	}
}

// A share or device path is never opened on Windows: it would send the
// Windows sign-in's hash to that computer.
func TestSharesAreRefusedOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("share paths are a Windows thing")
	}
	freshVaults(t)
	b := newBox(t)
	for _, share := range []string{noHost, `//kacu-test.invalid/share`, `\\?\C:\x`, `\\.\pipe\x`} {
		if code := b.run("", "vaults", "add", share, "-y"); code != exitFail || !strings.Contains(b.lastErr+b.lastOut, "share or device path") {
			t.Errorf("vaults add %s: exit %d %s%s", share, code, b.lastOut, b.lastErr)
		}
	}
	t.Setenv("KACU_VAULT", noHost)
	if r := b.health(); len(r.Vaults) != 1 || strings.Join(codes(r), ",") != "warn skipped" {
		t.Fatalf("KACU_VAULT share: %s", b.lastOut)
	}
	var out strings.Builder
	if code := run([]string{"status"}, strings.NewReader(""), &out, &out, nil); code != exitFail || !strings.Contains(out.String(), "KACU_VAULT") {
		t.Fatalf("status with a share in KACU_VAULT: exit %d %s", code, out.String())
	}
}

func TestSameFileComparesInPieces(t *testing.T) {
	dir := t.TempDir()
	big := bytes.Repeat([]byte("kacu"), 50000) // 200 000 bytes: several pieces
	a, b, c := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "c")
	os.WriteFile(a, big, 0o600)
	os.WriteFile(b, big, 0o600)
	other := append([]byte(nil), big...)
	other[len(other)-1] = 'X'
	os.WriteFile(c, other, 0o600)
	if same, err := sameFile(a, b); !same || err != nil {
		t.Fatalf("same files: %v %v", same, err)
	}
	if same, err := sameFile(a, c); same || err != nil {
		t.Fatalf("last byte differs: %v %v", same, err)
	}
	os.WriteFile(c, big[:len(big)-1], 0o600)
	if same, _ := sameFile(a, c); same {
		t.Fatal("shorter file taken as the same")
	}
}
