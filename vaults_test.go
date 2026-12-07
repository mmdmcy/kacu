package main

import (
	"encoding/json"
	"os"
	"path/filepath"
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
	writeVaults([]string{gone})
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
