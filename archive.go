package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"
)

// manifestName is the last member of every archive KACU writes: each file's
// SHA-256 in sha256sum's format, so a damaged or altered file is found when
// the vault is opened, by KACU or by hand (sha256sum -c KACU-MANIFEST.sha256).
const manifestName = "KACU-MANIFEST.sha256"

type entry struct {
	Name    string
	Data    []byte
	ModTime time.Time
}

func (e entry) sum() [32]byte { return sha256.Sum256(e.Data) }

// nameError is a name KACU does not take. Its Error quotes the name, for the
// person at the vault; why says what is wrong without it.
type nameError struct{ name, why string }

func (e *nameError) Error() string {
	return fmt.Sprintf("%q is not a name KACU takes: %s", e.name, e.why)
}

// cleanMember checks a name inside the vault (a list line or a tar member):
// a relative path with forward slashes that stays inside the workspace.
func cleanMember(name string) (string, error) {
	n := strings.TrimPrefix(name, "./")
	bad := func(why string) (string, error) {
		return "", &nameError{name, why}
	}
	if n == "" {
		return bad("empty")
	}
	if strings.HasPrefix(n, "/") || strings.Contains(n, ":") {
		return bad("an absolute path")
	}
	if strings.Contains(n, `\`) {
		return bad(`written with \ (KACU writes / between folders)`)
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return bad("a control character")
		}
	}
	if strings.ContainsAny(n, `<>"|?*`) {
		return bad(`one of < > " | ? *, which Windows does not allow in a name`)
	}
	for _, part := range strings.Split(n, "/") {
		if part == "" || part == "." || part == ".." {
			return bad("a folder part that is empty, . or ..")
		}
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return bad("a part ending in a dot or a space, which Windows drops")
		}
		dev, _, _ := strings.Cut(strings.ToUpper(part), ".")
		if reservedName(strings.TrimRight(dev, " ")) {
			return bad("a device name Windows reserves (CON, NUL, COM1 and the like)")
		}
	}
	if n == manifestName {
		return bad("the name of KACU's own manifest")
	}
	return path.Clean(n), nil
}

func reservedName(s string) bool {
	switch s {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(s) == 4 && (strings.HasPrefix(s, "COM") || strings.HasPrefix(s, "LPT")) && s[3] >= '1' && s[3] <= '9' {
		return true
	}
	return false
}

// fold is a name as Windows compares it: Foo.txt and foo.txt are one file
// there, so a vault never holds both.
func fold(name string) string { return strings.ToLower(name) }

// foldError is two names that would be one file on Windows; its Error names
// both.
type foldError struct{ a, b string }

func (e *foldError) Error() string {
	return fmt.Sprintf("%s and %s would be the same file on Windows; rename one", e.a, e.b)
}

// sameOnWindows says which two names would be one file on Windows.
func sameOnWindows(names []string) error {
	seen := map[string]string{}
	for _, n := range names {
		if other, ok := seen[fold(n)]; ok && other != n {
			return &foldError{other, n}
		}
		seen[fold(n)] = n
	}
	return nil
}

func packTar(entries []entry) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	var manifest strings.Builder
	newest := time.Unix(0, 0)
	for _, e := range entries {
		fmt.Fprintf(&manifest, "%x  %s\n", e.sum(), e.Name)
		if e.ModTime.After(newest) {
			newest = e.ModTime
		}
		if err := writeMember(tw, e.Name, e.Data, e.ModTime); err != nil {
			return nil, err
		}
	}
	if err := writeMember(tw, manifestName, []byte(manifest.String()), newest); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeMember(tw *tar.Writer, name string, data []byte, mod time.Time) error {
	hdr := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: mod, Typeflag: tar.TypeReg}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

// unpackTar reads every plain file. A name that comes twice (KACU 1 could
// append one) keeps its last copy, as tar does. With a manifest, every file
// must match it.
func unpackTar(data []byte) ([]entry, bool, error) {
	tr := tar.NewReader(bytes.NewReader(data))
	var out []entry
	index := map[string]int{}
	var manifest []byte
	found := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false, errBadPassword
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg, '\x00':
		default:
			return nil, false, fmt.Errorf("the archive holds %q, which is not a plain file", hdr.Name)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			return nil, false, errBadPassword
		}
		if strings.TrimPrefix(hdr.Name, "./") == manifestName {
			manifest, found = body, true
			continue
		}
		name, err := cleanMember(hdr.Name)
		if err != nil {
			return nil, false, fmt.Errorf("the archive holds an unsafe name: %w", err)
		}
		e := entry{Name: name, Data: body, ModTime: hdr.ModTime}
		if i, ok := index[name]; ok {
			out[i] = e
		} else {
			index[name] = len(out)
			out = append(out, e)
		}
	}
	if err := sameOnWindows(entryNamesOf(out)); err != nil {
		return nil, found, fmt.Errorf("the archive holds two names for one file: %w", err)
	}
	if found {
		if err := checkManifest(manifest, out); err != nil {
			return nil, true, err
		}
	}
	return out, found, nil
}

func entryNamesOf(entries []entry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Name
	}
	return out
}

func checkManifest(manifest []byte, entries []entry) error {
	want := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(manifest))
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		sum, name, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != 64 {
			return fmt.Errorf("the archive's manifest is damaged: %q", line)
		}
		want[name] = sum
	}
	for _, e := range entries {
		s := e.sum()
		sum, ok := want[e.Name]
		if !ok {
			return fmt.Errorf("the archive holds %s, which its manifest does not name: altered or damaged", e.Name)
		}
		if sum != hex.EncodeToString(s[:]) {
			return fmt.Errorf("%s does not match the archive's manifest: altered or damaged", e.Name)
		}
		delete(want, e.Name)
	}
	for name := range want {
		return fmt.Errorf("the archive's manifest names %s, which is missing: altered or damaged", name)
	}
	return nil
}
