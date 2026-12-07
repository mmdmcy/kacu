// KACU: a folder's files encrypted behind a password that is only in your
// head, opened again by KACU or, on any computer, by OpenSSL alone.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const version = "2.1.0"

const (
	exitOK      = 0
	exitFail    = 1
	exitUsage   = 2
	exitApprove = 3
)

type options struct {
	cmd       string
	args      []string
	json      bool
	yes       bool
	plan      bool
	vault     string
	stdinPass bool
	to        string
	workspace string
	backup    string
	archive   string
	list      string
	added     string
	iter      int
}

func (o options) vaultDir() (string, error) {
	if o.vault != "" {
		return o.vault, nil
	}
	if env := os.Getenv("KACU_VAULT"); env != "" {
		if shareOrDevice(env) {
			return "", fmt.Errorf("KACU_VAULT %q was skipped: %s; set it to a folder on this computer, or name one with --vault DIR", env, whyShare)
		}
		return env, nil
	}
	return ".", nil
}

type usageError string

func (e usageError) Error() string { return string(e) }

var errApproval = errors.New("needs approval")

const usage = `kacu: a folder's files encrypted behind a password only you know.

  kacu status                      the vault's state (no password)
  kacu unlock -y                   put the files back in the workspace
  kacu lock -y                     encrypt them and remove the plain copies
  kacu add PATH... -y              add files or folders (into the archive when closed)
  kacu get NAME --to PATH -y       take one file out, the vault stays closed
  kacu list                        what is in the archive
  kacu remove NAME -y              take a file out of the vault for good
  kacu passwd -y                   change the password
  kacu backup -y                   copy the archive to the backup folder now
  kacu init --workspace DIR [--backup DIR] -y   make a vault in --vault DIR
  kacu vaults                      the vaults kacu knows here (init adds each)
  kacu vaults add DIR -y           remember a vault made before (forget DIR -y)
  kacu health                      every known vault: open, lost, or its backup
                                   copy not its archive, as findings (no password)

Options: --vault DIR (or KACU_VAULT; else the current folder), -o json,
--password-stdin (one password a line: current, then new and new again
where asked), -n shows the plan (also with -y), -y does it. A change without
-y shows its plan and exits 3. Exit codes: 0 done, 1 failed, 2 usage, 3
needs -y. After -- every word is a name, even one starting with -.

init also takes --archive NAME, --list NAME, --added FOLDER and --iter N to
take over an existing archive. RECOVERY.txt in the vault says how to open
it with OpenSSL alone.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, terminalAsk))
}

func parseArgs(args []string) (options, error) {
	var o options
	value := func(i *int, flag string) (string, error) {
		if *i+1 >= len(args) {
			return "", usageError(flag + " needs a value")
		}
		*i++
		return args[*i], nil
	}
	// -o json holds for a usage error too, wherever it stands.
	for i, a := range args {
		if a == "--" {
			break
		}
		if (a == "-o" || a == "--output") && i+1 < len(args) && args[i+1] == "json" {
			o.json = true
		}
	}
	names := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		var err error
		if names {
			if o.cmd == "" {
				o.cmd = a
			} else {
				o.args = append(o.args, a)
			}
			continue
		}
		switch a {
		case "--":
			names = true
		case "-y", "--yes":
			o.yes = true
		case "-n", "--plan":
			o.plan = true
		case "--password-stdin":
			o.stdinPass = true
		case "-o", "--output":
			var v string
			if v, err = value(&i, a); err == nil {
				switch v {
				case "json":
					o.json = true
				case "text":
				default:
					err = usageError("-o takes json or text")
				}
			}
		case "--vault":
			o.vault, err = value(&i, a)
		case "--to":
			o.to, err = value(&i, a)
		case "--workspace":
			o.workspace, err = value(&i, a)
		case "--backup":
			o.backup, err = value(&i, a)
		case "--archive":
			o.archive, err = value(&i, a)
		case "--list":
			o.list, err = value(&i, a)
		case "--added":
			o.added, err = value(&i, a)
		case "--iter":
			var v string
			if v, err = value(&i, a); err == nil {
				if o.iter, err = strconv.Atoi(v); err != nil || o.iter < 1 {
					err = usageError("--iter takes a number above 0")
				}
			}
		case "-h", "--help":
			o.cmd = "help"
		default:
			if strings.HasPrefix(a, "-") && a != "-" {
				return o, usageError("unknown option " + a)
			}
			if o.cmd == "" {
				o.cmd = a
			} else {
				o.args = append(o.args, a)
			}
		}
		if err != nil {
			return o, err
		}
	}
	if o.cmd == "" {
		o.cmd = "help"
	}
	return o, nil
}

// changes are the commands that ask for -y.
var changes = map[string]bool{"lock": true, "unlock": true, "add": true, "get": true, "remove": true, "passwd": true, "backup": true, "init": true}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, term func(string) (string, error)) int {
	o, err := parseArgs(args)
	if err == nil {
		var res result
		res, err = dispatch(o, stdin, term)
		return report(o, stdout, stderr, res, err)
	}
	return report(o, stdout, stderr, result{}, err)
}

func dispatch(o options, stdin io.Reader, term func(string) (string, error)) (result, error) {
	switch o.cmd {
	case "help":
		return result{Action: "help", Done: true, Summary: usage}, nil
	case "version":
		return result{Action: "version", Done: true, Summary: "kacu " + version}, nil
	case "init":
		r, err := initVault(o)
		if err == nil && !o.yes && !o.plan {
			err = errApproval
		}
		return r, err
	case "vaults":
		return vaults(o)
	case "health":
		if len(o.args) != 0 {
			return result{Action: "health"}, usageError("kacu health takes no names")
		}
		return health(o)
	}
	if _, ok := changes[o.cmd]; !ok && o.cmd != "status" && o.cmd != "list" {
		return result{}, usageError("unknown command " + o.cmd + " (kacu help)")
	}
	dir, err := o.vaultDir()
	if err == nil {
		dir, err = filepath.Abs(dir)
	}
	if err != nil {
		return result{Action: o.cmd}, err
	}
	c, err := loadConfig(dir)
	if err != nil {
		return result{Action: o.cmd}, err
	}
	v := vault{c}
	ask := newAsker(o, stdin, term)
	need := func(n int) error {
		if len(o.args) != n {
			return usageError("kacu " + o.cmd + ": wrong number of names (kacu help)")
		}
		return nil
	}
	if changes[o.cmd] && (!o.yes || o.plan) {
		r, err := plan(o, v, need)
		if err == nil && !o.plan {
			err = errApproval
		}
		return r, err
	}
	switch o.cmd {
	case "status":
		s, err := v.status()
		return result{Action: "status", Done: true, Summary: s.State, Status: &s}, err
	case "list":
		return v.list(ask)
	case "lock":
		return v.lock(ask)
	case "unlock":
		return v.unlock(ask)
	case "add":
		if len(o.args) == 0 {
			return result{}, usageError("kacu add PATH... -y")
		}
		return v.add(o.args, ask)
	case "get":
		if err := need(1); err != nil {
			return result{}, err
		}
		return v.get(o.args[0], o.to, ask)
	case "remove":
		if err := need(1); err != nil {
			return result{}, err
		}
		return v.remove(o.args[0], ask)
	case "passwd":
		return v.passwd(ask)
	case "backup":
		return v.backup()
	}
	return result{}, usageError("unknown command " + o.cmd)
}

// plan says what a change would do, without a password.
func plan(o options, v vault, need func(int) error) (result, error) {
	r := result{Action: o.cmd}
	switch o.cmd {
	case "lock":
		return v.lockPlan()
	case "unlock":
		r.Summary = fmt.Sprintf("decrypt %s and put its files back in %s (a file there already is left as it is)", v.archivePath(), v.workspace())
	case "add":
		if len(o.args) == 0 {
			return r, usageError("kacu add PATH... -y")
		}
		return v.addPlan(o.args)
	case "get":
		if err := need(1); err != nil {
			return r, err
		}
		r.Summary = fmt.Sprintf("decrypt %s from %s into %s", o.args[0], v.archivePath(), o.to)
	case "remove":
		if err := need(1); err != nil {
			return r, err
		}
		r.Summary = fmt.Sprintf("take %s out of %s for good (the archive before stays as %s)", o.args[0], v.archivePath(), v.prevPath())
	case "passwd":
		r.Summary = "write " + v.archivePath() + " again with a new password"
	case "backup":
		if v.c.Backup == "" {
			return r, fmt.Errorf("the vault names no backup folder")
		}
		r.Summary = "copy " + v.archivePath() + " and RECOVERY.txt to " + v.c.path(v.c.Backup)
	}
	return r, nil
}

func report(o options, stdout, stderr io.Writer, r result, err error) int {
	code := exitOK
	var ue usageError
	switch {
	case errors.Is(err, errApproval):
		code = exitApprove
	case errors.As(err, &ue):
		code = exitUsage
	case err != nil:
		code = exitFail
	}
	if o.json {
		out := struct {
			result
			Error string `json:"error,omitempty"`
			Exit  int    `json:"exit"`
		}{result: r, Exit: code}
		if err != nil && code != exitApprove {
			out.Error = err.Error()
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(out)
		return code
	}
	if r.Status != nil {
		writeStatus(stdout, *r.Status)
	} else if r.Summary != "" {
		prefix := ""
		if code == exitApprove || (o.plan && !r.Done) {
			prefix = "would "
		}
		fmt.Fprintln(stdout, prefix+r.Summary)
	}
	for _, f := range r.Files {
		fmt.Fprintln(stdout, "  "+f)
	}
	for _, m := range r.Members {
		fmt.Fprintf(stdout, "  %-60s %9d  %s\n", m.Name, m.Bytes, m.Changed)
	}
	if r.Backup != "" {
		fmt.Fprintln(stdout, "backup copy: "+r.Backup)
	}
	for _, k := range r.Known {
		fmt.Fprintln(stdout, "  "+k)
	}
	for _, f := range r.Findings {
		fmt.Fprintf(stdout, "%s: %s\n", f.Severity, f.Title)
		if f.Detail != "" {
			fmt.Fprintln(stdout, "  "+f.Detail)
		}
		fmt.Fprintln(stdout, "  fix: "+f.Fix)
	}
	for _, n := range r.Notes {
		fmt.Fprintln(stdout, "note: "+n)
	}
	if code == exitApprove {
		fmt.Fprintln(stdout, "run it again with -y to do it (-n only shows this plan)")
	} else if err != nil {
		fmt.Fprintln(stderr, "kacu: "+err.Error())
	}
	return code
}

func writeStatus(w io.Writer, s Status) {
	fmt.Fprintf(w, "vault      %s\n", s.Vault)
	fmt.Fprintf(w, "state      %s: %d file(s), %d plain in the workspace\n", s.State, s.Files, s.Present)
	fmt.Fprintf(w, "workspace  %s\n", s.Workspace)
	if s.ArchiveChanged != "" {
		fmt.Fprintf(w, "archive    %s (%d bytes, written %s)\n", s.Archive, s.ArchiveBytes, s.ArchiveChanged)
	} else {
		fmt.Fprintf(w, "archive    %s (not made yet)\n", s.Archive)
	}
	if s.Backup != "" {
		fmt.Fprintf(w, "backup     %s: %s\n", s.Backup, s.BackupState)
	}
	fmt.Fprintf(w, "next       %s\n", s.Next)
}

// newAsker reads passwords from stdin's lines (--password-stdin) or the
// terminal. A line ends at \n; one \r before it is dropped too.
func newAsker(o options, stdin io.Reader, term func(string) (string, error)) askFunc {
	var lines *bufio.Reader
	return func(prompts ...string) ([]string, error) {
		out := make([]string, 0, len(prompts))
		for _, p := range prompts {
			if o.stdinPass {
				if lines == nil {
					lines = bufio.NewReader(stdin)
				}
				line, err := lines.ReadString('\n')
				if err != nil && (err != io.EOF || line == "") {
					return nil, fmt.Errorf("--password-stdin: %d password line(s) expected, fewer were given", len(prompts))
				}
				out = append(out, strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"))
				continue
			}
			pw, err := term(p)
			if err != nil {
				return nil, err
			}
			out = append(out, pw)
		}
		for _, pw := range out {
			if pw == "" {
				return nil, errors.New("an empty password")
			}
		}
		return out, nil
	}
}
