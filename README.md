# KACU

KACU keeps a folder's sensitive files (recovery codes, certificates,
research notes) encrypted behind a password that exists only in your head.
Unlock it to work with the files, lock it again when done. The locked vault is
a single file you can copy anywhere, such as a cloud folder or a USB stick. If
KACU itself is gone, any computer with OpenSSL still opens it.

- One small program (`kacu`, Go standard library only) for Windows, Linux and
  macOS. On Windows a window (`gui/kacu-gui.ps1`) sits on top of it: drop files
  on it to add them.
- The archive is OpenSSL's own format: AES-256-CBC, with its key made from your
  password by PBKDF2-SHA256 (600,000 rounds by default). There is no KACU
  format to get locked into.
- Every write is checked before it counts. The new archive is decrypted again
  and compared file by file, then renamed over the old one in one step, so
  there is never a moment without an archive. The archive before stays as
  `ARCHIVE.prev`, and a manifest inside (`KACU-MANIFEST.sha256`) catches a
  damaged or altered file when the vault is opened.
- A change shows its plan first. Without `-y` nothing happens (exit 3), and
  `-n` only shows the plan. Every command answers in JSON with `-o json`.

## Build

```sh
go build -trimpath -o kacu .        # kacu.exe on Windows
go test ./...
```

## Use

```sh
kacu init --vault ~/vault --workspace ~/work --backup ~/Cloud/vault-copy -y
export KACU_VAULT=~/vault           # or --vault DIR on every command

kacu add codes.pdf certificates/ -y # into the workspace, or straight into a locked archive
kacu lock -y                        # the first lock asks the password twice
kacu status                         # no password needed
kacu unlock -y
kacu get kacu-added/codes.pdf --to ~/Desktop -y   # one file out, the vault stays locked
kacu list
kacu remove kacu-added/old.txt -y
kacu passwd -y
kacu backup -y
kacu health                         # every vault known here, no password
```

`get --to` takes a folder (one that exists, or a path ending in `/` or `\`,
made if missing) or the new file's own name, like `cp`.

The password is asked on the terminal without echo. A program hands it over
with `--password-stdin`: one password per line, never on the command line.
For `passwd` that is the current password, then the new one twice.

### The vault

`kacu init` makes a folder holding:

| File | What it is |
|---|---|
| `kacu.toml` | Settings: `workspace`, `archive`, `list`, `added`, `backup`, `iterations` |
| `vault.tar.enc` | The encrypted archive (`archive`) |
| `list.txt` | The files in the vault, relative to the workspace (`list`), one per line |
| `RECOVERY.txt` | How to open the archive with OpenSSL alone |

The vault folder, the archive and the list live outside the workspace, so a
lock can never mistake them for plain files; `kacu init` refuses otherwise.
Names in the vault are refused when Windows could not hold them: two names
that differ only in case, a trailing dot or space, `< > " | ? *`, or a
device name such as `CON` or `NUL`. That keeps a vault made on Linux
openable on Windows. A folder in the workspace that is a link or a junction
is never followed.

`added` is the folder inside the workspace (`kacu-added` by default) that
`kacu add` puts files under. A file `add`s as `kacu-added/NAME` and a folder
as `kacu-added/FOLDER/...`. The originals stay where they were: delete them
yourself once `kacu get` has shown the vault holds them.

The states, as `kacu status` reports them:

| State | Meaning |
|---|---|
| `new` | Nothing in the vault yet |
| `open` | Every file is plain in the workspace |
| `closed` | Every file is only in the archive |
| `partly-open` | Some files are plain. `lock` encrypts those and keeps the archive's copy of the rest |
| `missing` | Files are listed but are neither in the workspace nor in an archive |

`lock` writes with the password the archive already has, so a typo cannot
lock your files behind a password nobody knows. `passwd` changes it.
`unlock` never overwrites: a workspace file that differs from the archive's
copy is left alone and named, and the next `lock` keeps the workspace copy.

`backup` in `kacu.toml` names a folder that gets a copy of the archive and
`RECOVERY.txt` after every change. The list never goes there, because it
names what is inside.

### The vaults kacu knows, and their health

`kacu init -y` remembers the vault it makes in `vaults.txt`, one folder a
line, in your config folder (`%APPDATA%\kacu` on Windows, `~/.config/kacu`
on Linux, `~/Library/Application Support/kacu` on a Mac). A vault made
before goes in with `kacu vaults add DIR -y`; `kacu vaults forget DIR -y`
takes one off the list and leaves the vault as it is. `kacu vaults` lists
them. Both change only the line they add or take out: comments and blank
lines you put in `vaults.txt` stay.

A line must be a full path to a folder on this computer. A relative path is
skipped, and so, on Windows, is a share or device path (`\\host\share`,
`//host/share`, `\\?\`, `\\.\`), in `vaults.txt` and in `KACU_VAULT`:
opening a share sends your Windows sign-in's hash to that computer.
`kacu vaults add` refuses one; `kacu vaults forget LINE -y` takes a skipped
line out.

`kacu health` reads every known vault (and `KACU_VAULT`, or only the one
`--vault` names) without a password, and reports what needs a look:

| Code | Severity | When |
|---|---|---|
| `open` | warn | the vault is open or partly open: files are plain in the workspace |
| `missing` | critical | the archive is gone, or listed files are neither plain nor in an archive |
| `backup` | warn | the backup folder's copy is missing, differs from the archive, or cannot be read |
| `unreadable` | warn | the vault's folder, settings or list cannot be read (a bad list line is named by its number) |
| `skipped` | warn | a `vaults.txt` line or `KACU_VAULT` was not read: a relative path, or a share or device path on Windows |

With `-o json` each finding has `code`, `severity`, `subject` (the vault's
folder), `title`, `detail` and `fix`, beside each vault's status. A finding
names a vault's folder and counts its files; it never names a file in it.
It exits 0 when it could look, whatever it found, so a monitoring tool can
run it on a schedule.

### On Windows

Put `kacu.exe` beside `gui/kacu-gui.ps1`, then make a desktop shortcut:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File gui\kacu-gui.ps1 -Vault C:\path\to\vault -CreateShortcut
```

The shortcut starts the window for that vault. `-Icon FILE.ico` gives the
shortcut an icon. An existing `KACU.lnk` is kept as `KACU.lnk.bak-DATE`.

## Opening a vault without KACU

```sh
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -in vault.tar.enc -out vault.tar
tar -xf vault.tar
sha256sum -c KACU-MANIFEST.sha256
```

Use the `iterations` from `kacu.toml`. `RECOVERY.txt` in the vault (and
beside the backup copy) holds this command with the right numbers. Git for
Windows brings `openssl`, `tar` and `sha256sum`.

## What it protects, and what not

- **Protected:** the locked archive and every copy of it. Without the password
  it is AES-256 behind PBKDF2, and nothing in it is readable, not even the
  file names.
- **Not protected while open:** the files are plain in the workspace. A backup
  or sync program that copies the workspace copies them too. Keep the
  workspace outside synced folders, or let your backup skip it while
  `kacu status -o json` says anything but `closed`.
- **Not protected against a compromised computer:** a keylogger or malware
  running as you sees what you see.
- **Integrity:** CBC has no authentication tag. That is the price of the
  OpenSSL format. The manifest inside the archive catches damage and
  tampering with the files when the vault is opened.
- **The password:** KACU cannot recover a forgotten password. Nobody can.

## KACU 1

KACU 1 was a PowerShell script. It handed openssl the password with a hidden
carriage return after it, in the console's code page, so `openssl` alone could
not open its archives. KACU 2 opens them and says so. The next `lock`, `add`,
`remove` or `passwd` writes the archive with the password alone. To take over
a KACU 1 folder:

```sh
kacu init --vault OLD-FOLDER --workspace WORKSPACE --archive NAME.tar.enc --list LIST.txt --added FOLDER --iter 300000 -y
```

## Licence

AGPL-3.0-only, see [LICENSE](LICENSE).
