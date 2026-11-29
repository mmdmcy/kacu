# KACU's window on Windows: a thin face over kacu.exe, which does all the
# work. Run with Windows PowerShell 5.1 or PowerShell 7:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -STA -File kacu-gui.ps1 -Vault C:\path\to\vault
#
# -CreateShortcut puts a KACU shortcut on the desktop that starts this window
# for -Vault (-Icon FILE.ico gives it an icon). kacu.exe is looked for beside
# this script, then on PATH; -Kacu names it.
param(
  [Parameter(Mandatory = $true)][string]$Vault,
  [string]$Kacu,
  [switch]$CreateShortcut,
  [string]$Icon,
  [switch]$Smoke
)

$ErrorActionPreference = "Stop"
$Vault = [System.IO.Path]::GetFullPath($Vault)
# A trailing \ would escape the closing quote in the shortcut's arguments.
if ($Vault.Length -gt 3) { $Vault = $Vault.TrimEnd('\') }

if (-not $Kacu) {
  $beside = Join-Path $PSScriptRoot "kacu.exe"
  if (Test-Path $beside) { $Kacu = $beside }
  else {
    $found = Get-Command kacu.exe -ErrorAction SilentlyContinue
    if ($found) { $Kacu = $found.Source }
  }
}

if ($CreateShortcut) {
  $link = Join-Path ([Environment]::GetFolderPath("Desktop")) "KACU.lnk"
  if (Test-Path $link) {
    $stamp = Get-Date -Format "yyyy-MM-dd-HHmmss"
    Move-Item $link "$link.bak-$stamp"
    Write-Output "kept the old shortcut as $link.bak-$stamp"
  }
  $shell = New-Object -ComObject WScript.Shell
  $s = $shell.CreateShortcut($link)
  $s.TargetPath = (Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe")
  $s.Arguments = "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File `"$PSCommandPath`" -Vault `"$Vault`""
  $s.WorkingDirectory = $Vault
  if ($Icon) { $s.IconLocation = [System.IO.Path]::GetFullPath($Icon) }
  $s.Save()
  Write-Output "made $link"
  exit 0
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

function Show-Fatal($text) {
  [System.Windows.Forms.MessageBox]::Show($text, "KACU", 0, 16) | Out-Null
  exit 1
}

if (-not $Kacu -or -not (Test-Path $Kacu)) {
  Show-Fatal "kacu.exe not found beside this script or on PATH; build it (go build) or name it with -Kacu."
}

# Windows' rule for one argument on a command line.
function Quote-Arg([string]$a) {
  if ($a -ne "" -and $a -notmatch '[\s"]') { return $a }
  $q = $a -replace '(\\*)"', '$1$1\"'
  $q = $q -replace '(\\+)$', '$1$1'
  return '"' + $q + '"'
}

# Run-Kacu runs kacu.exe for the vault and returns its JSON answer. Passwords
# go on its standard input as UTF-8, one a line, never on the command line.
function Run-Kacu([string[]]$Words, [string[]]$Passwords) {
  $all = @("--vault", $Vault, "-o", "json") + $Words
  if ($Passwords) { $all += "--password-stdin" }
  $info = New-Object System.Diagnostics.ProcessStartInfo
  $info.FileName = $Kacu
  $info.Arguments = (($all | ForEach-Object { Quote-Arg $_ }) -join " ")
  $info.UseShellExecute = $false
  $info.CreateNoWindow = $true
  $info.RedirectStandardInput = $true
  $info.RedirectStandardOutput = $true
  $info.RedirectStandardError = $true
  $info.StandardOutputEncoding = [System.Text.Encoding]::UTF8
  $p = [System.Diagnostics.Process]::Start($info)
  if ($Passwords) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes((($Passwords -join "`n") + "`n"))
    $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $p.StandardInput.BaseStream.Flush()
  }
  $p.StandardInput.Close()
  # Both streams are read at once, so a long error output cannot stall it.
  $errTask = $p.StandardError.ReadToEndAsync()
  $out = $p.StandardOutput.ReadToEnd()
  $err = $errTask.Result
  $p.WaitForExit()
  try { $answer = $out | ConvertFrom-Json }
  catch { $answer = [pscustomobject]@{ exit = $p.ExitCode; error = ("kacu.exe gave no answer: " + $err + $out) } }
  return $answer
}

function Answer-Text($a) {
  $lines = @()
  if ($a.error) { $lines += "[!!] " + $a.error + "  (x_x)" }
  elseif ($a.summary) { $lines += $a.summary }
  if ($a.backup) { $lines += "backup copy: " + $a.backup }
  foreach ($n in @($a.notes)) { if ($n) { $lines += "note: " + $n } }
  return ($lines -join "`r`n")
}

$black = [System.Drawing.Color]::Black
$white = [System.Drawing.Color]::White
$grey = [System.Drawing.Color]::Gainsboro
$dim = [System.Drawing.Color]::DimGray
$script:busy = $false
$script:state = "unknown"

$logo = @'
 _  __    _    ____ _   _
| |/ /   / \  / ___| | | |
| ' /   / _ \| |   | | | |
| . \  / ___ \ |___| |_| |
|_|\_\/_/  \_\____|\___/
'@

function New-Label($text, $x, $y, $w, $h, $size, $bold, $color) {
  $l = New-Object System.Windows.Forms.Label
  $l.Text = $text
  $style = if ($bold) { [System.Drawing.FontStyle]::Bold } else { [System.Drawing.FontStyle]::Regular }
  $l.Font = New-Object System.Drawing.Font("Consolas", $size, $style)
  $l.ForeColor = $color
  $l.BackColor = $black
  $l.Location = New-Object System.Drawing.Point($x, $y)
  $l.Size = New-Object System.Drawing.Size($w, $h)
  return $l
}

function New-Button($text, $x, $y, $main) {
  $b = New-Object System.Windows.Forms.Button
  $b.Text = $text
  $b.Font = New-Object System.Drawing.Font("Consolas", 9, [System.Drawing.FontStyle]::Bold)
  $b.Location = New-Object System.Drawing.Point($x, $y)
  $b.Size = New-Object System.Drawing.Size(196, 36)
  $b.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
  $b.FlatAppearance.BorderSize = 1
  $b.FlatAppearance.BorderColor = if ($main) { $white } else { $dim }
  $b.BackColor = $black
  $b.ForeColor = if ($main) { $white } else { $grey }
  return $b
}

function New-Field($x, $y) {
  $f = New-Object System.Windows.Forms.TextBox
  $f.Location = New-Object System.Drawing.Point($x, $y)
  $f.Size = New-Object System.Drawing.Size(470, 24)
  $f.UseSystemPasswordChar = $true
  $f.BackColor = $black
  $f.ForeColor = $white
  $f.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
  $f.Font = New-Object System.Drawing.Font("Consolas", 10)
  return $f
}

$form = New-Object System.Windows.Forms.Form
$form.Text = "KACU"
$form.Size = New-Object System.Drawing.Size(660, 540)
$form.FormBorderStyle = "FixedDialog"
$form.StartPosition = "CenterScreen"
$form.BackColor = $black
$form.MaximizeBox = $false
$form.AllowDrop = $true

$form.Controls.Add((New-Label $logo 18 8 360 110 9 $true $white))
$stateLabel = New-Label "" 18 122 610 22 10 $false $grey
$form.Controls.Add($stateLabel)
$backupLabel = New-Label "" 18 144 610 22 9 $false $dim
$form.Controls.Add($backupLabel)
$form.Controls.Add((New-Label ([string]::new([char]0x2550, 92)) 12 170 620 18 9 $false $dim))
$form.Controls.Add((New-Label "password >" 18 200 140 22 10 $true $white))
$field = New-Field 158 197
$form.Controls.Add($field)
$againLabel = New-Label "again    >" 18 232 140 22 10 $true $white
$form.Controls.Add($againLabel)
$again = New-Field 158 229
$form.Controls.Add($again)

$btnUnlock = New-Button "[ UNLOCK ]" 18 272 $true
$btnLock = New-Button "[ LOCK ]" 18 272 $true
$btnGet = New-Button "[ TAKE OUT 1 FILE ]" 222 272 $false
$btnAdd = New-Button "[ + ADD FILES ]" 426 272 $false
foreach ($b in @($btnUnlock, $btnLock, $btnGet, $btnAdd)) { $form.Controls.Add($b) }

$status = New-Label "(o_o) drop files here to add them, or type the password" 18 326 610 170 10 $false $grey
$form.Controls.Add($status)

function Set-Status($text) {
  $status.Text = $text
  $status.ForeColor = $white
  $status.Refresh()
}

function Refresh-State {
  $a = Run-Kacu @("status") $null
  if ($a.error) {
    $script:state = "unknown"
    $stateLabel.Text = "state: unknown"
    Set-Status ("[!!] " + $a.error + "  (x_x)")
  } else {
    $s = $a.status
    $script:state = $s.state
    $stateLabel.Text = "state: " + $s.state.ToUpper() + " - " + $s.files + " file(s), " + $s.present + " plain in the workspace"
    $backupLabel.Text = if ($s.backup) { "backup: " + $s.backup_state } else { "backup: none set" }
  }
  $newVault = ($script:state -eq "open" -and -not $a.status.archive_changed) -or $script:state -eq "new"
  $againLabel.Visible = $newVault
  $again.Visible = $newVault
  $btnUnlock.Visible = $script:state -in @("closed", "partly-open")
  $btnLock.Visible = $script:state -in @("open", "partly-open")
  if ($script:state -eq "partly-open") { $btnLock.Location = New-Object System.Drawing.Point(222, 272) } else { $btnLock.Location = New-Object System.Drawing.Point(18, 272) }
  $btnGet.Visible = $script:state -eq "closed"
  $btnAdd.Visible = $script:state -in @("closed", "open", "new", "missing", "partly-open")
}

function Passwords-For-Write {
  if ($again.Visible) {
    if ($field.Text -ne $again.Text) { throw "the two passwords differ" }
    return @($field.Text, $again.Text)
  }
  return @($field.Text)
}

function Run-Action($busyText, [scriptblock]$work) {
  if ($script:busy) { return }
  $script:busy = $true
  Set-Status ("[....] " + $busyText)
  try {
    $a = & $work
    if ($a) {
      $text = Answer-Text $a
      if (-not $a.error) { $text = $text + "  (^_^)b" }
      Set-Status $text
    }
  } catch {
    Set-Status ("[!!] " + $_.Exception.Message + "  (x_x)")
  } finally {
    $field.Clear()
    $again.Clear()
    $script:busy = $false
    Refresh-State
  }
}

function Need-Password {
  if ($field.Text.Length -lt 1) { throw "type the password first" }
}

function Add-Paths([string[]]$paths) {
  Run-Action "adding" {
    $needs = $script:state -in @("closed", "partly-open")
    if ($needs) { Need-Password; $pws = @($field.Text) } else { $pws = $null }
    Run-Kacu (@("add") + $paths + @("-y")) $pws
  }
}

$btnUnlock.Add_Click({
    Run-Action "unlocking" { Need-Password; Run-Kacu @("unlock", "-y") @($field.Text) }
  })

$btnLock.Add_Click({
    Run-Action "locking" { Need-Password; Run-Kacu @("lock", "-y") (Passwords-For-Write) }
  })

$btnAdd.Add_Click({
    $pick = New-Object System.Windows.Forms.OpenFileDialog
    $pick.Title = "Files to put in the vault"
    $pick.Multiselect = $true
    if ($pick.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Add-Paths $pick.FileNames }
  })

$btnGet.Add_Click({
    Run-Action "reading the vault" {
      Need-Password
      $pw = $field.Text
      $l = Run-Kacu @("list") @($pw)
      if ($l.error) { return $l }
      $pickForm = New-Object System.Windows.Forms.Form
      $pickForm.Text = "Take one file out of the vault"
      $pickForm.Size = New-Object System.Drawing.Size(560, 420)
      $pickForm.StartPosition = "CenterParent"
      $pickForm.BackColor = $black
      $box = New-Object System.Windows.Forms.ListBox
      $box.Location = New-Object System.Drawing.Point(12, 10)
      $box.Size = New-Object System.Drawing.Size(520, 300)
      $box.BackColor = $black
      $box.ForeColor = $white
      $box.Font = New-Object System.Drawing.Font("Consolas", 9)
      foreach ($m in @($l.members)) { $box.Items.Add($m.name) | Out-Null }
      $pickForm.Controls.Add($box)
      $ok = New-Button "[ TAKE THIS FILE OUT ]" 12 320 $true
      $ok.Size = New-Object System.Drawing.Size(520, 32)
      $pickForm.Controls.Add($ok)
      $ok.Add_Click({
          if ($box.SelectedItem) {
            $save = New-Object System.Windows.Forms.SaveFileDialog
            $save.FileName = Split-Path $box.SelectedItem -Leaf
            $save.OverwritePrompt = $false
            if ($save.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
              $pickForm.Tag = @{ name = [string]$box.SelectedItem; to = $save.FileName }
              $pickForm.Close()
            }
          }
        })
      $pickForm.ShowDialog($form) | Out-Null
      $choice = $pickForm.Tag
      if (-not $choice) { return [pscustomobject]@{ summary = "(o_o) nothing taken out" } }
      Run-Kacu @("get", $choice.name, "--to", $choice.to, "-y") @($pw)
    }
  })

$form.Add_DragEnter({
    if ($_.Data.GetDataPresent([System.Windows.Forms.DataFormats]::FileDrop)) { $_.Effect = [System.Windows.Forms.DragDropEffects]::Copy }
  })
$form.Add_DragDrop({
    $paths = [string[]]$_.Data.GetData([System.Windows.Forms.DataFormats]::FileDrop)
    if ($paths) { Add-Paths $paths }
  })

$enter = {
  if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Enter) {
    if ($btnLock.Visible -and $script:state -ne "partly-open") { $btnLock.PerformClick() }
    elseif ($btnUnlock.Visible) { $btnUnlock.PerformClick() }
  }
}
$field.Add_KeyDown($enter)
$again.Add_KeyDown($enter)

Refresh-State

if ($Smoke) {
  $timer = New-Object System.Windows.Forms.Timer
  $timer.Interval = 1500
  $timer.Add_Tick({ $form.Close() })
  $timer.Start()
}

$form.ShowDialog() | Out-Null
