# Installs the previous build on this Windows machine and lets it update itself
# to the next one: setup, MSI and portable. Expects both builds packaged in
# $Old and $New (tools/package-windows.ps1), made with the "update-test" feature.
param([string]$Old, [string]$New, [string]$OldVersion, [string]$NewVersion)
$ErrorActionPreference = "Stop"
$port = 8765
$work = Join-Path ([IO.Path]::GetTempPath()) "fc-update-test"
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
$site = "$work/site"
New-Item -ItemType Directory -Force "$site/latest/download", "$site/download/v$NewVersion", "$work/old" | Out-Null
Get-ChildItem $Old -Filter *.zip | ForEach-Object { Expand-Archive $_ "$work/old" -Force }
$vault = "$env:APPDATA/dk.fortycollect.app/vault.fcv"

function Publish {
  & "C:/Program Files/Git/bin/bash.exe" tools/update-manifest.sh ($New -replace '\\', '/') $NewVersion
  if ($LASTEXITCODE) { throw "update.json was not made" }
  Copy-Item "$New/*.zip" "$site/download/v$NewVersion/"
  Copy-Item "$New/update.json" "$site/latest/download/" -Force
}
function Version($exe) { if (Test-Path $exe) { (Get-Item $exe).VersionInfo.ProductVersion } }
function Stop-App {
  Get-Process fortycollect*, FortyCollect_* -ErrorAction SilentlyContinue | Stop-Process -Force
  Start-Sleep 2
}
function Start-App($exe, [switch]$Update) {
  if ($Update) { $env:FORTY_UPDATE_PORT = $port } else { Remove-Item Env:FORTY_UPDATE_PORT -ErrorAction SilentlyContinue }
  Start-Process $exe
}
# Runs one case; a failure is reported and the other cases still run.
$failed = @()
function Test-Update($what, $exe, $after) {
  try { Invoke-Case $what $exe $after } catch {
    $script:failed += $what
    Write-Host "FAILED  $_"
    Get-ChildItem (Split-Path $exe), (Split-Path $after), "$env:LOCALAPPDATA/dk.fortycollect.app" -Recurse -Depth 1 -ErrorAction SilentlyContinue | Select-Object FullName, Length | Out-String -Width 200 | Write-Host
    Stop-App
  }
}
function Invoke-Case($what, $exe, $after) {
  if ((Version $exe) -ne $OldVersion) { throw "$what : the old version is not installed at $exe" }
  $env:FORTY_UPDATE_SEED = "1"
  Start-App $exe
  Start-Sleep 8
  Remove-Item Env:FORTY_UPDATE_SEED
  Stop-App
  $before = (Get-FileHash $vault).Hash
  Start-App $exe -Update
  $end = (Get-Date).AddSeconds(120)
  do {
    Start-Sleep 2
    $up = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and ($_.Path -replace '\\', '/') -eq ($after -replace '\\', '/') }
  } until (((Version $after) -eq $NewVersion -and $up) -or (Get-Date) -gt $end)
  if ((Version $after) -ne $NewVersion) { throw "$what : still $(Version $exe) after the update" }
  if (-not $up) { throw "$what : the new version did not start" }
  Start-Sleep 12
  if ((Get-FileHash $vault).Hash -ne $before) { throw "$what : the vault changed" }
  if (Test-Path "$after.old") { throw "$what : the old program file was left behind" }
  Write-Host "ok  $what : $OldVersion -> $NewVersion, started again, vault unchanged"
  Stop-App
}

$server = Start-Process python -ArgumentList "-m", "http.server", $port, "--bind", "127.0.0.1", "--directory", $site -PassThru -WindowStyle Hidden
try {
  $setup = (Get-ChildItem "$work/old" -Filter *-setup.exe).FullName
  $msi = (Get-ChildItem "$work/old" -Filter *.msi).FullName
  $user = "$env:LOCALAPPDATA/FortyCollect/fortycollect.exe"

  Start-Process $setup -ArgumentList "/S" -Wait
  Publish
  # One changed byte in the download.
  $zip = "$site/download/v$NewVersion/FortyCollect_${NewVersion}_Windows_x64_Installer.zip"
  $bytes = [IO.File]::ReadAllBytes($zip)
  $bytes[1000] = $bytes[1000] -bxor 1
  [IO.File]::WriteAllBytes($zip, $bytes)
  Start-App $user -Update
  Start-Sleep 15
  if ((Version $user) -ne $OldVersion) { throw "a changed download was installed" }
  Write-Host "ok  a changed download is refused"
  Stop-App

  Publish
  Test-Update "Setup" $user $user
  Start-Process "$env:LOCALAPPDATA/FortyCollect/uninstall.exe" -ArgumentList "/S" -Wait
  Start-Sleep 5

  $r = Start-Process msiexec -ArgumentList "/i", "`"$msi`"", "/quiet", "/norestart", "/l*v", "`"$work\msi.log`"" -Wait -PassThru
  # The MSI reuses the folder of an earlier Setup, if there was one.
  $machine = "$env:ProgramFiles/FortyCollect/fortycollect.exe", $user | Where-Object { Test-Path $_ } | Select-Object -First 1
  Write-Host "MSI exit code $($r.ExitCode), installed at $machine"
  if (-not $machine) { Get-Content "$work\msi.log" -Tail 60; $machine = $user }
  Test-Update "MSI" $machine $machine

  New-Item -ItemType Directory -Force "$work/portable" | Out-Null
  Copy-Item "$work/old/FortyCollect_${OldVersion}_portable.exe" "$work/portable/"
  Test-Update "Portable" "$work/portable/FortyCollect_${OldVersion}_portable.exe" "$work/portable/FortyCollect_${NewVersion}_portable.exe"
} finally {
  Stop-App
  Stop-Process $server -ErrorAction SilentlyContinue
}
if ($failed) { throw "failed: $($failed -join ', ')" }
