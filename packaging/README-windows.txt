FortyCollect for Windows
========================

Installer zip
  FortyCollect_..._x64-setup.exe   Recommended. Installs for your user and adds a Start menu entry.
  FortyCollect_..._x64_en-US.msi   For deployment with Intune/GPO.

Portable zip
  FortyCollect_..._portable.exe    Runs without installing. Needs the Microsoft Edge WebView2
                                   runtime, which is built into Windows 11 and current Windows 10.

The app is not code-signed yet. Windows SmartScreen may show "Windows protected your PC":
click "More info", then "Run anyway".

Updates
  FortyCollect tells you when a new version is ready. Click "Update now".
  Downloads come only from FortyCollect's GitHub releases
  and are checked before they are installed.

Where your data lives
  Encrypted vault and audit log: %APPDATA%\dk.fortycollect.app\
  Vault key: Windows Credential Manager (DPAPI), tied to your Windows account.
  The portable version uses the same places, so it shares data with the installed version.

FortyCollect is read-only by default. Changes are only sent after a pop-up that shows
exactly what will be sent, with write mode switched on.
