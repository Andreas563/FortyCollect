FortyCollect for macOS (Apple Silicon and Intel)
=================================================

Installer zip
  FortyCollect_..._universal.dmg   Open it and drag FortyCollect to Applications.

Portable zip
  FortyCollect.app                 Runs from any folder, no install needed.

The app is not signed or notarised yet, so macOS will refuse to open it the first time.
To open it: right-click (or Control-click) FortyCollect.app, choose Open, then Open again.
If macOS still says it is damaged, run this once in Terminal:
  xattr -dr com.apple.quarantine /path/to/FortyCollect.app

Where your data lives
  Encrypted vault and audit log: ~/Library/Application Support/dk.fortycollect.app/
  Vault key: your login Keychain (macOS may ask once to allow access).

FortyCollect is read-only by default. Changes are only sent after a pop-up that shows
exactly what will be sent, with write mode switched on.
