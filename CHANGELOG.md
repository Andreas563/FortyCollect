# What changed

The section of a version is shown in the app when that update is offered.

## 0.7.0

- Customer report: one file to hand to a customer. You choose the parts and see a preview of exactly what is saved. It never holds passwords, keys, comments or CLI.
- Sessions show IPv4 and IPv6, from every VDOM or the one you choose, and say so if a VDOM could not be read.
- Broad policies and internet traffic are judged correctly when VDOMs use the same policy ID, and for IPv6.
- Large session lists open faster.

## 0.6.1

- Safer sending: nothing is sent if the FortiGate's address, port, username or name changed after the pop-up opened, or if the text has characters that do not show.
- More commands need the pop-up, for example `get test`, which can restart a FortiOS process.
- The audit log notices entries missing at the end, and passwords and keys in it are masked. They are also masked in command output.
- Importing a backup keeps the vault it replaces, still encrypted.
- Connecting is faster, and best practice handles thousands of policies much quicker.
- Clients are read from every VDOM. Read-only commands that never end stop after two minutes.

## 0.6.0

- One-click update: FortyCollect tells you when a new version is ready, checks the download, installs it and opens again.
- Automatic checks can be turned off on the Security page.
- Docker: the Security page shows the command that updates the container.
