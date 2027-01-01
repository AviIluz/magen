# Verification status

## Completed in this session

- `go test ./...` on Linux.
- `GOOS=windows GOARCH=amd64 go build ./...` cross-compilation.

These checks do not execute the Windows binaries or prove behavior on Windows.

## Not verified

- A `windows-latest` GitHub Actions run, including Windows tests and the install, proxy, browser, upgrade, and uninstall smoke checks. Creating the requested workflow was blocked by the environment's authorization gate.
- A downloadable GitHub release asset for `Magen-Setup.exe`; no release was created without Windows execution proof.
- Installation, proxy read-back, browser traffic, certificate trust prompts, cleanup of prior installs, or uninstall on a real Windows machine.
- Password entry and window visibility/flicker on a real Windows desktop.
- Image/video inspection in every installed browser, including with a user-approved CA.
- Smart App Control or other Windows reputation warnings on a user's device.

`Magen-Setup.exe` is unsigned; no paid signing service was used. Smart App Control or organization policy may block it.
