# Magen — handoff to Copilot (2026-12-31)

Source exported from Google Antigravity project "Magen rebuild" after it stopped mid-step-6 (quota). No final test proof from that run; not verified on real Windows. Built artifacts from that run (Magen-Setup.exe 9,950,720 bytes, Magen.exe 8,212,480 bytes, both 2026-12-31 15:27 UTC) are intentionally NOT committed; rebuild from source. `cmd/magen-setup/payload/Magen.exe.gz` was excluded (binary); the build must regenerate it.

## Real-machine failures to fix (all of them, one pass)
1. Protection does not work at all in practice: youtube.com and dubious sites are not blocked. Domain blocking must work without CA. Verify whole chain: engine listening, WinINET system proxy written and verified by read-back, browsers actually passing through proxy, DoH bypass blocked. UI must show truth, not fake "active", with one test button: blocked site + allowed site.
2. CA + in-HTTPS filtering: create, install to CurrentUser Root with visible trust dialog, verify thumbprint in store before marking valid, log every step, clean removal. Extreme image/video filtering in every browser.
3. Password: user is thrown out of the field after ~1 second, no time to type. Field must persist; no refresh/status poll stealing focus. Explain in simple Hebrew in UI why password exists: only so level cannot be lowered / protection turned off without approval. Do not ask password for everything.
4. Flashing windows: every child process (reg/certutil/powershell/taskkill/cmd) with HideWindow + CREATE_NO_WINDOW, status check cached not every few seconds, UI opens once, no restart loop.
5. Normal packaging: one Magen-Setup.exe, double-click, registered in Windows Apps with normal uninstall, upgrade stops previous version itself, no ZIP/PowerShell for user. State signing/Windows warning honestly (unsigned; Smart App Control may block).
6. Netspark-like UI in Windows window AND web, one clean screen, simple Hebrew suitable for Haredi public, no jargon, both UIs on same engine, update immediately. Background process is "filtering engine", never "agent".
7. Uninstall/remnants: last build would not uninstall normally; force removal via PowerShell was needed. Old remnants popped install-error windows with no Apps registration. Normal uninstall must always work even if engine stuck/files corrupt: stop processes, disable+delete system proxy, remove CA, Run key, Uninstall registration, shortcut, program+data, never leave broken browsing. New installer must itself clean remnants of any broken previous version before installing. Test: install over remnants, then clean normal uninstall.

## Proof required
- GitHub Actions workflow on windows-latest: build, go test, install, youtube blocked, allowed site passes, video blocked, password typing without field ejection, no flashing windows, install-over-remnants, clean uninstall with no stuck proxy.
- Deliver one downloadable Magen-Setup.exe (release artifact) + honest list of what was not tested on a real user machine.
- Zero budget. No paid services/signing.
