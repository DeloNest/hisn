# Hisn (حصن)

Windows security and AppContainer isolation app: keeps untrusted programs away from your files, scans your drives and startup entries, locks unsigned downloads automatically, and quarantines threats encrypted.

*(Note: Game Mode and gaming optimization have moved to the separate companion app **Hush** (`DeloNest/hush`).)*

**[Download the latest version](https://github.com/DeloNest/hisn/releases/latest)**: Windows 10 and 11, no administrator rights needed. Updates are signed.

## Features
- **Whole-PC Scanning & Watching:** Microsoft Defender quick scan + local drive scan for disguised extensions, text-direction spoofing, broken signatures, and proxy DLLs. Weekly scheduled scan pauses automatically when a fullscreen game is active.
- **Offline Malware Fingerprints & Static Rules:** 2.6M+ VirusShare hashes updated daily + PE rules engine (code injection, keylogging, credential theft, shadow-copy deletion, Defender tampering).
- **Auto-Lock & Isolated Folders:** Unsigned downloads from the internet (and any `.exe` inside registered isolated folders) are locked (`.hisn`) so a double-click launches them isolated.
- **Kernel-Enforced Isolation:** AppContainer + LPAC (strict by default) + Job Object + optional Private Desktop (`Ctrl+Alt+Home` safe return), refusing broad folders (`Downloads`, `Desktop`, `Documents`, drive roots).
- **Encrypted Quarantine & Persistence Audit:** Encrypted quarantine with restore, plus monitoring of startup entries, odd running processes, and `hosts` tampering.

## Data
| Folder | Purpose |
|---|---|
| `%LOCALAPPDATA%\Hisn` | Encrypted quarantine, program permissions, container grants, isolated folders |
| `%LOCALAPPDATA%\HisnHush` | App settings, scan results, VirusShare DB, activity log |

## Build
```powershell
cargo test --workspace
.\release.ps1 0.5.0 "Release notes"   # build, sign and publish
cargo run -p hisn-app
```
CLI arguments: `--scan` starts a full scan in the running instance; `--isolate <exe>` launches a program isolated.

## Credits
[Fluent UI System Icons](https://github.com/microsoft/fluentui-system-icons) © Microsoft, MIT License.
