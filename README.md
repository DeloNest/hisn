<p align="right"><strong>English</strong> | <a href="README.ar.md">العربية</a></p>

# Hisn

Windows security and AppContainer isolation utility. It isolates untrusted executables from personal files, scans drives and startup entries, locks unsigned downloads automatically, and stores threats in an encrypted quarantine.

*(Game Mode and gaming optimization have moved to the companion utility [Hush](https://github.com/DeloNest/hush).)*

**[Download the latest release](https://github.com/DeloNest/hisn/releases/latest)** — Windows 10 and 11, no administrator privileges required. Updates are signed.

## Features

- **System Scanning and Monitoring:** Combines Microsoft Defender quick scans with local drive checks for disguised extensions, text-direction spoofing, broken signatures, and proxy DLLs. Scheduled weekly scans pause automatically during fullscreen games.
- **Offline Malware Signatures and Static Rules:** Over 2.6M VirusShare hashes updated daily, alongside a PE static rules engine covering code injection, keylogging, credential theft, shadow-copy deletion, and Defender tampering.
- **Auto-Lock and Isolated Folders:** Unsigned internet downloads (and any `.exe` inside registered isolated folders) are locked with a `.hisn` extension so opening them launches them inside an isolated container.
- **Kernel-Enforced Isolation:** Uses AppContainer, LPAC (strict by default), Job Objects, and an optional Private Desktop (`Ctrl+Alt+Home` to return), blocking access to sensitive directories (`Downloads`, `Desktop`, `Documents`, and drive roots).
- **Encrypted Quarantine and Persistence Audit:** Encrypted quarantine with restore support, plus monitoring of startup entries, unusual running processes, and `hosts` file modifications.

## Data Directories

| Folder | Purpose |
|---|---|
| `%LOCALAPPDATA%\Hisn` | Encrypted quarantine, program permissions, container grants, isolated folders |
| `%LOCALAPPDATA%\HisnHush` | Application settings, scan results, VirusShare database, activity log |

## Build

```powershell
cargo test --workspace
.\release.ps1 0.5.0 "Release notes"   # Build, sign, and publish
cargo run -p hisn-app
```

CLI arguments: `--scan` starts a full scan in the running instance; `--isolate <exe>` launches an executable inside an isolated container.

## Credits

[Fluent UI System Icons](https://github.com/microsoft/fluentui-system-icons) © Microsoft, MIT License.

## License

All rights reserved. See [LICENSE](LICENSE).
