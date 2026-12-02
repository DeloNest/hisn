# Hisn (حصن)

One tray app with two sections: **Protection** keeps untrusted programs away from your files, and **Games** gets Windows out of the way while you play.

> **Not released.** Local build for testing only.

## Protection
- First run: Microsoft Defender quick scan, then every local drive (including ones Explorer hides) for programs with a specific warning sign: a disguised double extension, hidden text-direction characters, a file changed after it was signed, or a library standing in for a Windows one
- Watches your user folder and every other drive; each new program is scanned with Defender as it arrives. A full scan runs weekly, paused while you play
- Confirmed malware goes to an encrypted quarantine, with restore. Suspicious files are listed, never stopped
- Runs any program inside an AppContainer: no access to your files or the network unless you allow it, and an optional private screen. From the app, or from **Run isolated in Hisn** on Explorer's right-click menu
- A suspicious program already running can be stopped and started again isolated

## Games
- Finds games from Steam, Epic, GOG, Xbox, EA, Ubisoft, Battle.net, Riot and game folders on every drive, and starts them
- Game mode while playing: higher power mode and efficiency mode for background apps, all undone afterwards
- Shows what is holding the game back (graphics card, CPU, graphics memory) with advice
- Lasting gaming settings with restore, a PC check, and disk cleanup

Game folders are never scanned, isolated or opened, and neither are anti-cheat, launchers or Windows. No driver, no administrator rights, no telemetry.

## Data
| Folder | |
|---|---|
| `%LOCALAPPDATA%\HisnHush` | Settings, scan results, activity |
| `%LOCALAPPDATA%\Hisn` | Quarantine, program permissions |
| `%LOCALAPPDATA%\Hush` | Games and the game-mode journal |

While testing, close the older Hisn and Hush apps first.

## Build
```powershell
cargo test -p hisn -p hush -p hisnhush-app
cargo run -p hisnhush-app
```
`--scan` starts a full scan in the running app; `--isolate <exe>` runs a program isolated.

| Path | |
|---|---|
| `hisn/` | Isolation, quarantine, Defender scanning |
| `hush/` | Games: detection, game mode, performance, cleanup |
| `app/` | Desktop app (Tauri): `system.rs` scan and watching, `protect.rs` isolation, `engine.rs` game mode |

## Credits
[Fluent UI System Icons](https://github.com/microsoft/fluentui-system-icons) © Microsoft, MIT License.
