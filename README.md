# HisnHush (working name)

Hisn and Hush in one app: it protects Windows from untrusted programs, and gets Windows out of the way while you play.

> **Not released.** Local build for testing only.

## What it does

**Protection** (from Hisn)
- Watches the folders you choose and scans new files with Microsoft Defender
- Moves confirmed malware to an encrypted quarantine, with restore
- Runs untrusted programs inside an AppContainer: no access to your files or the network unless you allow it, and an optional private screen

**Games** (from Hush)
- Finds games from Steam, Epic, GOG, Xbox, EA, Ubisoft, Battle.net, Riot and game folders on every drive, and starts them
- Game mode while playing: higher power mode and efficiency mode for background apps, all undone afterwards
- Shows what is holding the game back (graphics card, CPU, graphics memory) with advice
- Lasting gaming settings with restore, a PC check, and disk cleanup

No driver, no administrator rights, no telemetry. Games and anti-cheat processes are never opened.

## Data

It reads the same data as Hisn (`%LOCALAPPDATA%\Hisn`: protected folders, quarantine, permissions) and Hush (`%LOCALAPPDATA%\Hush`: games and game sessions), so both carry over. Its own settings and activity live in `%LOCALAPPDATA%\HisnHush`.

**While testing, close Hisn and Hush first.** Running them side by side would watch the same folders twice and start game mode twice.

## Build

```powershell
cargo test -p hisn
cargo test -p hush
cargo run -p hisnhush-app
```

| Path | |
|---|---|
| `hisn/` | Protection library (scanning, quarantine, isolation) |
| `hush/` | Games library (detection, game mode, performance, cleanup) |
| `app/` | Desktop app (Tauri) |

## Credits

[Fluent UI System Icons](https://github.com/microsoft/fluentui-system-icons) © Microsoft, MIT License.
