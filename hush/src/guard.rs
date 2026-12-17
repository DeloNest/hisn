//! The only place in Hush that opens another process.
//!
//! A process is opened only when every check passes: it is an ordinary background app on the
//! allowlist, it is not a game, launcher, anti-cheat, driver helper or system process, and it does
//! not live inside a game folder. When in doubt, it is refused. A test fails the build if
//! `OpenProcess` appears in any other file.
use crate::{procs::Proc, util::*};
use std::path::PathBuf;
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, HANDLE},
    System::Threading::{GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_TERMINATE},
};

pub struct Handle(HANDLE);
impl Handle {
    pub fn raw(&self) -> HANDLE {
        self.0
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// Never opened, whatever the allowlist says. Matched as a prefix of the lower-case image name.
const PROTECTED: &[&str] = &[
    // anti-cheat
    "easyanticheat", "eac_", "eaanticheat", "beservice", "battleye", "be_", "bedaisy", "vgc", "vgk", "vgtray", "vanguard", "faceit",
    "javelin", "xigncode", "xxd-", "gameguard", "gamemon", "npggsvc", "nprotect", "ricochet", "atvi-", "denuvo", "mhyprot", "acepanel", "sguard",
    "pnkbstr", "punkbuster", "zakynthos", "wellbia", "uncheater",
    // launchers and their helpers
    "steam", "gameoverlayui", "epicgames", "epicweb", "epiconlineservices", "eosoverlay", "battle.net", "blizzard", "agent.exe", "eadesktop",
    "eabackground", "eaconnect", "origin", "upc.exe", "ubisoft", "uplay", "riotclient", "leagueclient", "galaxyclient", "gog", "xboxpcapp",
    "gamingservices", "gamebar", "gameinput", "rockstar", "launcher", "playnite", "heroic",
    // things the player hears, sees or talks through
    "discord", "teamspeak", "ts3client", "mumble", "obs64", "obs32", "audiodg", "nvcontainer", "nvdisplay", "nvidia", "nvsphelper",
    "amdrs", "radeonsoftware", "atiecl", "atieclxx", "igfx", "intelgraphics", "nahimic", "rtk", "realtek", "sonic", "voicemeeter", "ghub", "lghub", "icue",
    "razer", "steelseries", "armourycrate", "msiafterburner", "rtss",
    // Windows
    "explorer", "dwm", "csrss", "lsass", "winlogon", "services", "svchost", "smss", "wininit", "system", "registry", "fontdrvhost", "ctfmon",
    "sihost", "taskhostw", "runtimebroker", "msmpeng", "mssense", "mpcmdrun", "nissrv", "securityhealth", "smartscreen", "msedgewebview2", "searchhost",
    "startmenuexperiencehost", "shellexperiencehost", "textinputhost", "lockapp", "audiosrv", "conhost", "dllhost", "wudfhost", "spoolsv",
    // ourselves
    "hush", "hisn",
];

pub fn protected(lname: &str) -> bool {
    PROTECTED.iter().any(|p| lname.starts_with(p))
}

pub enum Intent {
    /// Ease a background app. Needs the allowlist.
    Throttle,
    /// Undo our own change. The process must be the very one we changed.
    Restore { created: u64 },
}

/// `allowed` is the allowlist check; `game_dirs` are folders that hold games (lower case, trailing backslash).
pub fn open(p: &Proc, intent: Intent, allowed: &dyn Fn(&str) -> bool, game_dirs: &[String]) -> Res<Handle> {
    let lname = p.lname();
    if p.pid <= 4 || p.pid == std::process::id() {
        return Err("system".into());
    }
    if protected(&lname) {
        return Err("protected".into());
    }
    let path = p.path.as_ref().ok_or("unknown path")?;
    let key = path_key(path);
    if game_dirs.iter().any(|d| key.starts_with(d.as_str())) {
        return Err("inside a game folder".into());
    }
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    if key.starts_with(&dir_key(&PathBuf::from(windir))) {
        return Err("Windows component".into());
    }
    if matches!(intent, Intent::Throttle) && !allowed(&lname) {
        return Err("not on the allowlist".into());
    }
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION, 0, p.pid) };
    if h.is_null() {
        return Err("access denied".into());
    }
    let h = Handle(h);
    // The id may have been reused since the list was read.
    if image_of(&h).map(|x| path_key(&x)) != Some(key) {
        return Err("process changed".into());
    }
    if let Intent::Restore { created: c } = intent {
        if created(&h)? != c {
            return Err("process changed".into());
        }
    }
    Ok(h)
}

/// Ends a program the user asked to restart isolated. The same refusals as `open` apply
/// (games, launchers, anti-cheat, Windows), and only the exact file the user picked.
pub fn terminate(p: &Proc, expected: &std::path::Path, game_dirs: &[String]) -> Res<()> {
    let lname = p.lname();
    if p.pid <= 4 || p.pid == std::process::id() || protected(&lname) {
        return Err("protected".into());
    }
    let path = p.path.as_ref().ok_or("unknown path")?;
    let key = path_key(path);
    if key != path_key(expected) {
        return Err("not the chosen program".into());
    }
    if game_dirs.iter().any(|d| key.starts_with(d.as_str())) {
        return Err("inside a game folder".into());
    }
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    if key.starts_with(&dir_key(&PathBuf::from(windir))) {
        return Err("Windows component".into());
    }
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, 0, p.pid) };
    if h.is_null() {
        return Err("access denied".into());
    }
    let h = Handle(h);
    if image_of(&h).map(|x| path_key(&x)) != Some(key) {
        return Err("process changed".into());
    }
    if unsafe { TerminateProcess(h.0, 1) } == 0 {
        return Err("could not stop it".into());
    }
    Ok(())
}

fn image_of(h: &Handle) -> Option<PathBuf> {
    let mut b = vec![0u16; 1024];
    let mut n = b.len() as u32;
    (unsafe { QueryFullProcessImageNameW(h.0, 0, b.as_mut_ptr(), &mut n) } != 0).then(|| PathBuf::from(String::from_utf16_lossy(&b[..n as usize])))
}

/// Creation time; with the id it names one process for its whole life.
pub fn created(h: &Handle) -> Res<u64> {
    let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut c, mut e, mut k, mut u) = (z, z, z, z);
    if unsafe { GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u) } == 0 {
        return Err("no process times".into());
    }
    Ok(((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_process_only_here() {
        let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        for dir in [src.join("src"), src.join("../app/src")] {
            for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let t = std::fs::read_to_string(e.path()).unwrap_or_default();
                if e.file_name() != "guard.rs" {
                    for bad in ["OpenProcess", "NtOpenProcess", "DuplicateHandle", "WriteProcessMemory", "ReadProcessMemory", "CreateRemoteThread", "EmptyWorkingSet"] {
                        assert!(!t.contains(bad), "{bad} used in {}", e.path().display());
                    }
                }
            }
        }
    }

    #[test]
    fn allowlist_never_protected() {
        for (_, names) in crate::throttle::CATEGORIES {
            for n in *names {
                assert!(!protected(n), "{n} is both allowed and protected");
            }
        }
    }

    #[test]
    fn refuses_games_and_anticheat() {
        let p = |name: &str, path: &str| Proc { pid: 999_999, ppid: 0, name: name.into(), path: Some(path.into()) };
        let yes = |_: &str| true;
        let games = vec!["d:\\steamlibrary\\steamapps\\common\\".to_string()];
        for (n, path) in [
            ("EasyAntiCheat.exe", "C:\\Program Files (x86)\\EasyAntiCheat\\EasyAntiCheat.exe"),
            ("BEService.exe", "C:\\Program Files (x86)\\Common Files\\BattlEye\\BEService.exe"),
            ("vgc.exe", "C:\\Program Files\\Riot Vanguard\\vgc.exe"),
            ("steam.exe", "C:\\Program Files (x86)\\Steam\\steam.exe"),
            ("chrome.exe", "D:\\SteamLibrary\\steamapps\\common\\Game\\chrome.exe"),
            ("explorer.exe", "C:\\Windows\\explorer.exe"),
        ] {
            assert!(open(&p(n, path), Intent::Throttle, &yes, &games).is_err(), "{n} was not refused");
        }
    }
}
