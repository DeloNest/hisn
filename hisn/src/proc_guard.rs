//! Safe process termination for "Restart isolated": refuses Windows components,
//! anti-cheat, game launchers, known game folders (zone::GAME_DIRS), Hisn, and Hush.
use crate::{procs::Proc, util::*};
use std::path::{Path, PathBuf};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    System::Threading::{OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE},
};

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// Never opened or terminated. Matched as a prefix of the lower-case image name.
const PROTECTED: &[&str] = &[
    // anti-cheat
    "easyanticheat", "eac_", "eaanticheat", "beservice", "battleye", "be_", "bedaisy", "vgc", "vgk", "vgtray", "vanguard", "faceit",
    "javelin", "xigncode", "xxd-", "gameguard", "gamemon", "npggsvc", "nprotect", "ricochet", "atvi-", "denuvo", "mhyprot", "acepanel", "sguard",
    "pnkbstr", "punkbuster", "zakynthos", "wellbia", "uncheater",
    // launchers and their helpers
    "steam", "gameoverlayui", "epicgames", "epicweb", "epiconlineservices", "eosoverlay", "battle.net", "blizzard", "agent.exe", "eadesktop",
    "eabackground", "eaconnect", "origin", "upc.exe", "ubisoft", "uplay", "riotclient", "leagueclient", "galaxyclient", "gog", "xboxpcapp",
    "gamingservices", "gamebar", "gameinput", "rockstar", "launcher", "playnite", "heroic",
    // audio / display / capture
    "discord", "teamspeak", "ts3client", "mumble", "obs64", "obs32", "audiodg", "nvcontainer", "nvdisplay", "nvidia", "nvsphelper",
    "amdrs", "radeonsoftware", "atiecl", "atieclxx", "igfx", "intelgraphics", "nahimic", "rtk", "realtek", "sonic", "voicemeeter", "ghub", "lghub", "icue",
    "razer", "steelseries", "armourycrate", "msiafterburner", "rtss",
    // Windows
    "explorer", "dwm", "csrss", "lsass", "winlogon", "services", "svchost", "smss", "wininit", "system", "registry", "fontdrvhost", "ctfmon",
    "sihost", "taskhostw", "runtimebroker", "msmpeng", "mssense", "mpcmdrun", "nissrv", "securityhealth", "smartscreen", "msedgewebview2", "searchhost",
    "startmenuexperiencehost", "shellexperiencehost", "textinputhost", "lockapp", "audiosrv", "conhost", "dllhost", "wudfhost", "spoolsv",
    // ourselves & companion app
    "hush", "hisn",
];

pub fn protected(lname: &str) -> bool {
    PROTECTED.iter().any(|p| lname.starts_with(p))
}

fn in_game_dir(p: &Path) -> bool {
    p.components().any(|c| {
        let n = c.as_os_str().to_string_lossy().to_lowercase();
        crate::zone::GAME_DIRS.contains(&n.as_str())
    })
}

fn image_of(h: &Handle) -> Option<PathBuf> {
    let mut b = vec![0u16; 1024];
    let mut n = b.len() as u32;
    (unsafe { QueryFullProcessImageNameW(h.0, 0, b.as_mut_ptr(), &mut n) } != 0)
        .then(|| PathBuf::from(String::from_utf16_lossy(&b[..n as usize])))
}

/// Ends a suspicious program the user asked to restart isolated.
/// Refuses Windows, anti-cheat, launchers, game folders, Hisn, Hush, and any mismatched file.
pub fn terminate(p: &Proc, expected: &Path) -> Res<()> {
    let lname = p.lname();
    if p.pid <= 4 || p.pid == std::process::id() || protected(&lname) {
        return Err("protected".into());
    }
    let path = p.path.as_ref().ok_or("unknown path")?;
    let key = path_key(path);
    if key != path_key(expected) {
        return Err("not the chosen program".into());
    }
    if in_game_dir(path) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_games_anticheat_and_companion_apps() {
        for name in ["hisn-app.exe", "hush-app.exe", "EasyAntiCheat.exe", "vgc.exe", "steam.exe", "explorer.exe"] {
            assert!(protected(&name.to_lowercase()), "{name} must be protected");
        }
        let p = Proc {
            pid: 999_999,
            ppid: 0,
            name: "game.exe".into(),
            path: Some(PathBuf::from(r"D:\SteamLibrary\steamapps\common\Game\game.exe")),
        };
        assert!(terminate(&p, Path::new(r"D:\SteamLibrary\steamapps\common\Game\game.exe")).is_err());
    }
}
