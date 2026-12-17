//! Finds installed games: launcher libraries first, then a scan of game folders on every drive
//! for anything that looks like a game (Unity, Unreal, Steam API, Bink, FMOD and so on).
//! Read-only: files are listed and parsed, never changed, and launchers are never contacted.
use crate::{guard, reg, util::*};
use serde::Serialize;
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Serialize, Clone, Debug)]
pub struct Launch {
    pub file: String,
    pub args: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Game {
    pub name: String,
    /// Lower case, trailing backslash. Also the game's id.
    pub dir: String,
    pub source: &'static str,
    /// Main executable, for the icon and as a fallback to start it.
    pub exe: Option<String>,
    pub launch: Option<Launch>,
    /// Cover picture on disk, when the launcher keeps one.
    pub art: Option<String>,
}

#[derive(Default, Clone, Debug)]
pub struct Library {
    pub games: Vec<Game>,
    /// Folders whose every sub-folder is a game, e.g. steamapps\common.
    pub roots: Vec<(PathBuf, &'static str)>,
}

/// Tools that live in game libraries but are not games.
const NOT_GAMES: &[&str] = &["spacewar", "steamworks shared", "steamworks common redistributables", "steam linux runtime", "proton", "wallpaper_engine", "wallpaper engine", "lossless scaling", "steamvr performance test", "soundpad", "3dmark", "obs studio", "_commonredist", "directx", "vcredist"];
/// Executables in game folders that are not the game.
const HELPERS: &[&str] = &[
    "crash", "unins", "redist", "setup", "install", "easyanticheat", "_eac", "battleye", "_be.", "beservice", "be_launcher", "dxsetup", "dxweb", "directx", "vcredist", "vc_redist",
    "dotnet", "prereq", "cefsharp", "webhelper", "helper", "report", "updater", "patcher", "touchup", "cleanup", "wallpaper", "ui32", "epicwebhelper", "unitycrash",
    "notification_helper", "start_protected_game", "vrmonitor", "dxdiag", "config", "settings", "benchmark", "server", "editor", "modkit", "sdk", "tool", "7z", "unrar", "winrar", "quicksfv",
];

pub fn is_helper(lname: &str) -> bool {
    HELPERS.iter().any(|h| lname.contains(h))
}
fn not_game(name: &str) -> bool {
    let n = name.to_lowercase();
    NOT_GAMES.iter().any(|x| n.contains(x)) || n.contains("redistributable")
}

impl Library {
    /// Every folder that holds games, lower case with a trailing backslash.
    pub fn dirs(&self) -> Vec<String> {
        let mut v: Vec<String> = self.games.iter().map(|g| g.dir.clone()).chain(self.roots.iter().map(|(r, _)| dir_key(r))).collect();
        v.sort();
        v.dedup();
        v
    }
    /// The game an executable belongs to, if any.
    pub fn find(&self, exe: &Path) -> Option<Game> {
        let key = path_key(exe);
        if let Some(g) = self.games.iter().filter(|g| key.starts_with(&g.dir)).max_by_key(|g| g.dir.len()) {
            return Some(g.clone());
        }
        for (r, src) in &self.roots {
            let rk = dir_key(r);
            if let Some(rest) = key.strip_prefix(&rk) {
                let first = rest.split('\\').next().unwrap_or("");
                if rest.contains('\\') && !first.is_empty() && !not_game(first) {
                    let real = exe.to_string_lossy();
                    let name = real.get(rk.len()..rk.len() + first.len()).unwrap_or(first).to_string();
                    return Some(Game { name, dir: format!("{rk}{first}\\"), source: src, exe: Some(real.into()), launch: None, art: None });
                }
            }
        }
        None
    }
    pub fn get(&self, dir: &str) -> Option<&Game> {
        self.games.iter().find(|g| g.dir == dir)
    }
    fn covered(&self, key: &str) -> bool {
        self.games.iter().any(|g| key.starts_with(&g.dir) || g.dir.starts_with(key)) || self.roots.iter().any(|(r, _)| key.starts_with(&dir_key(r)))
    }
}

pub fn discover() -> Library {
    let mut lib = Library::default();
    steam(&mut lib);
    epic(&mut lib);
    gog(&mut lib);
    ubisoft(&mut lib);
    uninstall_entries(&mut lib);
    xbox(&mut lib);
    for (p, src) in [("ProgramFiles", "EA Games"), ("ProgramFiles(x86)", "Origin Games"), ("ProgramFiles(x86)", "GOG Galaxy\\Games")] {
        if let Some(base) = std::env::var_os(p) {
            let d = PathBuf::from(base).join(src);
            if d.is_dir() {
                for e in fs::read_dir(&d).into_iter().flatten().flatten() {
                    if e.path().is_dir() {
                        let n = e.file_name().to_string_lossy().to_string();
                        add(&mut lib, n, &e.path(), if src.starts_with("GOG") { "gog" } else { "ea" }, None, None);
                    }
                }
            }
        }
    }
    scan(&mut lib);
    lib.games.sort_by_key(|g| g.name.to_lowercase());
    lib
}

fn add(lib: &mut Library, name: String, dir: &Path, source: &'static str, launch: Option<Launch>, art: Option<String>) {
    let name = name.trim().to_string();
    if name.is_empty() || not_game(&name) || !dir.is_dir() || dir.components().count() < 3 {
        return;
    }
    let key = dir_key(dir);
    // Never treat a launcher or a whole Program Files folder as a game.
    if ["\\launcher\\", "\\battle.net\\", "\\riot client\\", "\\ea desktop\\", "\\ubisoft game launcher\\"].iter().any(|x| key.contains(x)) || key.ends_with("program files\\") || key.ends_with("program files (x86)\\") {
        return;
    }
    if lib.games.iter().any(|g| g.dir == key) {
        return;
    }
    let exe = main_exe(dir).map(|p| p.to_string_lossy().to_string());
    let launch = launch.or_else(|| exe.clone().map(|e| Launch { file: e, args: String::new() }));
    lib.games.push(Game { name, dir: key, source, exe, launch, art });
}

fn url(u: String) -> Option<Launch> {
    Some(Launch { file: u, args: String::new() })
}

// ---------- engine fingerprints ----------
const SIGNAL_FILES: &[&str] = &[
    "unityplayer.dll", "gameassembly.dll", "steam_api.dll", "steam_api64.dll", "eossdk-win64-shipping.dll", "eossdk-win32-shipping.dll", "bink2w64.dll", "binkw64.dll",
    "binkw32.dll", "bink2w32.dll", "fmod.dll", "fmod64.dll", "fmodstudio.dll", "fmodstudio64.dll", "fmodex.dll", "fmodex64.dll", "galaxy64.dll", "galaxy.dll",
    "data.win", "phyxcudart_20.dll", "physx3_x64.dll", "physx_64.dll", "nvngx_dlss.dll", "amd_fidelityfx_dx12.dll", "libxess.dll", "openal32.dll", "sdl2.dll",
    "xinput1_3.dll", "d3dx9_43.dll", "steam_appid.txt", "discord_game_sdk.dll", "rgss3a", "game.rgss3a", "nw.pak", "renpy",
];
const SIGNAL_DIRS: &[&str] = &["engine", ".egstore", "renpy", "lib\\renpy", "monobleedingedge", "baselib"];

/// Launcher executables; their folders are skipped.
const LAUNCHERS: &[&str] = &["steam.exe", "epicgameslauncher.exe", "battle.net.exe", "battle.net launcher.exe", "galaxyclient.exe", "eadesktop.exe", "origin.exe", "upc.exe", "ubisoftconnect.exe", "riotclientservices.exe", "playnite.desktopapp.exe", "heroic.exe", "xboxpcapp.exe", "rockstarlauncher.exe"];

struct Listing {
    exes: Vec<(PathBuf, u64)>,
    signal: bool,
    /// Holds a launcher such as steam.exe: never a game, never scanned.
    launcher: bool,
    dirs: Vec<PathBuf>,
}
fn list(d: &Path) -> Listing {
    let mut l = Listing { exes: vec![], signal: false, launcher: false, dirs: vec![] };
    for e in fs::read_dir(d).into_iter().flatten().flatten() {
        let Ok(t) = e.file_type() else { continue };
        let n = e.file_name().to_string_lossy().to_lowercase();
        if t.is_dir() {
            if SIGNAL_DIRS.contains(&n.as_str()) || n.ends_with("_data") {
                l.signal = true;
            }
            l.dirs.push(e.path());
        } else if t.is_file() {
            if LAUNCHERS.contains(&n.as_str()) {
                l.launcher = true;
            }
            if n.ends_with(".exe") {
                if !is_helper(&n) && !guard::protected(&n) {
                    l.exes.push((e.path(), e.metadata().map(|m| m.len()).unwrap_or(0)));
                }
            } else if SIGNAL_FILES.contains(&n.as_str()) || n.ends_with(".pck") || n.ends_with(".rgssad") {
                l.signal = true;
            }
        }
    }
    // Unreal games without a bootstrapper: ...\Binaries\Win64\Game-Win64-Shipping.exe
    if !l.signal && d.parent().and_then(|p| p.file_name()).is_some_and(|n| n.eq_ignore_ascii_case("binaries")) {
        l.signal = l.exes.iter().any(|(p, _)| p.to_string_lossy().to_lowercase().contains("shipping"));
    }
    l
}

/// The executable a player would start: the shallowest one next to engine files, then the largest.
pub fn main_exe(dir: &Path) -> Option<PathBuf> {
    // Ranked by: Unity data folder of the same name, engine files nearby, not a launcher, shallower, bigger.
    type Rank = (bool, bool, bool, std::cmp::Reverse<usize>, u64);
    let mut best: Option<(Rank, PathBuf)> = None;
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    let mut seen = 0;
    while let Some((d, depth)) = stack.pop() {
        seen += 1;
        if seen > 400 {
            break;
        }
        let l = list(&d);
        for (p, size) in l.exes {
            let stem = p.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            let data = d.join(format!("{stem}_Data")).is_dir();
            let launcher = stem.to_lowercase().contains("launcher");
            let rank = (data, l.signal, !launcher, std::cmp::Reverse(depth), size);
            if best.as_ref().is_none_or(|b| rank > b.0) {
                best = Some((rank, p));
            }
        }
        if depth < 4 {
            stack.extend(l.dirs.into_iter().filter(|p| !p.file_name().is_some_and(|n| n.to_string_lossy().starts_with('_'))).map(|p| (p, depth + 1)));
        }
    }
    best.map(|b| b.1)
}

/// Product name from the executable's version information.
fn product_name(exe: &Path) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
    let w = wide(&exe.to_string_lossy());
    unsafe {
        let n = GetFileVersionInfoSizeW(w.as_ptr(), std::ptr::null_mut());
        if n == 0 {
            return None;
        }
        let mut buf = vec![0u8; n as usize];
        if GetFileVersionInfoW(w.as_ptr(), 0, n, buf.as_mut_ptr() as _) == 0 {
            return None;
        }
        let mut p: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        if VerQueryValueW(buf.as_ptr() as _, wide("\\VarFileInfo\\Translation").as_ptr(), &mut p, &mut len) == 0 || len < 4 {
            return None;
        }
        let t = *(p as *const [u16; 2]);
        for key in ["ProductName", "FileDescription"] {
            let q = format!("\\StringFileInfo\\{:04x}{:04x}\\{key}", t[0], t[1]);
            if VerQueryValueW(buf.as_ptr() as _, wide(&q).as_ptr(), &mut p, &mut len) != 0 && len > 1 {
                let s = String::from_utf16_lossy(std::slice::from_raw_parts(p as *const u16, len as usize - 1)).trim().to_string();
                let l = s.to_lowercase();
                let bad = ["bootstrap", "unreal", "unity", "launcher", "epic games", "shipping", "client", "game.exe", "software", "assistant"];
                if s.chars().count() >= 2 && !bad.iter().any(|b| l.contains(b)) && l != "game" {
                    return Some(s);
                }
            }
        }
        None
    }
}

/// Folder names that say nothing about the game.
const GENERIC: &[&str] = &["bin", "binaries", "win64", "win32", "x64", "x86", "_retail_", "retail", "game", "content", "build", "release", "windows", "windowsnoeditor", "pc"];
const JUNK: &[&str] = &["-steamrip.com", "steamrip.com", "-steamrip", "-ankergames", "ankergames", "-fitgirl", "fitgirl repack", "-dodi", "-repack", "repack", "-gog", "[fitgirl]", "(fitgirl)"];

fn clean(name: &str) -> String {
    let mut s = name.to_string();
    for j in JUNK {
        if let Some(i) = s.to_lowercase().find(j) {
            s.replace_range(i..i + j.len(), "");
        }
    }
    let s = s.trim_matches(|c: char| c == '-' || c == '_' || c == '.' || c.is_whitespace());
    if !s.contains(' ') && s.matches('.').count() >= 1 { s.replace('.', " ") } else { s.to_string() }
}

// ---------- folder scan ----------
const SKIP: &[&str] = &[
    "windows", "$recycle.bin", "system volume information", "programdata", "users", "recovery", "msocache", "perflogs", "node_modules", ".git", "appdata",
    "windowsapps", "steamapps", "temp", "tmp", "drivers", "$windows.~bt", "$windows.~ws", "onedrive", "intel", "amd", "nvidia", "android", "sdk",
];
const GAMEISH: &[&str] = &["game", "ألعاب", "العاب", "steam", "epic", "gog", "ubisoft", "origin", "xbox", "riot", "battle", "rockstar", "repack", "steamrip", "anker", "fitgirl", "dodi"];

fn fixed_drives() -> Vec<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    (b'C'..=b'Z')
        .map(|d| PathBuf::from(format!("{}:\\", d as char)))
        .filter(|p| unsafe { GetDriveTypeW(wide(&p.to_string_lossy()).as_ptr()) } == 3)
        .collect()
}

/// Folders worth scanning: anything game-like up to three levels below a drive root.
fn scan_roots() -> Vec<PathBuf> {
    let mut out = vec![];
    for drive in fixed_drives() {
        let mut stack = vec![(drive, 0)];
        while let Some((d, depth)) = stack.pop() {
            for e in fs::read_dir(&d).into_iter().flatten().flatten() {
                if !e.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let n = e.file_name().to_string_lossy().to_lowercase();
                if SKIP.contains(&n.as_str()) || n.starts_with('.') {
                    continue;
                }
                if GAMEISH.iter().any(|g| n.contains(g)) {
                    out.push(e.path());
                } else if depth < 2 {
                    stack.push((e.path(), depth + 1));
                }
            }
        }
    }
    for v in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(p) = std::env::var_os(v) {
            out.push(PathBuf::from(p));
        }
    }
    out.sort_by_key(|p| dir_key(p));
    out.dedup_by_key(|p| dir_key(p));
    // Drop roots inside other roots.
    let keys: Vec<String> = out.iter().map(|p| dir_key(p)).collect();
    out.into_iter().enumerate().filter(|(i, _)| !keys.iter().enumerate().any(|(j, k)| j != *i && keys[*i].starts_with(k.as_str()) && keys[*i] != *k)).map(|(_, p)| p).collect()
}

fn scan(lib: &mut Library) {
    let mut budget = 40_000usize;
    for root in scan_roots() {
        // Folders under this root that hold a game executable next to engine files.
        let mut hits: Vec<PathBuf> = vec![];
        let mut stack = vec![(root.clone(), 0usize)];
        while let Some((d, depth)) = stack.pop() {
            if budget == 0 {
                break;
            }
            budget -= 1;
            let k = dir_key(&d);
            if depth > 0 && lib.covered(&k) {
                continue;
            }
            let l = list(&d);
            if l.launcher {
                continue;
            }
            if l.signal && !l.exes.is_empty() {
                hits.push(d.clone());
            }
            if depth < 7 {
                for c in l.dirs {
                    let n = c.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
                    if !SKIP.contains(&n.as_str()) && !n.starts_with('$') && !n.starts_with('_') {
                        stack.push((c, depth + 1));
                    }
                }
            }
        }
        group(lib, &root, hits);
    }
}

/// Turns engine hits into games: hits that share the same top folder below the nearest
/// folder holding several games are one game.
fn group(lib: &mut Library, root: &Path, hits: Vec<PathBuf>) {
    let rk = dir_key(root);
    let rel = |h: &Path| -> Vec<String> { dir_key(h)[rk.len()..].trim_end_matches('\\').split('\\').filter(|s| !s.is_empty()).map(String::from).collect() };
    let rels: Vec<Vec<String>> = hits.iter().map(|h| rel(h)).collect();
    // A container holds hits in two or more child folders and none of its own.
    let is_container = |prefix: &[String]| -> bool {
        if prefix.is_empty() {
            return true;
        }
        let under: Vec<&Vec<String>> = rels.iter().filter(|r| r.len() >= prefix.len() && r[..prefix.len()] == *prefix).collect();
        if under.iter().any(|r| r.len() == prefix.len()) {
            return false;
        }
        let mut kids: Vec<&String> = under.iter().map(|r| &r[prefix.len()]).collect();
        kids.sort();
        kids.dedup();
        kids.len() >= 2
    };
    let mut groups: HashMap<Vec<String>, Vec<usize>> = HashMap::new();
    for (i, r) in rels.iter().enumerate() {
        if r.is_empty() {
            continue;
        }
        // Deepest container above this hit.
        let mut c = r.len() - 1;
        while c > 0 && !is_container(&r[..c]) {
            c -= 1;
        }
        groups.entry(r[..=c].to_vec()).or_default().push(i);
    }
    for (top, idx) in groups {
        // Start at the group's top folder and step through lone wrapper folders,
        // e.g. steamrip\Ghost-O-sushima\Ghost of Tsushima DIRECTORS CUT.
        let mut cur = top.clone();
        loop {
            if idx.iter().any(|&i| rels[i] == cur) {
                break;
            }
            let mut kids: Vec<&String> = idx.iter().map(|&i| &rels[i][cur.len()]).collect();
            kids.sort();
            kids.dedup();
            if kids.len() != 1 || GENERIC.contains(&kids[0].as_str()) || !list(&PathBuf::from(format!("{rk}{}", cur.join("\\")))).exes.is_empty() {
                break;
            }
            cur.push(kids[0].clone());
        }
        let dir = PathBuf::from(format!("{rk}{}", cur.join("\\")));
        let real_dir = idx.iter().map(|&i| &hits[i]).next().and_then(|h| {
            // Same folder with its real capitalisation.
            let mut p = h.clone();
            while dir_key(&p).len() > dir_key(&dir).len() {
                p = p.parent()?.to_path_buf();
            }
            Some(p)
        });
        let Some(real_dir) = real_dir else { continue };
        let key = dir_key(&real_dir);
        if lib.covered(&key) {
            continue;
        }
        let exe = main_exe(&real_dir);
        // Name: the product name if it is a real one, else the most telling folder name.
        let mut folder = real_dir.clone();
        while folder.file_name().is_some_and(|n| GENERIC.contains(&n.to_string_lossy().to_lowercase().as_str())) && dir_key(&folder).len() > rk.len() + 1 {
            match folder.parent() {
                Some(p) => folder = p.to_path_buf(),
                None => break,
            }
        }
        // FortniteGame inside Fortnite: the shorter outer name is the game's.
        if let (Some(p), Some(n)) = (folder.parent(), folder.file_name()) {
            let pn = p.file_name().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
            if dir_key(p).len() > rk.len() && pn.len() >= 3 && n.to_string_lossy().to_lowercase().starts_with(&pn) {
                folder = p.to_path_buf();
            }
        }
        let fname = clean(&folder.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default());
        let squashed = !fname.contains(' ') && fname.chars().all(|c| !c.is_uppercase());
        // Unity builds carry the real game name; other engines often carry a code name.
        let unity = exe.as_ref().and_then(|e| e.parent()).is_some_and(|d| d.join("UnityPlayer.dll").is_file());
        let name = match exe.as_deref().and_then(product_name) {
            Some(p) if unity || squashed || fname.is_empty() => p,
            _ => fname,
        };
        if lib.games.iter().any(|g| g.name.eq_ignore_ascii_case(&name)) {
            continue;
        }
        let epic = real_dir.ancestors().take(3).any(|a| a.join(".egstore").is_dir());
        // Epic games start through the launcher so sign-in works; only known names are mapped.
        let launch = if !epic {
            None
        } else if key.contains("\\fortnite\\") {
            url("com.epicgames.launcher://apps/Fortnite?action=launch&silent=true".into())
        } else if key.contains("\\rocketleague\\") {
            url("com.epicgames.launcher://apps/Sugar?action=launch&silent=true".into())
        } else {
            None
        };
        add(lib, name, &real_dir, if epic { "epic" } else { "folder" }, launch, None);
    }
}

// ---------- launchers ----------
/// Quoted pairs from Valve's text format, one per line: "key"  "value"
fn vdf_pairs(t: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    for line in t.lines() {
        let mut toks = vec![];
        let mut cur: Option<String> = None;
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            match (c, cur.as_mut()) {
                ('"', None) => cur = Some(String::new()),
                ('"', Some(_)) => toks.push(cur.take().unwrap_or_default()),
                ('\\', Some(s)) => {
                    if let Some(n) = chars.next() {
                        s.push(n);
                    }
                }
                (c, Some(s)) => s.push(c),
                _ => {}
            }
        }
        if toks.len() == 2 {
            out.push((toks[0].to_lowercase(), toks[1].clone()));
        }
    }
    out
}

/// Steam keeps cover pictures in appcache\librarycache\<appid>, sometimes in sub-folders.
fn steam_art(root: &Path, appid: &str) -> Option<String> {
    let base = root.join("appcache").join("librarycache");
    let dir = base.join(appid);
    let mut found: HashMap<String, PathBuf> = HashMap::new();
    let mut stack = vec![dir];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            if e.path().is_dir() {
                stack.push(e.path());
            } else {
                found.entry(e.file_name().to_string_lossy().to_lowercase()).or_insert(e.path());
            }
        }
    }
    for n in ["library_600x900.jpg", "library_capsule.jpg", "library_header.jpg", "header.jpg"] {
        if let Some(p) = found.get(n) {
            return Some(p.to_string_lossy().into());
        }
    }
    let old = base.join(format!("{appid}_library_600x900.jpg"));
    old.is_file().then(|| old.to_string_lossy().into())
}

fn steam(lib: &mut Library) {
    let Some(root) = reg::string(reg::HKCU, r"Software\Valve\Steam", "SteamPath").or_else(|| reg::string(reg::HKLM, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath")) else { return };
    let root = PathBuf::from(root.replace('/', "\\"));
    let mut libs = vec![root.clone()];
    if let Ok(t) = fs::read_to_string(root.join("steamapps").join("libraryfolders.vdf")) {
        libs.extend(vdf_pairs(&t).into_iter().filter(|(k, _)| k == "path").map(|(_, v)| PathBuf::from(v)));
    }
    libs.sort_by_key(|p| dir_key(p));
    libs.dedup_by_key(|p| dir_key(p));
    for l in libs {
        let apps = l.join("steamapps");
        let common = apps.join("common");
        if !common.is_dir() {
            continue;
        }
        lib.roots.push((common.clone(), "steam"));
        for e in fs::read_dir(&apps).into_iter().flatten().flatten() {
            let n = e.file_name().to_string_lossy().to_lowercase();
            if !(n.starts_with("appmanifest_") && n.ends_with(".acf")) {
                continue;
            }
            let Ok(t) = fs::read_to_string(e.path()) else { continue };
            let p = vdf_pairs(&t);
            let get = |k: &str| p.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone());
            if let (Some(name), Some(dir), Some(id)) = (get("name"), get("installdir"), get("appid")) {
                let art = steam_art(&root, &id);
                add(lib, name, &common.join(dir), "steam", url(format!("steam://rungameid/{id}")), art);
            }
        }
    }
}

fn epic(lib: &mut Library) {
    let data = reg::string(reg::HKLM, r"SOFTWARE\WOW6432Node\Epic Games\EpicGamesLauncher", "AppDataPath")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("ProgramData").map(|p| PathBuf::from(p).join(r"Epic\EpicGamesLauncher\Data")));
    let Some(data) = data else { return };
    for e in fs::read_dir(data.join("Manifests")).into_iter().flatten().flatten() {
        if !e.path().extension().is_some_and(|x| x.eq_ignore_ascii_case("item")) {
            continue;
        }
        let Ok(v) = fs::read(e.path()).map_err(|_| ()).and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).map_err(|_| ())) else { continue };
        let cats = v["AppCategories"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>()).unwrap_or_default();
        if !cats.is_empty() && !cats.contains(&"games") {
            continue;
        }
        if let (Some(n), Some(d)) = (v["DisplayName"].as_str(), v["InstallLocation"].as_str()) {
            let id = [v["CatalogNamespace"].as_str(), v["CatalogItemId"].as_str(), v["AppName"].as_str()];
            let launch = match id {
                [Some(a), Some(b), Some(c)] => url(format!("com.epicgames.launcher://apps/{a}%3A{b}%3A{c}?action=launch&silent=true")),
                [_, _, Some(c)] => url(format!("com.epicgames.launcher://apps/{c}?action=launch&silent=true")),
                _ => None,
            };
            add(lib, n.into(), Path::new(d), "epic", launch, None);
        }
    }
}

fn gog(lib: &mut Library) {
    let base = r"SOFTWARE\WOW6432Node\GOG.com\Games";
    for k in reg::subkeys(reg::HKLM, base) {
        let sub = format!("{base}\\{k}");
        if let (Some(n), Some(p)) = (reg::string(reg::HKLM, &sub, "gameName"), reg::string(reg::HKLM, &sub, "path")) {
            let launch = reg::string(reg::HKLM, &sub, "exe").map(|e| Launch { file: e, args: reg::string(reg::HKLM, &sub, "launchParam").unwrap_or_default() });
            add(lib, n, Path::new(&p), "gog", launch, None);
        }
    }
}

fn ubisoft(lib: &mut Library) {
    let base = r"SOFTWARE\WOW6432Node\Ubisoft\Launcher\Installs";
    for k in reg::subkeys(reg::HKLM, base) {
        if let Some(p) = reg::string(reg::HKLM, &format!("{base}\\{k}"), "InstallDir") {
            let p = PathBuf::from(p.replace('/', "\\"));
            let n = p.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
            add(lib, n, &p, "ubisoft", url(format!("uplay://launch/{k}/0")), None);
        }
    }
}

/// Battle.net, Riot, EA and Rockstar games register an uninstall entry with their folder.
fn uninstall_entries(lib: &mut Library) {
    const PUBS: &[(&str, &str)] = &[("blizzard entertainment", "battle.net"), ("riot games", "riot"), ("electronic arts", "ea"), ("rockstar games", "rockstar"), ("ubisoft", "ubisoft")];
    const SKIP: &[&str] = &["battle.net", "riot client", "vanguard", "ea app", "ea desktop", "origin", "launcher", "connect", "social club", "anti-cheat", "anticheat"];
    let views = [(reg::HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"), (reg::HKLM, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"), (reg::HKCU, r"Software\Microsoft\Windows\CurrentVersion\Uninstall")];
    let mut bnet = PathBuf::from(r"C:\Program Files (x86)\Battle.net\Battle.net.exe");
    for (root, base) in views {
        for k in reg::subkeys(root, base) {
            let sub = format!("{base}\\{k}");
            if reg::string(root, &sub, "DisplayName").as_deref() == Some("Battle.net") {
                if let Some(l) = reg::string(root, &sub, "InstallLocation") {
                    bnet = Path::new(l.trim()).join("Battle.net.exe");
                }
            }
        }
    }
    for (root, base) in views {
        for k in reg::subkeys(root, base) {
            let sub = format!("{base}\\{k}");
            let Some(publ) = reg::string(root, &sub, "Publisher").map(|p| p.to_lowercase()) else { continue };
            let Some((_, src)) = PUBS.iter().find(|(p, _)| publ.starts_with(p)) else { continue };
            let (Some(name), Some(loc)) = (reg::string(root, &sub, "DisplayName"), reg::string(root, &sub, "InstallLocation")) else { continue };
            let ln = name.to_lowercase();
            if SKIP.iter().any(|s| ln.contains(s)) || loc.trim().is_empty() {
                continue;
            }
            let un = reg::string(root, &sub, "UninstallString").unwrap_or_default();
            let launch = match *src {
                "battle.net" => arg(&un, "--uid=").filter(|_| bnet.is_file()).map(|uid| Launch { file: bnet.to_string_lossy().into(), args: format!("--exec=\"launch_uid {uid}\"") }),
                "riot" if un.contains("--uninstall-product") => split_cmd(&un).map(|(f, a)| Launch { file: f, args: a.replace("--uninstall-product", "--launch-product").replace("--uninstall-patchline", "--launch-patchline") }),
                _ => None,
            };
            add(lib, name, Path::new(loc.trim().trim_matches('"')), src, launch, None);
        }
    }
}
fn arg(cmd: &str, key: &str) -> Option<String> {
    let i = cmd.find(key)? + key.len();
    Some(cmd[i..].split(|c: char| c.is_whitespace() || c == '"').next()?.to_string()).filter(|s| !s.is_empty())
}
/// "C:\x y\a.exe" --flag  ->  (C:\x y\a.exe, --flag)
fn split_cmd(cmd: &str) -> Option<(String, String)> {
    let c = cmd.trim();
    if let Some(rest) = c.strip_prefix('"') {
        let i = rest.find('"')?;
        return Some((rest[..i].to_string(), rest[i + 1..].trim().to_string()));
    }
    let i = c.to_lowercase().find(".exe")? + 4;
    Some((c[..i].to_string(), c[i..].trim().to_string()))
}

/// Xbox app games: X:\XboxGames\<Game>\Content\appxmanifest.xml names the package to start.
fn xbox(lib: &mut Library) {
    for d in fixed_drives() {
        let x = d.join("XboxGames");
        for e in fs::read_dir(&x).into_iter().flatten().flatten() {
            let content = e.path().join("Content");
            if !content.is_dir() {
                continue;
            }
            let n = e.file_name().to_string_lossy().to_string();
            let launch = fs::read_to_string(content.join("appxmanifest.xml")).ok().and_then(|m| {
                let ident = &m[m.find("<Identity")?..];
                let app = &m[m.find("<Application ")?..];
                let pfn = family_name(&attr(ident, "Name")?, &attr(ident, "Publisher")?)?;
                Some(Launch { file: "explorer.exe".into(), args: format!("shell:AppsFolder\\{pfn}!{}", attr(app, "Id")?) })
            });
            add(lib, n, &e.path(), "xbox", launch, None);
        }
    }
}
fn attr(tag: &str, name: &str) -> Option<String> {
    let end = tag.find('>')?;
    let t = &tag[..end];
    let i = t.find(&format!(" {name}=\""))? + name.len() + 3;
    Some(t[i..].split('"').next()?.to_string())
}
fn family_name(name: &str, publisher: &str) -> Option<String> {
    use windows_sys::Win32::Storage::Packaging::Appx::{PackageFamilyNameFromId, PACKAGE_ID};
    let (mut n, mut p) = (wide(name), wide(publisher));
    let mut id: PACKAGE_ID = unsafe { std::mem::zeroed() };
    id.name = n.as_mut_ptr();
    id.publisher = p.as_mut_ptr();
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    (unsafe { PackageFamilyNameFromId(&id, &mut len, buf.as_mut_ptr()) } == 0).then(|| from_wide(&buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vdf() {
        let t = "\"libraryfolders\"\n{\n\t\"0\"\n\t{\n\t\t\"path\"\t\t\"D:\\\\SteamLibrary\"\n\t\t\"label\"\t\t\"\"\n\t}\n}";
        let p = vdf_pairs(t);
        assert!(p.contains(&("path".into(), "D:\\SteamLibrary".into())));
    }

    #[test]
    fn matches_root_subfolders() {
        let lib = Library { games: vec![], roots: vec![(PathBuf::from("D:\\SteamLibrary\\steamapps\\common"), "steam")] };
        let g = lib.find(Path::new("D:\\SteamLibrary\\steamapps\\common\\Elden Ring\\Game\\eldenring.exe")).unwrap();
        assert_eq!(g.name, "Elden Ring");
        assert!(lib.find(Path::new("D:\\SteamLibrary\\steamapps\\common\\wallpaper_engine\\wallpaper64.exe")).is_none());
        assert!(lib.find(Path::new("D:\\Other\\x.exe")).is_none());
    }

    #[test]
    fn cleans_names() {
        assert_eq!(clean("REPO-SteamRIP.com"), "REPO");
        assert_eq!(clean("Machine-Party-AnkerGames"), "Machine-Party");
        assert_eq!(clean("Machine.Party"), "Machine Party");
        assert_eq!(arg("x.exe --lang=enUS --uid=odin --displayname=\"y\"", "--uid=").as_deref(), Some("odin"));
        assert_eq!(split_cmd("\"C:\\Riot Games\\Riot Client\\RiotClientServices.exe\" --uninstall-product=valorant").unwrap().1, "--uninstall-product=valorant");
    }

    #[test]
    fn discovers_without_panicking() {
        let t = std::time::Instant::now();
        let l = discover();
        eprintln!("{} games in {:?}", l.games.len(), t.elapsed());
        for g in &l.games {
            eprintln!("  [{}] {} -> {}\n      exe {:?}\n      launch {:?}\n      art {:?}", g.source, g.name, g.dir, g.exe, g.launch.as_ref().map(|l| format!("{} {}", l.file, l.args)), g.art);
        }
    }
}

/// Starts a game the way a double-click would: launcher links go to their launcher,
/// executables start in their own folder (and may ask for administrator rights themselves).
pub fn start(l: &Launch) -> Res<()> {
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
    let low = l.file.to_lowercase();
    if low.ends_with(".hisn") {
        return Err("locked program must be launched isolated from Hisn".into());
    }
    let is_exe = low.ends_with(".exe");
    let is_launcher_uri = [
        "steam://",
        "com.epicgames.launcher://",
        "uplay://",
        "battlenet://",
        "origin://",
        "xbox://",
        "ms-xbl-",
    ]
    .iter()
    .any(|s| low.starts_with(s));
    if !is_exe && !is_launcher_uri {
        return Err("unsupported launch target".into());
    }
    let dir = if is_exe { Path::new(&l.file).parent().map(|p| p.to_string_lossy().to_string()) } else { None };
    if is_exe && !Path::new(&l.file).is_file() && !l.file.eq_ignore_ascii_case("explorer.exe") {
        return Err("game file not found".into());
    }
    let (f, a) = (wide(&l.file), wide(&l.args));
    let d = dir.as_deref().map(wide);
    let r = unsafe { ShellExecuteW(std::ptr::null_mut(), wide("open").as_ptr(), f.as_ptr(), if l.args.is_empty() { std::ptr::null() } else { a.as_ptr() }, d.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()), SW_SHOWNORMAL) };
    if (r as isize) <= 32 {
        return Err(format!("could not start ({})", r as isize));
    }
    Ok(())
}
