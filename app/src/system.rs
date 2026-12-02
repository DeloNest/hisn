//! Whole-PC protection: a scan of every drive (first run, and on demand) and automatic
//! watching of new programs. No folders to pick. Game folders are never touched.
use crate::{appdir, engine, list, log_at as log, safe, settings};
use hisn::{quarantine, scan::{self, Verdict, PROXY}, util::*};
use hush::util::now;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
    time::Instant,
};
use tauri::{AppHandle, Emitter, Manager};

const RUNNABLE: &[&str] = &["exe", "scr", "com", "pif", "msi", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk", "dll"];
/// Folders that are Windows itself, installed software, or build output: skipped anywhere.
const SKIP_ANY: &[&str] = &["$recycle.bin", "system volume information", "windowsapps", "node_modules", ".git", "target", ".cargo", ".rustup", "steamapps", "winsxs", "$windows.~bt", "$windows.~ws", "$sysreset", "recovery", "msocache", "__pycache__", ".venv", "venv"];
const SKIP_ROOT: &[&str] = &["windows", "program files", "program files (x86)", "programdata"];

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Item {
    pub path: String,
    pub bad: bool,
    pub reasons: Vec<String>,
    pub found: u64,
}
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Store {
    pub last: u64,
    pub files: usize,
    pub drives: Vec<String>,
    pub items: Vec<Item>,
    /// None until a scan ran; false when Defender's quick scan could not run.
    pub defender: Option<bool>,
    pub moved: usize,
    /// Lower-case paths the user said they trust.
    pub trusted: Vec<String>,
}
#[derive(Serialize, Clone, Default)]
pub struct Progress {
    pub running: bool,
    /// 1 Defender quick scan, 2 drives.
    pub stage: u8,
    pub files: usize,
    pub at: String,
}
static PROG: Mutex<Progress> = Mutex::new(Progress { running: false, stage: 0, files: 0, at: String::new() });

fn file() -> Res<PathBuf> {
    Ok(appdir()?.join("system.json"))
}
pub fn load() -> Store {
    file().and_then(|f| load_json(&f)).unwrap_or_default()
}
fn edit(f: impl FnOnce(&mut Store)) -> Res<()> {
    let _l = lock();
    let mut s = load();
    f(&mut s);
    save_json(&file()?, &s)
}
fn key(p: &Path) -> String {
    p.to_string_lossy().to_lowercase()
}

#[derive(Serialize)]
pub struct ItemView {
    path: String,
    name: String,
    bad: bool,
    reasons: Vec<String>,
    running: bool,
    exe: bool,
}
#[derive(Serialize)]
pub struct View {
    progress: Progress,
    last: u64,
    files: usize,
    drives: Vec<String>,
    items: Vec<ItemView>,
    defender_scan: Option<bool>,
    moved: usize,
}
pub fn view() -> View {
    let s = load();
    let running: Vec<String> = hush::procs::snapshot().into_iter().filter_map(|p| p.path.map(|x| key(&x))).collect();
    let items = s
        .items
        .iter()
        .filter(|i| Path::new(&i.path).exists())
        .map(|i| ItemView {
            name: safe(&Path::new(&i.path).file_name().unwrap_or_default().to_string_lossy()),
            path: safe(&i.path),
            bad: i.bad,
            reasons: i.reasons.clone(),
            running: running.contains(&i.path.to_lowercase()),
            exe: i.path.to_lowercase().ends_with(".exe"),
        })
        .collect();
    View { progress: PROG.lock().unwrap().clone(), last: s.last, files: s.files, drives: s.drives, items, defender_scan: s.defender, moved: s.moved }
}
pub fn flagged(p: &Path) -> bool {
    let k = key(p);
    load().items.iter().any(|i| i.path.to_lowercase() == k)
}

/// Local fixed and removable drives, including ones Explorer hides.
pub fn drives() -> Vec<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| PathBuf::from(format!("{}:\\", (b'A' + i) as char)))
        .filter(|d| matches!(unsafe { GetDriveTypeW(wide(d).as_ptr()) }, 2 | 3))
        .collect()
}

fn skip_dirs(app: &AppHandle) -> Vec<String> {
    let e = engine::engine(app);
    let mut d = engine::game_dirs(&e.lib.lock().unwrap(), &list());
    for p in [state().ok(), appdir().ok()].into_iter().flatten() {
        d.push(hush::util::dir_key(&p));
    }
    d
}
fn skipped(p: &Path, games: &[String]) -> bool {
    let k = hush::util::dir_key(p);
    if games.iter().any(|g| k.starts_with(g.as_str())) {
        return true;
    }
    // Only folder names: the drive prefix and root are not components to compare.
    let comps: Vec<String> = p.components().filter(|c| matches!(c, std::path::Component::Normal(_))).map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect();
    comps.first().is_some_and(|c| SKIP_ROOT.contains(&c.as_str())) || comps.iter().any(|c| SKIP_ANY.contains(&c.as_str()))
}
fn interesting(p: &Path) -> bool {
    let ext = p.extension().unwrap_or_default().to_string_lossy().to_lowercase();
    if ext == "dll" {
        let n = p.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        return PROXY.contains(&n.as_str());
    }
    RUNNABLE.contains(&ext.as_str())
}

fn upsert(s: &mut Store, i: Item) {
    let k = i.path.to_lowercase();
    if s.trusted.contains(&k) {
        return;
    }
    s.items.retain(|x| x.path.to_lowercase() != k);
    s.items.push(i);
}

/// A confirmed threat: quarantined when allowed, otherwise listed. Returns true when moved.
fn threat(app: &AppHandle, p: &Path, name: &str) -> bool {
    // Restored by the user on purpose: listed, never quarantined again.
    let kept = hisn::ops::kept().unwrap_or_default();
    if settings().auto_quarantine && !sha256(p).is_ok_and(|h| kept.contains(&h)) {
        match quarantine::add(p, &format!("Defender: {name}")) {
            Ok(_) => {
                log(app, "bad", &format!("ملف خبيث نُقل إلى الحجر ({})", safe(name)), p);
                return true;
            }
            Err(e) if e.contains("os error 225") || !p.exists() => {
                log(app, "bad", "ملف خبيث أزاله Defender، راجعه في أمان Windows", p);
                return true;
            }
            Err(_) => {}
        }
    }
    log(app, "bad", &format!("ملف خبيث: {}", safe(name)), p);
    let _ = edit(|s| upsert(s, Item { path: p.to_string_lossy().into(), bad: true, reasons: vec![format!("Defender: {name}")], found: now() }));
    false
}

fn quick_scan() -> Res<Vec<(PathBuf, String)>> {
    let exe = PathBuf::from(std::env::var_os("ProgramFiles").ok_or("ProgramFiles")?).join(r"Windows Defender\MpCmdRun.exe");
    let o = Command::new(exe).args(["-Scan", "-ScanType", "1"]).creation_flags(0x0800_0000).output().map_err(|e| e.to_string())?;
    let hits = scan::parse_defender(&String::from_utf8_lossy(&o.stdout));
    if hits.is_empty() && o.status.code() != Some(0) {
        return Err(format!("quick scan failed ({:?})", o.status.code()));
    }
    Ok(hits)
}

fn gaming(app: &AppHandle) -> bool {
    engine::engine(app).st.lock().unwrap().j.active
}
/// A full scan once a week, never while playing. Checked about once a minute.
pub fn auto_scan(app: &AppHandle) {
    let s = settings();
    if s.setup && s.watch && now().saturating_sub(load().last) > 7 * 86400 && !gaming(app) && !PROG.lock().unwrap().running {
        sys_scan(app.clone());
    }
}

#[tauri::command]
pub fn sys_scan(app: AppHandle) {
    {
        let mut p = PROG.lock().unwrap();
        if p.running {
            return;
        }
        *p = Progress { running: true, stage: 1, files: 0, at: String::new() };
    }
    let _ = app.emit("changed", ());
    std::thread::spawn(move || {
        let done = |a: &AppHandle| {
            PROG.lock().unwrap().running = false;
            let _ = a.emit("changed", ());
        };
        log(&app, "info", "بدأ الفحص الشامل للجهاز", Path::new(""));
        // 1. Defender's quick scan: memory, startup entries and the usual hiding places.
        let mut moved = 0;
        let defender = match quick_scan() {
            Ok(hits) => {
                for (p, n) in hits {
                    if threat(&app, &p, &n) {
                        moved += 1;
                    }
                }
                true
            }
            Err(_) => {
                log(&app, "warn", "تعذّر فحص Defender السريع، فأكملنا بفحص الملفات فقط", Path::new(""));
                false
            }
        };
        // 2. Every drive: programs with a specific warning sign.
        PROG.lock().unwrap().stage = 2;
        let _ = app.emit("changed", ());
        let games = skip_dirs(&app);
        let ds = drives();
        let (mut files, mut found, mut tick) = (0usize, vec![], Instant::now());
        for d in &ds {
            let mut stack = vec![d.clone()];
            while let Some(dir) = stack.pop() {
                if skipped(&dir, &games) {
                    continue;
                }
                let Ok(rd) = fs::read_dir(&dir) else { continue };
                for e in rd.flatten() {
                    let p = e.path();
                    let Ok(m) = fs::symlink_metadata(&p) else { continue };
                    if is_reparse(&m) {
                        continue;
                    }
                    if m.is_dir() {
                        stack.push(p);
                        continue;
                    }
                    files += 1;
                    if interesting(&p) {
                        let (v, r) = scan::signals(&p);
                        if v == Verdict::Suspicious && !r.is_empty() {
                            found.push(Item { path: p.to_string_lossy().into(), bad: false, reasons: r, found: now() });
                        }
                    }
                }
                if tick.elapsed().as_millis() > 700 {
                    tick = Instant::now();
                    // A game started: the disk and CPU are the game's until it ends.
                    while gaming(&app) {
                        PROG.lock().unwrap().at = "متوقف مؤقتاً أثناء اللعب".into();
                        let _ = app.emit("changed", ());
                        std::thread::sleep(std::time::Duration::from_secs(5));
                    }
                    let mut g = PROG.lock().unwrap();
                    g.files = files;
                    g.at = safe(&dir.to_string_lossy());
                    drop(g);
                    let _ = app.emit("changed", ());
                }
            }
        }
        let n = found.len();
        let _ = edit(|s| {
            // Earlier warnings for files that are gone, or now clean, drop out.
            s.items.retain(|i| i.bad && Path::new(&i.path).exists());
            for i in found {
                upsert(s, i);
            }
            s.last = now();
            s.files = files;
            s.drives = ds.iter().map(|d| d.to_string_lossy().trim_end_matches('\\').to_string()).collect();
            s.defender = Some(defender);
            s.moved += moved;
        });
        log(&app, if n > 0 || moved > 0 { "warn" } else { "info" }, &format!("انتهى الفحص الشامل: {files} ملف، {moved} خبيث حُجر، {n} مشبوه"), Path::new(""));
        done(&app);
    });
}

#[tauri::command(async)]
pub fn sys_trust(app: AppHandle, path: String) -> Res<()> {
    let k = path.to_lowercase();
    edit(|s| {
        s.items.retain(|i| i.path.to_lowercase() != k);
        if !s.trusted.contains(&k) {
            s.trusted.push(k);
        }
    })?;
    log(&app, "info", "وثقت بملف، فلن ننبهك عنه مرة أخرى", Path::new(&path));
    Ok(())
}

// ---------- watching ----------
/// The user's own folders and every other drive: where downloads, projects and extracted files land.
pub fn watch_roots() -> Vec<PathBuf> {
    let sys = std::env::var("SystemDrive").unwrap_or("C:".into()).to_lowercase();
    let mut r: Vec<PathBuf> = std::env::var_os("USERPROFILE").map(PathBuf::from).into_iter().collect();
    r.extend(drives().into_iter().filter(|d| !d.to_string_lossy().to_lowercase().starts_with(&sys)));
    r
}
pub fn wants(app: &AppHandle, p: &Path) -> bool {
    interesting(p) && !skipped(p.parent().unwrap_or(p), &skip_dirs(app)) && !load().trusted.contains(&key(p))
}
/// One new or changed program: Defender plus the warning signs.
pub fn on_file(app: &AppHandle, p: &Path) -> Res<()> {
    let r = scan::scan(p)?;
    for f in &r.findings {
        match f.verdict {
            Verdict::Malicious => {
                threat(app, &f.path, f.reasons.first().map(|x| x.trim_start_matches("Defender: ")).unwrap_or("threat"));
            }
            Verdict::Suspicious => {
                let fp = f.path.clone();
                edit(|s| upsert(s, Item { path: fp.to_string_lossy().into(), bad: false, reasons: f.reasons.clone(), found: now() }))?;
                log(app, "warn", "ملف مشبوه: شغّله معزولاً من حصن", &f.path);
            }
            Verdict::Notice => {}
        }
    }
    Ok(())
}

/// Stops every running copy of a flagged program, then starts it inside a container.
#[tauri::command(async)]
pub fn sys_restart_isolated(app: AppHandle, path: String) -> Res<()> {
    let p = PathBuf::from(&path);
    if !flagged(&p) {
        return Err("هذا الخيار للملفات المشبوهة فقط.".into());
    }
    let dirs = skip_dirs(&app);
    let mut stopped = 0;
    for pr in hush::procs::snapshot().iter().filter(|x| x.path.as_ref().is_some_and(|y| key(y) == key(&p))) {
        match hush::guard::terminate(pr, &p, &dirs) {
            Ok(()) => stopped += 1,
            Err(e) => return Err(if e.contains("access denied") { "تعذّر إيقافه: يعمل بصلاحيات أعلى. أغلقه بنفسك ثم شغّله معزولاً.".into() } else { format!("رفضنا إيقافه حمايةً للنظام أو للألعاب ({e}).") }),
        }
    }
    if stopped > 0 {
        log(&app, "info", "أُوقف البرنامج المشبوه ليُعاد تشغيله معزولاً", &p);
        std::thread::sleep(std::time::Duration::from_millis(800));
    }
    let core = app.state::<crate::protect::Core>();
    crate::protect::launch(app.clone(), core, path).map(|_| ())
}

/// "Run isolated in Hisn" on every program's right-click menu, for this user only.
pub fn register_menu() {
    let Ok(me) = std::env::current_exe() else { return };
    let me = me.to_string_lossy().to_string();
    let k = r"Software\Classes\exefile\shell\HisnIsolate";
    let _ = hush::reg::set_string(k, "MUIVerb", "تشغيل معزول في حصن");
    let _ = hush::reg::set_string(k, "Icon", &me);
    let _ = hush::reg::set_string(&format!(r"{k}\command"), "", &format!("\"{me}\" --isolate \"%1\""));
}
pub fn isolate_arg(app: &AppHandle, args: &[String]) {
    if let Some(i) = args.iter().position(|a| a == "--isolate") {
        if let Some(p) = args.get(i + 1).cloned() {
            let a = app.clone();
            std::thread::spawn(move || {
                let core = a.state::<crate::protect::Core>();
                if let Err(e) = crate::protect::launch(a.clone(), core, p.clone()) {
                    crate::notify(&a, "حصن", &e);
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn skips_windows_programs_and_games() {
        assert!(skipped(Path::new(r"C:\Windows\System32"), &[]));
        assert!(skipped(Path::new(r"C:\Program Files (x86)\X"), &[]));
        assert!(skipped(Path::new(r"D:\code\app\node_modules\x"), &[]));
        assert!(skipped(Path::new(r"D:\Games\Foo\bin"), &[r"d:\games\foo\".into()]));
        assert!(!skipped(Path::new(r"C:\Users\me\Downloads"), &[]));
        assert!(!skipped(Path::new(r"D:\Programs"), &[]));
    }
}
