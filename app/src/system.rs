//! Whole-PC protection: a scan of every drive (first run, and on demand) and automatic
//! watching of new programs. No folders to pick. Game folders are never touched.
use crate::{appdir, log_at as log, safe, settings};
use hisn::{quarantine, scan::{self, Verdict, PROXY}, util::*};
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
    /// "" a file, "startup", "process" or "hosts".
    pub kind: String,
    /// Startup entry identity; empty for the other kinds.
    pub id: String,
    /// The startup command line, shown to the user.
    pub detail: String,
}
impl Item {
    /// What "trust" and duplicates are matched by.
    pub fn key(&self) -> String {
        if self.id.is_empty() { self.path.to_lowercase() } else { self.id.clone() }
    }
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
    /// Lower-case paths (or startup ids) the user said they trust.
    pub trusted: Vec<String>,
    /// Startup entries already known, to notice new ones.
    pub startup_seen: Vec<String>,
    /// Programs locked on arrival (their .hisn paths).
    pub locked: Vec<String>,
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
    kind: String,
    key: String,
    detail: String,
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
    sig_count: u64,
    sig_updated: u64,
    sig_busy: bool,
}
pub fn view() -> View {
    let s = load();
    let running: Vec<String> = hisn::procs::snapshot().into_iter().filter_map(|p| p.path.map(|x| key(&x))).collect();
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
            kind: i.kind.clone(),
            key: i.key(),
            detail: i.detail.clone(),
        })
        .collect();
    View { progress: PROG.lock().unwrap().clone(), last: s.last, files: s.files, drives: s.drives, items, defender_scan: s.defender, moved: s.moved, sig_count: crate::sigdb::meta().count, sig_updated: crate::sigdb::meta().updated, sig_busy: crate::sigdb::busy() }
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

fn trust_entry(p: &Path) -> String {
    let k = key(p);
    match sha256(p) {
        Ok(h) => format!("{k}|{h}"),
        Err(_) => k,
    }
}
fn is_trusted_path(s: &Store, p: &Path) -> bool {
    let k = key(p);
    if p.is_file() {
        sha256(p).is_ok_and(|h| s.trusted.contains(&format!("{k}|{h}")))
    } else {
        s.trusted.contains(&k)
    }
}
fn skip_dirs(_app: &AppHandle) -> Vec<String> {
    // Only skip Hisn's own state/data folders; never exempt game folders from security scanning.
    let mut d = vec![];
    for p in [state().ok(), appdir().ok()].into_iter().flatten() {
        d.push(hisn::util::dir_key(&p));
    }
    d
}
fn skipped(p: &Path, games: &[String]) -> bool {
    let k = hisn::util::dir_key(p);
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
    let k = i.key();
    if i.id.is_empty() {
        if is_trusted_path(s, Path::new(&i.path)) {
            return;
        }
    } else if s.trusted.contains(&k) {
        return;
    }
    s.items.retain(|x| x.key() != k);
    s.items.push(i);
}
fn item(path: &Path, reasons: Vec<String>, kind: &str) -> Item {
    Item { path: path.to_string_lossy().into(), bad: false, reasons, found: now(), kind: kind.into(), ..Default::default() }
}
fn startup_item(st: &crate::audit::Startup, reasons: Vec<String>) -> Item {
    let path = st.exe.clone().unwrap_or_else(|| PathBuf::from(&st.name));
    Item { id: st.id(), detail: safe(&st.command), ..item(&path, reasons, "startup") }
}
/// Startup entries, odd running programs and the hosts file. Part of every full scan.
fn audit_all() -> (Vec<Item>, Vec<String>) {
    let mut out = vec![];
    let all = crate::audit::startups(true);
    for st in &all {
        if st.exe.as_ref().is_some_and(|e| crate::sigdb::known(e)) {
            out.push(Item { bad: true, ..startup_item(st, vec![format!("Defender: {SIG}")]) });
            continue;
        }
        let r = crate::audit::judge(st);
        if !r.is_empty() {
            out.push(startup_item(st, r));
        }
    }
    for (p, r) in crate::audit::odd_processes() {
        let bad = crate::sigdb::known(&p);
        out.push(Item { bad, ..item(&p, if bad { vec![format!("Defender: {SIG}")] } else { r }, "process") });
    }
    let h = crate::audit::hosts();
    if !h.is_empty() {
        let f = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_default()).join(r"System32\drivers\etc\hosts");
        out.push(Item { bad: h.iter().any(|x| x.contains("blocks")), ..item(&f, h, "hosts") });
    }
    (out, all.iter().map(|s| s.id()).collect())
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
    let _ = edit(|s| upsert(s, Item { bad: true, ..item(p, vec![format!("Defender: {name}")], "") }));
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

/// Lightweight fullscreen / game detection so heavy scans pause while a fullscreen game runs.
pub fn gaming(_app: &AppHandle) -> bool {
    hisn::util::fullscreen_active()
}

/// Independent ~60s background scheduler for Hisn jobs: weekly full scan, persistence watching,
/// and daily VirusShare signature updates.
pub fn start_scheduler(app: AppHandle) {
    std::thread::spawn(move || {
        loop {
            auto_scan(&app);
            watch_persistence(&app);
            crate::sigdb::auto_update(&app);
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    });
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
                    if interesting(&p) && crate::sigdb::known(&p) {
                        if threat(&app, &p, SIG) {
                            moved += 1;
                        }
                        continue;
                    }
                    if interesting(&p) {
                        let (v, mut r) = scan::signals(&p);
                        let unsigned = r.iter().any(|x| x.contains("unsigned"));
                        r.retain(|x| !x.contains("unsigned"));
                        let exe = p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe"));
                        if exe && unsigned {
                            if let Some(j) = crate::rules::judge(&p).filter(|j| j.score >= crate::rules::SUSPICIOUS) {
                                r.extend(j.reasons);
                            }
                        }
                        if (v == Verdict::Suspicious || r.iter().any(|x| x.starts_with("rules:"))) && !r.is_empty() {
                            found.push(item(&p, r, ""));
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
        // 3. Where unknown malware settles: startup, odd running programs, the hosts file.
        PROG.lock().unwrap().at = "برامج بدء التشغيل والعمليات".into();
        let _ = app.emit("changed", ());
        let (audit, seen) = audit_all();
        found.extend(audit);
        let n = found.len();
        let _ = edit(|s| {
            s.startup_seen = seen;
            // Earlier warnings for files that are gone, or now clean, drop out.
            s.items.retain(|i| i.bad && i.kind.is_empty() && Path::new(&i.path).exists());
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
    let p = PathBuf::from(&path);
    let entry = if p.is_file() { trust_entry(&p) } else { k.clone() };
    edit(|s| {
        s.items.retain(|i| i.key() != k);
        if !s.trusted.contains(&entry) {
            s.trusted.push(entry);
        }
    })?;
    log(&app, "info", "وثقت بهذا الملف (مرتبطاً ببصمته الحالية)، فإن تغيّر سيعاد فحصه", &p);
    Ok(())
}

/// Takes a flagged entry out of Windows startup.
#[tauri::command(async)]
pub fn sys_disable_startup(app: AppHandle, id: String) -> Res<String> {
    let st = crate::audit::startups(true).into_iter().find(|s| s.id() == id).ok_or("لم يعد موجوداً في بدء التشغيل.")?;
    let msg = crate::audit::disable(&st)?;
    let _ = edit(|s| s.items.retain(|i| i.id != id));
    log(&app, "info", &format!("أُزيل من بدء التشغيل: {}", safe(&st.name)), st.exe.as_deref().unwrap_or(Path::new("")));
    Ok(msg)
}

/// About once a minute: new startup entries and odd programs that just started.
/// The first full scan sets the baseline, so nothing here fires before it.
pub fn watch_persistence(app: &AppHandle) {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    static BUSY: AtomicBool = AtomicBool::new(false);
    static TICK: AtomicU32 = AtomicU32::new(0);
    if !settings().watch || load().last == 0 || PROG.lock().unwrap().running || BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    let tasks_due = TICK.fetch_add(1, Ordering::Relaxed) % 10 == 0;
    let a = app.clone();
    std::thread::spawn(move || {
        let store = load();
        let mut ids = crate::audit::startup_ids();
        let entries = if tasks_due { crate::audit::startups(true) } else { vec![] };
        if tasks_due {
            ids.extend(entries.iter().filter(|e| e.source == "task").map(|e| e.id()));
        } else {
            // Tasks were not listed this time: keep the ones already known.
            ids.extend(store.startup_seen.iter().filter(|x| x.starts_with("task:")).cloned());
        }
        let new: Vec<String> = ids.iter().filter(|i| !store.startup_seen.contains(i)).cloned().collect();
        if !new.is_empty() {
            let all = if tasks_due { entries } else { crate::audit::startups(false) };
            for st in all.iter().filter(|s| new.contains(&s.id())) {
                let name = st.exe.as_ref().and_then(|e| e.file_name()).map(|n| safe(&n.to_string_lossy())).unwrap_or_else(|| safe(&st.name));
                // Known threats first: the fingerprint list, then Defender.
                if let Some(exe) = st.exe.as_ref().filter(|e| crate::sigdb::known(e)) {
                    threat(&a, exe, SIG);
                    let _ = crate::audit::disable(st);
                    continue;
                }
                if let Some(exe) = st.exe.as_ref().filter(|e| e.is_file()) {
                    if let Ok(r) = scan::scan(exe) {
                        if let Some(f) = r.findings.iter().find(|f| f.verdict == Verdict::Malicious) {
                            threat(&a, &f.path, f.reasons.first().map(|x| x.trim_start_matches("Defender: ")).unwrap_or("threat"));
                            let _ = crate::audit::disable(st);
                            continue;
                        }
                    }
                }
                let r = crate::audit::judge(st);
                if r.is_empty() {
                    log(&a, "info", &format!("برنامج جديد يبدأ مع Windows: {name}"), st.exe.as_deref().unwrap_or(Path::new("")));
                    crate::notify(&a, "برنامج جديد يبدأ مع Windows", &name);
                } else {
                    let _ = edit(|s| upsert(s, startup_item(st, r)));
                    log(&a, "warn", "برنامج أضاف نفسه للتشغيل مع Windows وفيه علامة خطر", st.exe.as_deref().unwrap_or(Path::new("")));
                }
            }
        }
        let known: Vec<String> = load().items.iter().map(|i| i.key()).collect();
        for (p, r) in crate::audit::odd_processes() {
            let k = p.to_string_lossy().to_lowercase();
            if known.contains(&k) || is_trusted_path(&store, &p) {
                continue;
            }
            if crate::sigdb::known(&p) {
                threat(&a, &p, SIG);
                continue;
            }
            if let Ok(rep) = scan::scan(&p) {
                if let Some(f) = rep.findings.iter().find(|f| f.verdict == Verdict::Malicious) {
                    threat(&a, &f.path, f.reasons.first().map(|x| x.trim_start_matches("Defender: ")).unwrap_or("threat"));
                    continue;
                }
            }
            let _ = edit(|s| upsert(s, item(&p, r, "process")));
            log(&a, "warn", "برنامج غريب يعمل الآن من مجلد مؤقت", &p);
        }
        let _ = edit(|s| s.startup_seen = ids);
        BUSY.store(false, Ordering::SeqCst);
    });
}

// ---------- watching ----------
/// The user's own folders, every other drive, and any registered isolated folders.
pub fn watch_roots() -> Vec<PathBuf> {
    let sys = std::env::var("SystemDrive").unwrap_or("C:".into()).to_lowercase();
    let mut r: Vec<PathBuf> = std::env::var_os("USERPROFILE").map(PathBuf::from).into_iter().collect();
    r.extend(drives().into_iter().filter(|d| !d.to_string_lossy().to_lowercase().starts_with(&sys)));
    for z in hisn::zone::list().unwrap_or_default() {
        if z.is_dir() && !r.iter().any(|existing| is_within(&z, existing)) {
            r.push(z);
        }
    }
    r
}
pub fn in_zone(p: &Path) -> bool {
    hisn::zone::list().unwrap_or_default().iter().any(|z| is_within(p, z))
}
pub fn wants(app: &AppHandle, p: &Path) -> bool {
    interesting(p) && !skipped(p.parent().unwrap_or(p), &skip_dirs(app)) && !is_trusted_path(&load(), p)
}
/// One new or changed program: Defender plus the warning signs.
pub const SIG: &str = "بصمة فيروس معروف (VirusShare)";
pub fn on_file(app: &AppHandle, p: &Path) -> Res<()> {
    if crate::sigdb::known(p) {
        threat(app, p, SIG);
        return Ok(());
    }
    // Without Defender (removed or broken), Hisn's own signs still apply.
    let r = match scan::scan(p) {
        Ok(r) => r,
        Err(e) if !p.exists() || e.contains("os error 32") => return Err(e),
        Err(_) => {
            let (verdict, reasons) = scan::signals(p);
            scan::Report { target: p.to_path_buf(), files: 1, skipped: vec![], findings: if reasons.is_empty() { vec![] } else { vec![scan::Finding { path: p.to_path_buf(), verdict, reasons }] } }
        }
    };
    for f in &r.findings {
        match f.verdict {
            Verdict::Malicious => {
                threat(app, &f.path, f.reasons.first().map(|x| x.trim_start_matches("Defender: ")).unwrap_or("threat"));
            }
            Verdict::Suspicious => {
                let fp = f.path.clone();
                edit(|s| upsert(s, item(&fp, f.reasons.clone(), "")))?;
                log(app, "warn", "ملف مشبوه: شغّله معزولاً من حصن", &f.path);
            }
            Verdict::Notice => {}
        }
    }
    if !p.exists() {
        return Ok(());
    }
    let program = p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe"));
    let mut risky = false;
    if program && scan::trust(p) != 0 {
        if let Some(v) = crate::rules::judge(p).filter(|v| v.score >= crate::rules::SUSPICIOUS) {
            risky = v.score >= crate::rules::DANGEROUS;
            edit(|s| upsert(s, item(p, v.reasons.clone(), "")))?;
            log(app, "warn", if risky { "برنامج خطير على الأرجح: تصرفاته تشبه الفيروسات" } else { "برنامج فيه تصرفات مشبوهة" }, p);
        }
    }
    // Any .exe inside a user-registered isolated folder is always locked,
    // regardless of signature or MOTW.
    if program && in_zone(p) {
        lock_program(app, p)?;
        return Ok(());
    }
    // Nobody vouches for it: a new unsigned program from the internet, or one that looks
    // dangerous, is locked so a double-click starts it inside a container.
    if settings().auto_isolate && (is_stranger(p) || (risky && !is_trusted_path(&load(), p))) {
        lock_program(app, p)?;
    }
    Ok(())
}

/// Fast lock check safe to run even while gaming (no heavy Defender scan).
pub fn quick_lock_if_stranger(app: &AppHandle, p: &Path) {
    let is_exe = p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe"));
    if (is_exe && in_zone(p)) || (settings().auto_isolate && is_stranger(p)) {
        let _ = lock_program(app, p);
    }
}

/// Locks every .exe inside a newly registered isolated folder so double-clicking runs it in a container.
pub fn lock_zone_exes(app: &AppHandle, dir: &Path) -> usize {
    let mut count = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(m) = fs::symlink_metadata(&p) else { continue };
            if is_reparse(&m) {
                continue;
            }
            if m.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")) {
                if lock_program(app, &p).is_ok() {
                    count += 1;
                }
            }
        }
    }
    count
}

/// Restores .exe.hisn files back to .exe when a folder is removed from isolated zones.
pub fn unlock_zone_exes(dir: &Path) -> usize {
    let mut count = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(m) = fs::symlink_metadata(&p) else { continue };
            if is_reparse(&m) {
                continue;
            }
            if m.is_dir() {
                stack.push(p);
            } else {
                let s = p.to_string_lossy().to_string();
                if s.to_lowercase().ends_with(&format!(".exe{LOCK}")) {
                    let orig = PathBuf::from(&s[..s.len() - LOCK.len()]);
                    if !orig.exists() && fs::rename(&p, &orig).is_ok() {
                        count += 1;
                    }
                }
            }
        }
    }
    let _ = edit(|s| s.locked.retain(|x| PathBuf::from(x).exists()));
    count
}

/// Scans common download folders on startup to lock unsigned downloaded programs
/// that arrived while Hisn was not running.
pub fn startup_sweep(app: AppHandle) {
    if !settings().watch || !settings().auto_isolate {
        return;
    }
    std::thread::spawn(move || {
        for r in watch_roots() {
            for d in [r.join("Downloads"), r.join("Desktop"), r.join(r"OneDrive\Desktop")] {
                for e in fs::read_dir(&d).into_iter().flatten().flatten() {
                    let p = e.path();
                    if p.is_file() && is_stranger(&p) {
                        let _ = lock_program(&app, &p);
                    }
                }
            }
        }
    });
}

/// The suffix that makes Windows hand a program to Hisn instead of running it.
pub const LOCK: &str = ".hisn";
fn downloaded(p: &Path) -> bool {
    let mut ads = p.as_os_str().to_owned();
    ads.push(":Zone.Identifier");
    std::fs::read_to_string(ads).is_ok_and(|s| s.contains("ZoneId=3") || s.contains("ZoneId=4"))
}
/// An .exe from the internet with no valid signature.
fn is_stranger(p: &Path) -> bool {
    p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")) && downloaded(p) && scan::trust(p) != 0 && !is_trusted_path(&load(), p)
}
fn lock_program(app: &AppHandle, p: &Path) -> Res<()> {
    let mut to = p.as_os_str().to_owned();
    to.push(LOCK);
    let to = PathBuf::from(to);
    if to.exists() {
        return Ok(());
    }
    fs::rename(p, &to).map_err(|e| e.to_string())?;
    let t = to.to_string_lossy().to_string();
    let _ = edit(|s| {
        s.locked.retain(|x| PathBuf::from(x).exists());
        s.locked.push(t);
    });
    log(app, "warn", "برنامج جديد من الإنترنت بلا توقيع: قفلناه، فيعمل معزولاً حتى لو فتحته بالضغط المزدوج", p);
    Ok(())
}
/// Gives a locked program back its name; it runs normally from then on and is not locked again.
#[tauri::command(async)]
pub fn sys_unlock(app: AppHandle, path: String) -> Res<()> {
    let from = PathBuf::from(&path);
    let orig = path.strip_suffix(LOCK).ok_or("ليس برنامجاً مقفلاً.")?;
    let orig = PathBuf::from(orig);
    if orig.exists() {
        return Err("يوجد ملف بنفس الاسم في المجلد.".into());
    }
    let hash = sha256(&from).unwrap_or_default();
    fs::rename(&from, &orig).map_err(|e| e.to_string())?;
    let entry = if hash.is_empty() { trust_entry(&orig) } else { format!("{}|{hash}", key(&orig)) };
    edit(|s| {
        if !s.trusted.contains(&entry) {
            s.trusted.push(entry);
        }
    })?;
    log(&app, "info", "ألغيت القفل: البرنامج يعمل الآن بشكل عادي (مرتبطاً ببصمته الحالية)", &orig);
    Ok(())
}
/// Locked programs in the watched folders, for the programs page.
pub fn locked() -> Vec<PathBuf> {
    let mut out = vec![];
    for r in watch_roots() {
        // Downloads and the desktop are where they land; a full walk would be too slow here.
        for d in [r.join("Downloads"), r.join("Desktop"), r.join(r"OneDrive\Desktop"), r.clone()] {
            for e in fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                if p.to_string_lossy().to_lowercase().ends_with(&format!(".exe{LOCK}")) && !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    let mut known: Vec<PathBuf> = load().locked.iter().map(PathBuf::from).filter(|p| p.exists()).collect();
    known.retain(|p| !out.contains(p));
    out.extend(known);
    out
}

/// Stops every running copy of a flagged program, then starts it inside a container.
#[tauri::command(async)]
pub fn sys_restart_isolated(app: AppHandle, path: String) -> Res<()> {
    let p = PathBuf::from(&path);
    if !flagged(&p) {
        return Err("هذا الخيار للملفات المشبوهة فقط.".into());
    }
    let mut stopped = 0;
    for pr in hisn::procs::snapshot().iter().filter(|x| x.path.as_ref().is_some_and(|y| key(y) == key(&p))) {
        match hisn::proc_guard::terminate(pr, &p) {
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
    // Locked programs (.hisn) open in Hisn, isolated. Per user, no administrator rights.
    let _ = hisn::reg::set_string(r"Software\Classes\.hisn", "", "Hisn.Locked");
    let _ = hisn::reg::set_string(r"Software\Classes\Hisn.Locked", "", "برنامج مقفل بحصن");
    let _ = hisn::reg::set_string(r"Software\Classes\Hisn.Locked\DefaultIcon", "", &format!("\"{me}\",0"));
    let _ = hisn::reg::set_string(r"Software\Classes\Hisn.Locked\shell\open", "", "تشغيل معزول في حصن");
    let _ = hisn::reg::set_string(r"Software\Classes\Hisn.Locked\shell\open\command", "", &format!("\"{me}\" --isolate \"%1\""));
    let k = r"Software\Classes\exefile\shell\HisnIsolate";
    let _ = hisn::reg::set_string(k, "MUIVerb", "تشغيل معزول في حصن");
    let _ = hisn::reg::set_string(k, "Icon", &me);
    let _ = hisn::reg::set_string(&format!(r"{k}\command"), "", &format!("\"{me}\" --isolate \"%1\""));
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
