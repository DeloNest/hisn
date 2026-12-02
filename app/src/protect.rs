//! Protection, from Hisn: watched folders scanned with Microsoft Defender, an encrypted
//! quarantine, and programs run inside an AppContainer with an optional private screen.
use crate::{log_at as log, safe, settings, watch};
use hisn::{container, ops, quarantine, scan::Verdict, screen::{self, Screen}, util::*, zone};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{atomic::{AtomicBool, AtomicU32, Ordering}, Arc, Mutex},
};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;

const NO_WINDOW: u32 = 0x0800_0000;

/// Permissions belong to the exact file content; a changed program starts over with none.
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
struct Perm {
    sha256: String,
    net: bool,
    write: bool,
    strict: bool,
    screen: Option<bool>,
}

struct Running {
    id: u32,
    path: String,
    net: bool,
    cancel: Arc<AtomicBool>,
    screen: Option<Screen>,
    private: bool,
}

#[derive(Default)]
pub struct Core {
    running: Mutex<Vec<Running>>,
    next: AtomicU32,
    pub busy: Mutex<Vec<String>>,
    watcher: Mutex<Option<watch::Watch>>,
    guard: AtomicBool,
}
impl Core {
    pub fn containers_running(&self) -> bool {
        !self.running.lock().unwrap().is_empty()
    }
}

fn perms() -> Res<HashMap<String, Perm>> {
    load_json(&state()?.join("permissions.json"))
}
fn key(p: &Path) -> String {
    p.to_string_lossy().to_lowercase()
}

/// Arabic text for errors that reach the user.
pub fn ar(e: String) -> String {
    let t = [
        ("scan the zone first", "افحص المجلد أولاً قبل تشغيل أي برنامج منه."),
        ("still holds a malicious", "مرفوض: في المجلد ملف خبيث. احجره أو احذفه أولاً."),
        ("refused: malicious program", "مرفوض: هذا البرنامج مصنّف خبيثاً."),
        ("Administrator rights", "مُنع: البرنامج يطلب صلاحيات المسؤول، وهذا غير مسموح داخل العزل."),
        ("anti-cheat is running", "نظام Anti-cheat يعمل الآن. رفضنا الشاشة المنفصلة حمايةً لحسابك. أغلق اللعبة ثم أعد المحاولة."),
        ("cannot be protected", "صلاحيات الشاشة على جهازك غير معتادة، فلا نقدر نحمي الكيبورد والشاشة. لم نشغّل البرنامج."),
        ("hotkey is taken", "زر الرجوع Ctrl+Alt+Home محجوز، فلم نشغّل البرنامج."),
        ("stopped by user", "أُوقف بطلبك."),
        ("elevated Hisn", "البرنامج يعمل كمسؤول. أغلقه وشغّله بشكل عادي."),
        ("game launcher or anti-cheat", "هذا مجلد ألعاب أو Anti-cheat. رفضناه حمايةً لحسابك."),
        ("protected location", "هذا مجلد نظام ولا يمكن حمايته."),
        ("zone would contain", "هذا المجلد واسع جداً ويحتوي ملفاتك أو ملفات البرنامج. اختر مجلداً أصغر."),
        ("whole drive", "لا يمكن اختيار قرص كامل."),
        ("local drive paths", "مجلدات الشبكة غير مدعومة."),
        ("not inside a protected zone", "الملف ليس داخل مجلد محمي."),
        ("Defender", "تعذّر الفحص بواسطة Defender، لذلك لا نعتبر الملفات سليمة."),
        ("only programs (.exe)", "العزل للبرامج (.exe) فقط."),
        ("could not be verified", "تعذّر التحقق من العزل، فأُغلق البرنامج."),
    ];
    match t.iter().find(|x| e.contains(x.0)) {
        Some(x) => x.1.into(),
        None => format!("حدث خطأ: {}", safe(&e)),
    }
}

// ---------- views ----------
#[derive(Serialize)]
struct FindingView {
    path: String,
    bad: bool,
    level: u8,
    reasons: Vec<String>,
}
#[derive(Serialize)]
struct ZoneView {
    path: String,
    exists: bool,
    scanned: bool,
    files: usize,
    skipped: usize,
    bad: usize,
    suspicious: usize,
    busy: bool,
    findings: Vec<FindingView>,
}
#[derive(Serialize)]
struct RunView {
    id: u32,
    path: String,
    net: bool,
    private: bool,
}
#[derive(Serialize)]
pub struct View {
    zones: Vec<ZoneView>,
    quarantine: Vec<quarantine::Item>,
    running: Vec<RunView>,
    watching: bool,
}

pub fn view(app: &AppHandle) -> Res<View> {
    let core = app.state::<Core>();
    let busy = core.busy.lock().unwrap().clone();
    let mut zones = vec![];
    for z in zone::list()? {
        let r = ops::report(&z)?;
        let findings: Vec<FindingView> = r
            .iter()
            .flat_map(|r| &r.findings)
            .filter(|f| f.path.exists())
            .map(|f| FindingView { path: safe(&f.path.to_string_lossy()), bad: f.verdict == Verdict::Malicious, level: f.verdict as u8, reasons: f.reasons.clone() })
            .collect();
        let bad = findings.iter().filter(|f| f.bad).count();
        zones.push(ZoneView {
            exists: z.is_dir(),
            scanned: r.is_some(),
            files: r.as_ref().map_or(0, |r| r.files),
            skipped: r.as_ref().map_or(0, |r| r.skipped.len()),
            bad,
            suspicious: findings.iter().filter(|f| f.level == 1).count(),
            busy: busy.contains(&key(&z)),
            findings,
            path: z.to_string_lossy().into(),
        });
    }
    let running = core.running.lock().unwrap().iter().map(|r| RunView { id: r.id, path: r.path.clone(), net: r.net, private: r.private }).collect();
    let watching = core.watcher.lock().unwrap().is_some();
    Ok(View { zones, quarantine: quarantine::list()?, running, watching })
}

/// None when Windows could not tell us.
#[tauri::command(async)]
pub fn defender() -> Option<bool> {
    let o = Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", "(Get-MpComputerStatus).RealTimeProtectionEnabled"]).creation_flags(NO_WINDOW).output().ok()?;
    match String::from_utf8_lossy(&o.stdout).trim() {
        "True" => Some(true),
        "False" => Some(false),
        _ => None,
    }
}
/// Threats the user told Defender to allow: scans stay silent about them everywhere.
#[tauri::command(async)]
pub fn allowed_threats() -> Vec<String> {
    let s = "$p=Get-MpPreference; $n=@{}; Get-MpThreat -EA SilentlyContinue | ForEach-Object { $n[[string]$_.ThreatID]=$_.ThreatName }; for($i=0;$i -lt @($p.ThreatIDDefaultAction_Ids).Count;$i++){ if(@($p.ThreatIDDefaultAction_Actions)[$i] -in 6,9){ $k=[string]@($p.ThreatIDDefaultAction_Ids)[$i]; if($n[$k]){$n[$k]}else{$k} } }";
    match Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", s]).creation_flags(NO_WINDOW).output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).lines().map(|l| safe(l.trim())).filter(|l| !l.is_empty()).collect(),
        Err(_) => vec![],
    }
}
/// Opens Explorer with the file selected. The file itself is never opened.
#[tauri::command(async)]
pub fn reveal(path: String) -> Res<()> {
    let p = canon(Path::new(&path)).map_err(ar)?;
    let explorer = PathBuf::from(std::env::var_os("SystemRoot").ok_or("SystemRoot")?).join("explorer.exe");
    Command::new(explorer).raw_arg(format!("/select,\"{}\"", p.display())).spawn().map_err(|e| e.to_string())?;
    Ok(())
}
#[tauri::command(async)]
pub fn open_security() {
    let _ = Command::new("explorer.exe").arg("windowsdefender://threat").spawn();
}

// ---------- zones ----------
#[tauri::command(async)]
pub fn zone_add(app: AppHandle) -> Res<Option<String>> {
    let Some(p) = app.dialog().file().blocking_pick_folder() else { return Ok(None) };
    let p = p.into_path().map_err(|e| e.to_string())?;
    let z = zone::add(&p).map_err(ar)?;
    log(&app, "info", "أُضيف مجلد محمي", &z);
    rewatch(&app);
    Ok(Some(z.to_string_lossy().into()))
}
#[tauri::command(async)]
pub fn zone_remove(app: AppHandle, path: String) -> Res<()> {
    zone::remove(Path::new(&path)).map_err(ar)?;
    log(&app, "info", "أُزيل مجلد من الحماية", Path::new(&path));
    rewatch(&app);
    Ok(())
}
#[tauri::command(async)]
pub fn zone_scan(app: AppHandle, path: String) -> Res<()> {
    let p = canon(Path::new(&path)).map_err(ar)?;
    scan_and_log(&app, &p, true).map_err(ar)
}
/// Used by the button and by the watcher.
pub fn scan_and_log(app: &AppHandle, p: &Path, whole: bool) -> Res<()> {
    let core = app.state::<Core>();
    let z = zone::containing(p)?;
    {
        let mut b = core.busy.lock().unwrap();
        if whole && b.contains(&key(&z)) {
            return Ok(());
        }
        b.push(key(&z));
    }
    let _ = app.emit("changed", ());
    let aq = settings().auto_quarantine;
    let r = if whole { ops::scan_zone(&z, aq) } else { ops::scan_new(p, aq) };
    {
        let mut b = core.busy.lock().unwrap();
        if let Some(i) = b.iter().position(|x| *x == key(&z)) {
            b.remove(i);
        }
    }
    match r {
        Ok((r, moved)) => {
            for m in &moved {
                match &m.result {
                    Ok(_) => log(app, "bad", "ملف خبيث نُقل إلى الحجر", &m.path),
                    Err(e) if e.contains("os error 225") => log(app, "bad", "ملف خبيث منعه Defender، راجعه في أمان Windows", &m.path),
                    Err(e) => log(app, "bad", &format!("ملف خبيث ولم يُحجر: {}", safe(e)), &m.path),
                }
            }
            for f in &r.findings {
                if f.verdict == Verdict::Malicious && !moved.iter().any(|m| m.path == f.path) {
                    log(app, "bad", "ملف خبيث في المجلد، وتشغيله ممنوع", &f.path);
                }
            }
            let s = r.findings.iter().filter(|f| f.verdict == Verdict::Suspicious).count();
            log(app, if s > 0 && !whole { "warn" } else { "info" }, &format!("انتهى الفحص: {} ملف، {s} مشبوه", r.files), p);
            Ok(())
        }
        Err(e) => {
            log(app, "warn", "فشل الفحص، والملفات غير مؤكدة", p);
            Err(e)
        }
    }
}

// ---------- programs ----------
#[derive(Serialize)]
pub struct Program {
    path: String,
    name: String,
    zone: String,
    net: bool,
    write: bool,
    strict: bool,
    screen: bool,
    bad: bool,
    reasons: Vec<String>,
    added: bool,
}

#[tauri::command(async)]
pub fn programs() -> Res<Vec<Program>> {
    let (perms, mut out) = (perms()?, vec![]);
    for z in zone::list()? {
        let r = ops::report(&z)?;
        let mut stack = vec![z.clone()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
                if is_reparse(&m) {
                    continue;
                }
                if m.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")) && out.len() < 500 {
                    let f = r.as_ref().and_then(|r| r.findings.iter().find(|f| same(&f.path, &p)));
                    let q = perms.get(&key(&p)).cloned().unwrap_or_default();
                    out.push(Program {
                        name: safe(&p.file_name().unwrap_or_default().to_string_lossy()),
                        path: p.to_string_lossy().into(),
                        zone: z.to_string_lossy().into(),
                        net: q.net,
                        write: q.write,
                        strict: q.strict,
                        screen: q.screen.unwrap_or(f.is_some()),
                        bad: f.is_some_and(|f| f.verdict == Verdict::Malicious),
                        reasons: f.map(|f| f.reasons.clone()).unwrap_or_default(),
                        added: false,
                    });
                }
            }
        }
    }
    // Flagged programs from the system scan, and programs the user added by hand.
    let sys = crate::system::load();
    let flagged = sys.items.iter().filter(|i| i.path.to_lowercase().ends_with(".exe")).map(|i| (i.path.clone(), i.bad, i.reasons.clone(), false));
    let added = added().into_iter().map(|p| (p, false, vec![], true));
    for (path, bad, reasons, added) in flagged.chain(added) {
        let p = PathBuf::from(&path);
        if !p.is_file() || out.iter().any(|x| same(Path::new(&x.path), &p)) {
            continue;
        }
        let q = perms.get(&key(&p)).cloned().unwrap_or_default();
        out.push(Program {
            name: safe(&p.file_name().unwrap_or_default().to_string_lossy()),
            zone: p.parent().map(|d| d.to_string_lossy().to_string()).unwrap_or_default(),
            path,
            net: q.net,
            write: q.write,
            strict: q.strict,
            screen: q.screen.unwrap_or(!reasons.is_empty()),
            bad,
            reasons,
            added,
        });
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(out)
}
fn added() -> Vec<String> {
    crate::appdir().and_then(|d| load_json(&d.join("programs.json"))).unwrap_or_default()
}
#[tauri::command(async)]
pub fn prog_add(app: AppHandle) -> Res<bool> {
    let Some(p) = app.dialog().file().add_filter("برنامج", &["exe"]).blocking_pick_file() else { return Ok(false) };
    let p = p.into_path().map_err(|e| e.to_string())?.to_string_lossy().to_string();
    let _l = lock();
    let mut l = added();
    if !l.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
        l.push(p);
    }
    save_json(&crate::appdir()?.join("programs.json"), &l)?;
    Ok(true)
}
#[tauri::command(async)]
pub fn prog_remove(path: String) -> Res<()> {
    let _l = lock();
    let mut l = added();
    l.retain(|x| !x.eq_ignore_ascii_case(&path));
    save_json(&crate::appdir()?.join("programs.json"), &l)
}
#[tauri::command(async)]
pub fn set_perm(app: AppHandle, path: String, net: bool, write: bool, strict: bool, screen: bool) -> Res<()> {
    let p = canon(Path::new(&path)).map_err(ar)?;
    let sha = sha256(&p)?;
    {
        let _l = lock();
        let mut all = perms()?;
        all.insert(key(&p), Perm { sha256: sha, net, write, strict, screen: Some(screen) });
        save_json(&state()?.join("permissions.json"), &all)?;
    }
    log(&app, "info", &format!("تغيّرت الصلاحيات: الإنترنت {}، الكتابة {}", if net { "مسموح" } else { "ممنوع" }, if write { "مسموحة" } else { "ممنوعة" }), &p);
    Ok(())
}
/// Programs in old protected folders keep their folder check; anything else is scanned on its own.
fn check(path: &str) -> Res<PathBuf> {
    let p = canon(Path::new(path))?;
    if zone::containing(&p).is_ok() {
        return ops::check_launch(&p);
    }
    if !p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")) {
        return Err("only programs (.exe) can run isolated".into());
    }
    if hisn::scan::scan(&p)?.findings.iter().any(|f| f.verdict == Verdict::Malicious) {
        return Err("refused: malicious program".into());
    }
    Ok(p)
}
/// Returns true when saved permissions were dropped because the file changed.
#[tauri::command(async)]
pub fn launch(app: AppHandle, core: State<Core>, path: String) -> Res<bool> {
    let exe = check(&path).map_err(|e| {
        let e = ar(e);
        log(&app, "warn", &e, Path::new(&path));
        e
    })?;
    let saved = perms()?.get(&key(&exe)).cloned().unwrap_or_default();
    let changed = !saved.sha256.is_empty() && saved.sha256 != sha256(&exe)?;
    if changed {
        let _l = lock();
        let mut all = perms()?;
        all.remove(&key(&exe));
        save_json(&state()?.join("permissions.json"), &all)?;
    }
    let q = if changed { Perm::default() } else { saved };
    // Anything with a warning gets its own screen unless the user chose otherwise.
    let flagged = crate::system::flagged(&exe) || zone::containing(&exe).ok().and_then(|z| ops::report(&z).ok().flatten()).is_some_and(|r| r.findings.iter().any(|f| same(&f.path, &exe)));
    let private = q.screen.unwrap_or(flagged);
    if private {
        if let Some(n) = screen::anti_cheat() {
            return Err(ar(format!("anti-cheat is running: {n}")));
        }
        start_guard(&core)?;
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let id = core.next.fetch_add(1, Ordering::Relaxed);
    core.running.lock().unwrap().push(Running { id, path: safe(&exe.to_string_lossy()), net: q.net, cancel: cancel.clone(), screen: None, private });
    log(&app, "info", if q.net { "تشغيل معزول مع الإنترنت" } else { "تشغيل معزول بلا إنترنت" }, &exe);
    let a = app.clone();
    std::thread::spawn(move || {
        let b = a.clone();
        let on_desktop: container::OnDesktop = Arc::new(move |d| {
            let s = screen::host(d)?;
            match b.state::<Core>().running.lock().unwrap().iter_mut().find(|r| r.id == id) {
                Some(r) => r.screen = Some(s),
                None => return Err("stopped by user".into()),
            }
            let _ = b.emit("changed", ());
            Ok(())
        });
        let o = container::Opts { private_desktop: private, on_desktop: Some(on_desktop), net: q.net, write: q.write, lpac: q.strict, cancel: Some(cancel), ..Default::default() };
        let r = container::run(&exe, &[], &o);
        // Dropping the screen brings the user back; not while holding the list.
        let done = {
            let core = a.state::<Core>();
            let mut l = core.running.lock().unwrap();
            l.iter().position(|x| x.id == id).map(|i| l.remove(i))
        };
        drop(done);
        match r {
            Ok(0) => log(&a, "info", "انتهى البرنامج المعزول", &exe),
            Ok(c) => log(&a, "info", &format!("انتهى البرنامج برمز 0x{c:X}، وقد لا يكون متوافقاً مع العزل"), &exe),
            Err(e) if e.contains("stopped by user") => log(&a, "info", "أُوقف البرنامج وكل عملياته", &exe),
            Err(e) => log(&a, "warn", &ar(e), &exe),
        }
    });
    Ok(changed)
}
#[tauri::command]
pub fn stop(core: State<Core>, id: u32) {
    if let Some(r) = core.running.lock().unwrap().iter().find(|r| r.id == id) {
        r.cancel.store(true, Ordering::Relaxed);
    }
}
#[tauri::command(async)]
pub fn enter_screen(core: State<Core>, id: u32) -> Res<()> {
    let l = core.running.lock().unwrap();
    let s = l.iter().find(|r| r.id == id).and_then(|r| r.screen.as_ref()).ok_or("الشاشة لم تجهز بعد.")?;
    s.enter().map_err(ar)
}
/// A helper that outlives a crash and returns the user to their desktop.
fn start_guard(core: &Core) -> Res<()> {
    if core.guard.load(Ordering::Relaxed) {
        return Ok(());
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    Command::new(me).args(["--guard", &std::process::id().to_string()]).creation_flags(NO_WINDOW).spawn().map_err(|e| e.to_string())?;
    core.guard.store(true, Ordering::Relaxed);
    Ok(())
}

// ---------- quarantine ----------
#[tauri::command(async)]
pub fn q_restore(app: AppHandle, id: String) -> Res<()> {
    let p = ops::restore(&id).map_err(ar)?;
    log(&app, "info", "استُرجع ملف من الحجر، ويبقى تشغيله ممنوعاً", &p);
    Ok(())
}
#[tauri::command(async)]
pub fn q_delete(app: AppHandle, id: String) -> Res<()> {
    let i = quarantine::list()?.into_iter().find(|x| x.id == id).ok_or("غير موجود")?;
    quarantine::delete(&id).map_err(ar)?;
    log(&app, "info", "حُذف ملف نهائياً من الحجر", &i.original);
    Ok(())
}
#[tauri::command(async)]
pub fn q_add(app: AppHandle, path: String) -> Res<()> {
    let i = quarantine::add(Path::new(&path), "بطلب المستخدم").map_err(ar)?;
    log(&app, "info", "نُقل ملف إلى الحجر بطلبك", &i.original);
    Ok(())
}
#[tauri::command(async)]
pub fn containers_clean(app: AppHandle, core: State<Core>) -> Res<usize> {
    if core.containers_running() {
        return Err("أوقف البرامج المعزولة أولاً.".into());
    }
    let n = container::clean(None).map_err(ar)?;
    log(&app, "info", &format!("حُذفت {n} حاوية مع بياناتها"), Path::new(""));
    Ok(n)
}

pub fn rewatch(app: &AppHandle) {
    let core = app.state::<Core>();
    let on = settings().watch;
    let roots = crate::system::watch_roots();
    let mut w = core.watcher.lock().unwrap();
    *w = None;
    if on && !roots.is_empty() {
        match watch::start(app.clone(), &roots) {
            Ok(x) => *w = Some(x),
            Err(e) => {
                drop(w);
                log(app, "warn", &format!("تعذّرت مراقبة مجلد: {}", safe(&e)), Path::new(""));
            }
        }
    }
}
