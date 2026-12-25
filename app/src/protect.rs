//! Isolation and quarantine: programs run inside an AppContainer with an optional private
//! screen, and an encrypted quarantine. Scanning and watching live in `system.rs`.
use crate::{log_at as log, safe, settings, watch};
use hisn::{container, ops, quarantine, scan::Verdict, screen::{self, Screen}, util::*};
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
    strict: Option<bool>,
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
        ("broad folder", "هذا البرنامج موجود في مجلد واسع (مثل التنزيلات أو سطح المكتب أو جذر القرص). انقله إلى مجلد فارغ مستقل أولاً لحماية بقية ملفاتك."),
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
struct RunView {
    id: u32,
    path: String,
    net: bool,
    private: bool,
}
#[derive(Serialize, Default)]
pub struct View {
    quarantine: Vec<quarantine::Item>,
    running: Vec<RunView>,
    watching: bool,
}

pub fn view(app: &AppHandle) -> Res<View> {
    let core = app.state::<Core>();
    let running = core.running.lock().unwrap().iter().map(|r| RunView { id: r.id, path: r.path.clone(), net: r.net, private: r.private }).collect();
    let watching = core.watcher.lock().unwrap().is_some();
    Ok(View { quarantine: quarantine::list()?, running, watching })
}

#[derive(Serialize, Default)]
pub struct DefenderState {
    /// None when Windows could not tell us.
    rtp: Option<bool>,
    /// Days since the threat definitions were updated.
    age: Option<u32>,
    tamper: Option<bool>,
}
#[tauri::command(async)]
pub fn defender() -> DefenderState {
    let s = "$s=Get-MpComputerStatus; \"$($s.RealTimeProtectionEnabled)|$($s.AntivirusSignatureAge)|$($s.IsTamperProtected)\"";
    let Ok(o) = Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", s]).creation_flags(NO_WINDOW).output() else { return DefenderState::default() };
    let t = String::from_utf8_lossy(&o.stdout).trim().to_string();
    let f: Vec<&str> = t.split('|').collect();
    let b = |x: Option<&&str>| match x.map(|v| v.trim()) {
        Some("True") => Some(true),
        Some("False") => Some(false),
        _ => None,
    };
    DefenderState { rtp: b(f.first()), age: f.get(1).and_then(|v| v.trim().parse().ok()), tamper: b(f.get(2)) }
}
/// Fresh threat definitions from Microsoft.
#[tauri::command(async)]
pub fn defender_update(app: AppHandle) -> Res<()> {
    let exe = PathBuf::from(std::env::var_os("ProgramFiles").ok_or("ProgramFiles")?).join(r"Windows Defender\MpCmdRun.exe");
    let o = Command::new(exe).arg("-SignatureUpdate").creation_flags(NO_WINDOW).output().map_err(|e| e.to_string())?;
    if o.status.success() {
        log(&app, "info", "حُدّثت تعريفات Defender", Path::new(""));
        Ok(())
    } else {
        let _ = Command::new("explorer.exe").arg("windowsdefender://threat").spawn();
        Err("تعذّر التحديث من هنا. فتحنا «أمان Windows»: اضغط «التحقق من التحديثات».".into())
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

// ---------- programs ----------
#[derive(Serialize)]
pub struct Program {
    path: String,
    name: String,
    net: bool,
    write: bool,
    strict: bool,
    screen: bool,
    bad: bool,
    reasons: Vec<String>,
    added: bool,
    locked: bool,
}

/// Flagged programs from the system scan, then programs the user added by hand.
#[tauri::command(async)]
pub fn programs() -> Res<Vec<Program>> {
    let (perms, mut out) = (perms()?, Vec::<Program>::new());
    let sys = crate::system::load();
    let mut flagged: Vec<(String, bool, Vec<String>, bool)> = sys.items.iter().filter(|i| i.path.to_lowercase().ends_with(".exe")).map(|i| (i.path.clone(), i.bad, i.reasons.clone(), false)).collect();
    // A suspicious library only runs inside a program: the programs next to it are what to isolate.
    for i in sys.items.iter().filter(|i| i.kind.is_empty() && i.path.to_lowercase().ends_with(".dll")) {
        let Some(dir) = Path::new(&i.path).parent() else { continue };
        let lib = Path::new(&i.path).file_name().unwrap_or_default().to_string_lossy().to_string();
        let exes = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|x| x.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) && !x.file_name().unwrap_or_default().to_string_lossy().to_lowercase().contains("unins")).take(3);
        for x in exes {
            flagged.push((x.to_string_lossy().into(), i.bad, vec![format!("loads {lib}")], false));
        }
    }
    let flagged = flagged.into_iter();
    let added = added().into_iter().map(|p| (p, false, vec![], true));
    let locked = crate::system::locked().into_iter().map(|p| (p.to_string_lossy().to_string(), false, vec!["locked".to_string()], false));
    for (path, bad, reasons, added) in locked.chain(flagged).chain(added) {
        let p = PathBuf::from(&path);
        if !p.is_file() || out.iter().any(|x| same(Path::new(&x.path), &p)) {
            continue;
        }
        let q = perms.get(&key(&p)).cloned().unwrap_or_default();
        out.push(Program {
            name: safe(p.file_name().unwrap_or_default().to_string_lossy().trim_end_matches(crate::system::LOCK)),
            locked: path.ends_with(crate::system::LOCK),
            path,
            net: q.net,
            write: q.write,
            strict: q.strict.unwrap_or(true),
            screen: q.screen.unwrap_or(true),
            bad,
            reasons,
            added,
        });
    }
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
    save_json(&crate::appdir()?.join("programs.json"), &l)?;
    if let Ok(exe) = canon(Path::new(&path)) {
        let _ = container::clean(Some(&container::profile_name(&exe)));
    }
    Ok(())
}
#[tauri::command(async)]
pub fn zones() -> Res<Vec<String>> {
    Ok(hisn::zone::list()?.into_iter().map(|p| p.to_string_lossy().to_string()).collect())
}
#[tauri::command(async)]
pub fn zone_add(app: AppHandle) -> Res<bool> {
    let Some(p) = app.dialog().file().blocking_pick_folder() else { return Ok(false) };
    let p = p.into_path().map_err(|e| e.to_string())?;
    hisn::zone::validate_container_dir(&p).map_err(ar)?;
    let z = hisn::zone::add(&p).map_err(ar)?;
    let n = crate::system::lock_zone_exes(&app, &z);
    rewatch(&app);
    log(&app, "info", &format!("تم عزل المجلد وقفل {n} برنامج بداخله"), &z);
    let _ = app.emit("changed", ());
    Ok(true)
}
#[tauri::command(async)]
pub fn zone_remove(app: AppHandle, path: String) -> Res<()> {
    let p = PathBuf::from(&path);
    hisn::zone::remove(&p).map_err(ar)?;
    let n = crate::system::unlock_zone_exes(&p);
    rewatch(&app);
    log(&app, "info", &format!("أُزيل العزل عن المجلد وفُك قفل {n} برنامج"), &p);
    let _ = app.emit("changed", ());
    Ok(())
}
#[tauri::command(async)]
pub fn set_perm(app: AppHandle, path: String, net: bool, write: bool, strict: bool, screen: bool) -> Res<()> {
    let p = canon(Path::new(&path)).map_err(ar)?;
    let sha = sha256(&p)?;
    {
        let _l = lock();
        let mut all = perms()?;
        all.insert(key(&p), Perm { sha256: sha, net, write, strict: Some(strict), screen: Some(screen) });
        save_json(&state()?.join("permissions.json"), &all)?;
    }
    log(&app, "info", &format!("تغيّرت الصلاحيات: الإنترنت {}، الكتابة {}", if net { "مسموح" } else { "ممنوع" }, if write { "مسموحة" } else { "ممنوعة" }), &p);
    Ok(())
}
/// Every launch passes through here: only programs, and never one Defender calls malicious.
fn check(path: &str) -> Res<PathBuf> {
    let p = canon(Path::new(path))?;
    let l = p.to_string_lossy().to_lowercase();
    if !l.ends_with(".exe") && !l.ends_with(&format!(".exe{}", crate::system::LOCK)) {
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
    // Private screen and LPAC are enabled by default for all isolated launches unless the user opts out.
    let private = q.screen.unwrap_or(true);
    let strict = q.strict.unwrap_or(true);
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
        let o = container::Opts { private_desktop: private, on_desktop: Some(on_desktop), net: q.net, write: q.write, lpac: strict, cancel: Some(cancel), ..Default::default() };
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
    log(&app, "info", "استُرجع ملف من الحجر، ولن يُحجر تلقائياً مرة أخرى", &p);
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
