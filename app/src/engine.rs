//! Game sessions: notices a game, eases everything around it, and puts it all back afterwards.
use crate::{list, log, notify, settings, tray_state, GameList, Settings};
use hush::{
    games::{self, Library},
    guard::{self, Intent},
    journal::{self, Journal},
    power,
    procs::{self, Proc},
    perf::{self, Limit, Sample, Sampler},
    throttle, tweaks,
    util::*,
    window,
};
use serde::Serialize;
use std::{
    collections::HashSet,
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager};

#[derive(Clone, Serialize)]
pub struct Running {
    pub pid: u32,
    pub name: String,
    pub exe: String,
}

#[derive(Default)]
pub struct St {
    pub manual: bool,
    pub games: Vec<Running>,
    pub j: Journal,
    grace: Option<Instant>,
    /// Games the user stopped the boost for; ignored until they exit.
    snoozed: Vec<u32>,
    failed: HashSet<u32>,
    fullscreen: Option<(u32, u32)>,
    /// A game started from Hush: boosted before it even appears.
    pub launched: Option<Launched>,
}

pub struct Launched {
    pub name: String,
    /// Game folder (lower case, trailing backslash) or exe path.
    pub key: String,
    at: Instant,
    pub seen: bool,
}

#[derive(Default)]
pub struct Engine {
    pub st: Mutex<St>,
    pub lib: Mutex<Library>,
    lib_at: Mutex<Option<Instant>>,
    pub scanning: std::sync::atomic::AtomicBool,
    pub perf: Mutex<Perf>,
}

/// Live measurements during a game, and totals for the summary at the end.
#[derive(Default)]
pub struct Perf {
    pub view: Option<PerfView>,
    window: Vec<Sample>,
    counts: std::collections::HashMap<Limit, u32>,
    gpu: f64,
    core: f64,
    n: u32,
}
#[derive(Serialize, Clone)]
pub struct PerfView {
    pub limit: Limit,
    #[serde(flatten)]
    pub s: Sample,
}

fn limit_name(l: Limit) -> &'static str {
    match l {
        Limit::Gpu => "كرت الشاشة",
        Limit::Cpu => "المعالج",
        Limit::Throttle => "حرارة المعالج أو حد الطاقة",
        Limit::Vram => "ذاكرة كرت الشاشة",
        Limit::Ram => "ذاكرة الجهاز",
        Limit::Headroom => "لا شيء، والكرت فيه مجال لجودة أعلى",
        Limit::None | Limit::Idle => "لا شيء، توازن جيد",
    }
}

/// One line for the activity log, then the totals start over.
fn perf_summary(app: &AppHandle) -> Option<String> {
    let p = std::mem::take(&mut *engine(app).perf.lock().unwrap());
    if p.n < 5 {
        return None;
    }
    let top = p.counts.iter().filter(|(l, _)| **l != Limit::Idle).max_by_key(|(_, c)| **c).map(|(l, _)| *l)?;
    Some(format!("خلال اللعب: كرت الشاشة {:.0}% وأنشط نواة {:.0}% في المتوسط. أكثر ما حدّ الأداء: {}.", p.gpu / p.n as f64, p.core / p.n as f64, limit_name(top)))
}

/// How long a launcher may take (updates, sign-in) before the game itself shows up.
const LAUNCH_WAIT: Duration = Duration::from_secs(300);

/// Seconds to wait after the last game closes, in case it restarts or hands over to another exe.
const GRACE: Duration = Duration::from_secs(15);

/// Apps that often go full screen but are not games.
const NOT_GAMES: &[&str] = &[
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "arc.exe", "vlc.exe", "mpc-hc64.exe", "mpc-hc.exe", "mpc-be64.exe",
    "potplayermini64.exe", "potplayer64.exe", "mpv.exe", "wmplayer.exe", "microsoft.media.player.exe", "applicationframehost.exe", "powerpnt.exe",
    "code.exe", "windowsterminal.exe", "mstsc.exe", "msrdc.exe", "vmconnect.exe", "vmware.exe", "virtualboxvm.exe", "spotify.exe", "zoom.exe",
    "ms-teams.exe", "acrobat.exe", "acrord32.exe", "photos.exe", "microsoft.photos.exe", "video.ui.exe", "netflix.exe", "kodi.exe", "plex.exe",
    "parsecd.exe", "moonlight.exe", "sunshine.exe", "obs64.exe", "davinci resolve.exe", "resolve.exe", "premiere pro.exe", "afterfx.exe", "blender.exe",
];

pub fn engine(app: &AppHandle) -> tauri::State<'_, Engine> {
    app.state::<Engine>()
}

/// Looks for games in the background, at most every ten minutes unless forced.
pub fn library(app: &AppHandle, force: bool) {
    use std::sync::atomic::Ordering;
    let e = engine(app);
    let mut at = e.lib_at.lock().unwrap();
    if !(force || at.is_none_or(|t| t.elapsed() > Duration::from_secs(600))) || e.scanning.swap(true, Ordering::SeqCst) {
        return;
    }
    *at = Some(Instant::now());
    drop(at);
    let a = app.clone();
    let _ = a.emit("changed", ());
    std::thread::spawn(move || {
        let l = games::discover();
        let e = engine(&a);
        *e.lib.lock().unwrap() = l;
        e.scanning.store(false, Ordering::SeqCst);
        let _ = a.emit("changed", ());
    });
}

/// Starts a game and turns game mode on right away.
pub fn play(app: &AppHandle, name: &str, key: &str, l: &games::Launch) -> Res<()> {
    if l.file.to_lowercase().ends_with(".exe") {
        let p = Path::new(&l.file);
        if crate::sigdb::known(p) {
            return Err("مرفوض: هذا الملف يطابق بصمة فيروس معروف.".into());
        }
        if crate::system::flagged(p) {
            return Err("هذا الملف مصنّف مشبوهاً. شغّله معزولاً من صفحة البرامج بدلاً من تشغيله مباشرة.".into());
        }
    }
    games::start(l)?;
    let e = engine(app);
    let mut st = e.st.lock().unwrap();
    st.launched = Some(Launched { name: name.into(), key: key.into(), at: Instant::now(), seen: false });
    st.snoozed.clear();
    drop(st);
    tick(app);
    Ok(())
}

/// Folders Hush must never touch: every game folder, plus custom games' folders.
pub fn game_dirs(lib: &Library, gl: &GameList) -> Vec<String> {
    let mut d = lib.dirs();
    for c in &gl.custom {
        if let Some(p) = Path::new(&c.path).parent() {
            d.push(dir_key(p));
        }
    }
    d
}

pub fn detect(procs: &[Proc], lib: &Library, gl: &GameList) -> Vec<Running> {
    let mut out = vec![];
    for p in procs {
        let Some(path) = &p.path else { continue };
        let key = path_key(path);
        if gl.excluded.iter().any(|x| key == *x || (x.ends_with('\\') && key.starts_with(x.as_str()))) {
            continue;
        }
        let name = if let Some(c) = gl.custom.iter().find(|c| path_key(Path::new(&c.path)) == key) {
            c.name.clone()
        } else if let Some(g) = lib.find(path).filter(|_| !games::is_helper(&p.lname())) {
            g.name
        } else {
            continue;
        };
        out.push(Running { pid: p.pid, name, exe: path.to_string_lossy().into() });
    }
    out
}

fn ease(st: &mut St, procs: &[Proc], s: &Settings, dirs: &[String]) -> usize {
    if !s.throttle {
        return 0;
    }
    let allowed = |n: &str| throttle::category_of(n).is_some_and(|c| s.cats.iter().any(|x| x == c)) || s.extra.iter().any(|x| x == n);
    let mut fresh = vec![];
    for p in procs {
        if st.failed.contains(&p.pid) || st.j.throttled.iter().any(|e| e.pid == p.pid) || !allowed(&p.lname()) {
            continue;
        }
        let r = guard::open(p, Intent::Throttle, &allowed, dirs).and_then(|h| {
            let path = p.path.as_ref().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
            throttle::prepare(&h, &p.name, &path, p.pid).map(|e| (h, e))
        });
        match r {
            Ok(x) => fresh.push(x),
            Err(_) => {
                st.failed.insert(p.pid);
            }
        }
    }
    if fresh.is_empty() {
        return 0;
    }
    // On disk before anything changes.
    st.j.throttled.extend(fresh.iter().map(|(_, e)| e.clone()));
    let _ = journal::save(&st.j);
    let mut n = 0;
    for (h, e) in &fresh {
        if throttle::apply(h, e).is_ok() {
            n += 1;
        } else {
            st.j.throttled.retain(|x| !(x.pid == e.pid && x.created == e.created));
            st.failed.insert(e.pid);
        }
    }
    if n != fresh.len() {
        let _ = journal::save(&st.j);
    }
    n
}

/// Puts back everything in a journal. Returns how many apps were restored.
fn undo(j: &Journal) -> usize {
    let procs = procs::snapshot();
    let mut n = 0;
    for e in j.throttled.iter().rev() {
        if let Some(p) = procs.iter().find(|p| p.pid == e.pid && p.name == e.name) {
            if let Ok(h) = guard::open(p, Intent::Restore { created: e.created }, &|_| false, &[]) {
                throttle::revert(&h, e);
                n += 1;
            }
        }
    }
    if let Some(pw) = &j.power {
        let _ = power::restore(pw);
    }
    n
}

fn label(st: &St) -> String {
    let mut names: Vec<&str> = st.games.iter().map(|g| g.name.as_str()).collect();
    names.dedup();
    if names.is_empty() {
        match &st.launched {
            Some(l) => l.name.clone(),
            None => "تفعيل يدوي".into(),
        }
    } else {
        names.join("، ")
    }
}

fn start(app: &AppHandle, st: &mut St, procs: &[Proc], s: &Settings, dirs: &[String]) {
    st.j = Journal { active: true, started: now(), ..Default::default() };
    st.failed.clear();
    st.grace = None;
    if let Err(e) = journal::save(&st.j) {
        log(app, "warn", &format!("تعذّر حفظ سجل الاسترجاع، فلم نفعّل وضع اللعب: {e}"));
        st.j = Journal::default();
        return;
    }
    let (ac, _) = power::ac();
    let mut powered = false;
    if s.power && (ac || s.battery) {
        match power::boost() {
            Ok(Some(saved)) => {
                st.j.power = Some(saved);
                let _ = journal::save(&st.j);
                powered = true;
            }
            Ok(None) => {}
            Err(e) => log(app, "warn", &format!("لم نغيّر وضع الطاقة: {e}")),
        }
    }
    let n = ease(st, procs, s, dirs);
    for g in &st.games {
        if let Ok(true) = tweaks::gpu_for(Path::new(&g.exe)) {
            log(app, "info", &format!("اخترنا كرت الشاشة الأقوى لـ {}", g.name));
        }
    }
    let what = match (powered, n) {
        (true, 0) => "رفعنا وضع الطاقة.".to_string(),
        (true, n) => format!("رفعنا وضع الطاقة وخففنا {n} عملية في الخلفية."),
        (false, 0) => "لا يوجد ما يحتاج تخفيفاً الآن.".to_string(),
        (false, n) => format!("خففنا {n} عملية في الخلفية."),
    };
    let l = label(st);
    log(app, "ok", &format!("بدأ وضع اللعب: {l}. {what}"));
    notify(app, &format!("وضع اللعب يعمل · {l}"), &what);
}

fn stop(app: &AppHandle, st: &mut St, why: &str) {
    let mins = now().saturating_sub(st.j.started) / 60;
    let l = label(st);
    let n = undo(&st.j);
    let _ = journal::clear();
    st.j = Journal::default();
    st.manual = false;
    st.grace = None;
    st.failed.clear();
    log(app, "info", &format!("{why}: {l}. المدة {mins} دقيقة، وأعدنا {n} عملية ووضع الطاقة كما كانت."));
    if let Some(s) = perf_summary(app) {
        log(app, "info", &s);
    }
}

/// After a crash or a shutdown in the middle of a session.
pub fn recover(app: &AppHandle) {
    let j = journal::load();
    if j.active || !j.throttled.is_empty() || j.power.is_some() {
        let n = undo(&j);
        let _ = journal::clear();
        log(app, "warn", &format!("أُغلق Hush أثناء جلسة لعب، فأعدنا الإعدادات كما كانت ({n} عملية ووضع الطاقة)."));
    }
}

pub fn set_manual(app: &AppHandle, on: bool) {
    let e = engine(app);
    let mut st = e.st.lock().unwrap();
    if on {
        st.manual = true;
        st.snoozed.clear();
        drop(st);
        tick(app);
    } else if st.j.active {
        st.snoozed = st.games.iter().map(|g| g.pid).collect();
        st.launched = None;
        stop(app, &mut st, "أوقفت وضع اللعب");
        st.games.clear();
        drop(st);
        changed(app);
    }
}

/// Called on quit: never leave Windows boosted.
pub fn shutdown(app: &AppHandle) {
    let e = engine(app);
    let mut st = e.st.lock().unwrap();
    if st.j.active {
        stop(app, &mut st, "أُغلق Hush، فأنهينا وضع اللعب");
    }
}

fn changed(app: &AppHandle) {
    let (active, l) = {
        let e = engine(app);
        let st = e.st.lock().unwrap();
        (st.j.active, label(&st))
    };
    tray_state(app, active, &l);
    let _ = app.emit("changed", ());
}

pub fn tick(app: &AppHandle) {
    library(app, false);
    let s = settings();
    let gl = list();
    let procs = procs::snapshot();
    let e = engine(app);
    let (found, dirs) = {
        let lib = e.lib.lock().unwrap();
        (detect(&procs, &lib, &gl), game_dirs(&lib, &gl))
    };
    let mut st = e.st.lock().unwrap();
    st.snoozed.retain(|pid| procs.iter().any(|p| p.pid == *pid));
    let mut found: Vec<Running> = found.into_iter().filter(|g| !st.snoozed.contains(&g.pid)).collect();
    // A game started from Hush counts as running once anything from its folder runs.
    let mut launched_live = false;
    if let Some(l) = &st.launched {
        for p in &procs {
            let Some(path) = &p.path else { continue };
            let k = path_key(path);
            if (k == l.key || (l.key.ends_with('\\') && k.starts_with(&l.key))) && !games::is_helper(&p.lname()) && !found.iter().any(|g| g.pid == p.pid) {
                found.push(Running { pid: p.pid, name: l.name.clone(), exe: path.to_string_lossy().into() });
            }
        }
        launched_live = found.iter().any(|g| {
            let k = path_key(Path::new(&g.exe));
            k == l.key || (l.key.ends_with('\\') && k.starts_with(&l.key))
        });
    }
    if let Some(l) = st.launched.as_mut() {
        if launched_live {
            l.seen = true;
        } else if l.seen || l.at.elapsed() > LAUNCH_WAIT {
            st.launched = None;
        }
    }
    let before = (st.j.active, st.games.iter().map(|g| g.pid).collect::<Vec<_>>(), st.j.throttled.len());
    let want = st.manual || st.launched.is_some() || (s.auto && !found.is_empty());
    if want {
        st.grace = None;
        st.games = found.clone();
        if !st.j.active {
            start(app, &mut st, &procs, &s, &dirs);
        } else {
            // Background apps that started during the game.
            let alive: HashSet<u32> = procs.iter().map(|p| p.pid).collect();
            let n = st.j.throttled.len();
            st.j.throttled.retain(|x| alive.contains(&x.pid));
            st.failed.retain(|p| alive.contains(p));
            if st.j.throttled.len() != n {
                let _ = journal::save(&st.j);
            }
            ease(&mut st, &procs, &s, &dirs);
            // Unplugged during the game.
            if st.j.power.is_some() && !s.battery && !power::ac().0 {
                if let Some(pw) = st.j.power.take() {
                    let _ = power::restore(&pw);
                    let _ = journal::save(&st.j);
                    log(app, "info", "فُصل الشاحن، فأعدنا وضع الطاقة لحماية البطارية.");
                }
            }
        }
    } else if st.j.active {
        match st.grace {
            None => st.grace = Some(Instant::now()),
            Some(t) if t.elapsed() >= GRACE => {
                stop(app, &mut st, "انتهى وضع اللعب");
                st.games.clear();
            }
            _ => {}
        }
    } else {
        st.games.clear();
    }
    if s.suggest && found.is_empty() {
        suggest(app, &mut st, &procs, &gl);
    }
    let after = (st.j.active, st.games.iter().map(|g| g.pid).collect::<Vec<_>>(), st.j.throttled.len());
    drop(st);
    if before != after {
        changed(app);
    }
}

/// A program that has covered the whole screen for about 20 seconds may be a game we do not know.
fn suggest(app: &AppHandle, st: &mut St, procs: &[Proc], gl: &GameList) {
    let Some(pid) = window::fullscreen_pid() else {
        st.fullscreen = None;
        return;
    };
    let count = match st.fullscreen {
        Some((p, c)) if p == pid => c + 1,
        _ => 1,
    };
    st.fullscreen = Some((pid, count));
    if count != 10 {
        return;
    }
    let Some(p) = procs.iter().find(|p| p.pid == pid) else { return };
    let Some(path) = &p.path else { return };
    let key = path_key(path);
    let lname = p.lname();
    let windir = dir_key(Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into())));
    let known = gl.custom.iter().chain(&gl.suggested).any(|c| path_key(Path::new(&c.path)) == key) || gl.dismissed.contains(&key) || gl.excluded.iter().any(|x| key == *x || (x.ends_with('\\') && key.starts_with(x.as_str())));
    if known || key.starts_with(&windir) || guard::protected(&lname) || NOT_GAMES.contains(&lname.as_str()) || pid == std::process::id() || crate::system::flagged(path) || key.contains("\\appdata\\local\\temp\\") || key.contains("\\downloads\\") {
        return;
    }
    let name = crate::pretty_name(path);
    if crate::edit_list(|l| l.suggested.push(crate::Custom { path: path.to_string_lossy().into(), name: name.clone() })).is_ok() {
        log(app, "info", &format!("يبدو أن {name} لعبة. أضفها من صفحة الألعاب ليعمل وضع اللعب معها."));
        notify(app, &format!("هل {name} لعبة؟"), "افتح Hush وأضفها ليعمل وضع اللعب معها تلقائياً.");
        let _ = app.emit("changed", ());
    }
}

pub fn run(app: AppHandle) {
    std::thread::spawn(move || {
        // Counter handles stay on this thread; they exist only while a game runs.
        let mut sampler: Option<Sampler> = None;
        let mut n = 0u32;
        loop {
            tick(&app);
            // Cleanup is checked about once a minute.
            if n % 30 == 0 {
                crate::auto_clean(&app);
                crate::system::auto_scan(&app);
                crate::system::watch_persistence(&app);
                crate::sigdb::auto_update(&app);
            }
            n = n.wrapping_add(1);
            let (active, pids, names) = {
                let e = engine(&app);
                let st = e.st.lock().unwrap();
                let names = st.games.iter().filter_map(|g| Path::new(&g.exe).file_stem().map(|s| s.to_string_lossy().to_lowercase())).collect::<Vec<_>>();
                (st.j.active, st.games.iter().map(|g| g.pid).collect::<Vec<_>>(), names)
            };
            if !active {
                sampler = None;
            } else {
                if sampler.is_none() {
                    sampler = Sampler::new();
                }
                if let Some(s) = sampler.as_mut().and_then(|x| x.sample(&pids, &names)) {
                    let view = {
                        let e = engine(&app);
                        let mut p = e.perf.lock().unwrap();
                        p.window.push(s);
                        if p.window.len() > 5 {
                            p.window.remove(0);
                        }
                        let judged = perf::judge(&p.window);
                        if let Some((limit, a)) = &judged {
                            if *limit != Limit::Idle {
                                *p.counts.entry(*limit).or_default() += 1;
                                p.gpu += a.gpu_all;
                                p.core += a.core_max;
                                p.n += 1;
                            }
                        }
                        p.view = judged.map(|(limit, s)| PerfView { limit, s });
                        p.view.clone()
                    };
                    let _ = app.emit("perf", view);
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    });
}
