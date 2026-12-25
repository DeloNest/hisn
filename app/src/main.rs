#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod audit;
mod protect;
mod rules;
mod sigdb;
mod system;
mod update;
mod watch;

use hisn::util::*;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, RunEvent,
};
use tauri_plugin_autostart::ManagerExt;
use tauri_plugin_notification::NotificationExt;

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Settings {
    pub notify: bool,
    pub background: bool,
    pub theme: String,
    /// Scan new files in protected folders as they arrive.
    pub watch: bool,
    /// Move files Defender confirms as malicious to the quarantine.
    pub auto_quarantine: bool,
    /// Lock new unsigned programs downloaded from the internet so they only run isolated.
    pub auto_isolate: bool,
    /// Install updates by themselves when the window is closed, nobody is playing and nothing runs isolated.
    pub auto_update: bool,
    /// The first-run scan was done (or skipped).
    pub setup: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            notify: true,
            background: true,
            theme: "system".into(),
            watch: true,
            auto_quarantine: true,
            auto_isolate: true,
            auto_update: true,
            setup: false,
        }
    }
}

/// %LOCALAPPDATA%\\HisnHush: kept for compatibility with existing installs (settings, scan results, activity).
/// Quarantine and permissions stay in %LOCALAPPDATA%\\Hisn. Never touches %LOCALAPPDATA%\\Hush.
pub fn appdir() -> Res<PathBuf> {
    let d = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is not set")?).join("HisnHush");
    fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    Ok(d)
}
pub fn settings() -> Settings {
    appdir().and_then(|d| load_json(&d.join("settings.json"))).unwrap_or_default()
}
/// Names come from files on disk: drop control and text-direction characters.
pub fn safe(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !matches!(*c as u32, 0x200E | 0x200F | 0x061C | 0x202A..=0x202E | 0x2066..=0x2069))
        .collect()
}

#[derive(Serialize, Deserialize, Clone)]
struct Event {
    time: u64,
    level: String,
    text: String,
    #[serde(default)]
    path: String,
}
pub fn log(app: &AppHandle, level: &str, text: &str) {
    log_at(app, level, text, Path::new(""));
}
pub fn log_at(app: &AppHandle, level: &str, text: &str, path: &Path) {
    let Ok(d) = appdir() else { return };
    let e = Event {
        time: now(),
        level: level.into(),
        text: text.into(),
        path: safe(&path.to_string_lossy()),
    };
    let Ok(line) = serde_json::to_string(&e) else { return };
    let f = d.join("events.jsonl");
    let _l = lock();
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&f) {
        let _ = writeln!(file, "{line}");
    }
    if fs::metadata(&f).is_ok_and(|m| m.len() > 256 * 1024) {
        if let Ok(t) = fs::read_to_string(&f) {
            let lines: Vec<&str> = t.lines().collect();
            let keep = lines.len().saturating_sub(400);
            let _ = fs::write(&f, lines[keep..].join("\n") + "\n");
        }
    }
    let _ = app.emit("changed", ());
}
pub fn notify(app: &AppHandle, title: &str, body: &str) {
    if settings().notify {
        let _ = app.notification().builder().title(title).body(body).show();
    }
}

#[derive(Serialize)]
struct Snapshot {
    version: String,
    settings: Settings,
    autostart: bool,
    update: Option<update::View>,
    system: system::View,
    #[serde(flatten)]
    protect: protect::View,
}

#[tauri::command]
fn snapshot(app: AppHandle) -> Snapshot {
    Snapshot {
        version: app.package_info().version.to_string(),
        settings: settings(),
        autostart: app.autolaunch().is_enabled().unwrap_or(false),
        update: update::view(&app),
        system: system::view(),
        protect: protect::view(&app).unwrap_or_default(),
    }
}

struct ArtCache(Mutex<std::collections::HashMap<String, Option<String>>>);

fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        o.push(T[(n >> 18 & 63) as usize] as char);
        o.push(T[(n >> 12 & 63) as usize] as char);
        o.push(if c.len() > 1 { T[(n >> 6 & 63) as usize] as char } else { '=' });
        o.push(if c.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    o
}

#[tauri::command(async)]
fn prog_icon(app: AppHandle, path: String) -> Option<String> {
    let k = format!("p:{}", path.to_lowercase());
    let cache = app.state::<ArtCache>();
    if let Some(v) = cache.0.lock().unwrap().get(&k) {
        return v.clone();
    }
    let v = hisn::icon::png(Path::new(&path), 64).map(|b| format!("data:image/png;base64,{}", base64(&b)));
    cache.0.lock().unwrap().insert(k, v.clone());
    v
}

#[tauri::command]
fn events() -> Vec<Event> {
    let Ok(d) = appdir() else { return vec![] };
    let Ok(t) = fs::read_to_string(d.join("events.jsonl")) else { return vec![] };
    let mut v: Vec<Event> = t.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    v.reverse();
    v
}

#[tauri::command]
fn save_settings(app: AppHandle, value: Settings, autostart: bool) -> Res<()> {
    let was = settings().watch;
    {
        let _l = lock();
        save_json(&appdir()?.join("settings.json"), &value)?;
    }
    if was != value.watch {
        protect::rewatch(&app);
    }
    let al = app.autolaunch();
    if autostart {
        let _ = al.enable();
    } else {
        let _ = al.disable();
    }
    let _ = app.emit("changed", ());
    Ok(())
}

fn show(app: &AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || {
        let w = match app.get_webview_window("main") {
            Some(w) => w,
            None => {
                let Some(c) = app.config().app.windows.first().cloned() else { return };
                let built = tauri::WebviewWindowBuilder::from_config(&app, &c)
                    .and_then(|b| b.visible(true).build())
                    .or_else(|first_err| {
                        let fallback = appdir()
                            .unwrap_or_else(|_| std::env::temp_dir())
                            .join(format!("wv2_{}", std::process::id()));
                        let _ = fs::create_dir_all(&fallback);
                        tauri::WebviewWindowBuilder::from_config(&app, &c)
                            .and_then(|b| b.visible(true).data_directory(fallback).build())
                            .map_err(|_| first_err)
                    });
                match built {
                    Ok(w) => w,
                    Err(e) => {
                        log(&app, "warn", &format!("تعذّر فتح النافذة: {e}"));
                        return;
                    }
                }
            }
        };
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    });
}

static QUITTING: AtomicBool = AtomicBool::new(false);

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == "--guard") {
        if let Some(p) = args.get(2).and_then(|p| p.parse().ok()) {
            hisn::screen::guard(p);
        }
        return;
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, _| {
            if args.iter().any(|a| a == "--scan") {
                system::sys_scan(app.clone());
            } else if args.iter().any(|a| a == "--isolate") {
                system::isolate_arg(app, &args);
            } else {
                show(app);
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--background"]),
        ))
        .manage(protect::Core::default())
        .manage(update::Updates::default())
        .manage(ArtCache(Mutex::new(Default::default())))
        .invoke_handler(tauri::generate_handler![
            snapshot,
            prog_icon,
            events,
            save_settings,
            protect::defender,
            protect::defender_update,
            protect::allowed_threats,
            protect::reveal,
            protect::open_security,
            protect::programs,
            protect::set_perm,
            protect::launch,
            protect::stop,
            protect::enter_screen,
            protect::q_restore,
            protect::q_delete,
            protect::q_add,
            protect::containers_clean,
            protect::prog_add,
            protect::prog_remove,
            protect::zones,
            protect::zone_add,
            protect::zone_remove,
            system::sys_scan,
            system::sys_trust,
            system::sys_restart_isolated,
            system::sys_disable_startup,
            system::sys_unlock,
            sigdb::sigdb_update,
            update::update_check,
            update::update_install
        ])
        .setup(|app| {
            let h = app.handle().clone();
            let open = MenuItem::with_id(app, "open", "فتح حصن", true, None::<&str>)?;
            let scan = MenuItem::with_id(app, "scan", "فحص شامل الآن", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "إنهاء حصن وإيقاف البرامج المعزولة", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &scan, &quit])?;
            TrayIconBuilder::with_id("hisn")
                .icon(app.default_window_icon().ok_or("missing icon")?.clone())
                .tooltip("حصن")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, e| match e.id.as_ref() {
                    "open" => show(app),
                    "scan" => system::sys_scan(app.clone()),
                    "quit" => {
                        QUITTING.store(true, Ordering::Relaxed);
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|t, e| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = e
                    {
                        show(t.app_handle());
                    }
                })
                .build(app)?;
            protect::rewatch(&h);
            system::startup_sweep(h.clone());
            system::start_scheduler(h.clone());
            system::register_menu();
            update::start(h.clone());
            let args: Vec<String> = std::env::args().collect();
            system::isolate_arg(&h, &args);
            if !args.iter().any(|a| a == "--background" || a == "--isolate") {
                show(&h);
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("failed to start")
        .run(|app, e| {
            if let RunEvent::ExitRequested { api, .. } = e {
                let keep = settings().background || app.state::<protect::Core>().containers_running();
                if keep && !QUITTING.load(Ordering::Relaxed) {
                    api.prevent_exit();
                }
            }
        });
}
