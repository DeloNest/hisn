//! Lasting settings, all per-user and all reachable from Windows Settings too.
//! The value before Hush first changed each one is kept, so "restore" puts back exactly that.
use crate::{reg, util::*};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, ffi::c_void, mem::size_of, path::Path};
use windows_sys::Win32::UI::WindowsAndMessaging::SystemParametersInfoW;

const GAMEBAR: &str = r"Software\Microsoft\GameBar";
const DVR: &str = r"Software\Microsoft\Windows\CurrentVersion\GameDVR";
const DX: &str = r"Software\Microsoft\DirectX\UserGpuPreferences";
const DX_GLOBAL: &str = "DirectXUserGlobalSettings";

pub const IDS: &[&str] = &["game_mode", "no_bg_record", "windowed_opt", "mouse_raw", "no_hotkeys", "gpu_high"];

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Store {
    original: BTreeMap<String, Value>,
    gpu: bool,
    /// Executables we set to the high-performance GPU, so only those are undone.
    gpu_set: Vec<String>,
}
fn load() -> Store {
    state().and_then(|d| load_json(&d.join("tweaks.json"))).unwrap_or_default()
}
fn save(s: &Store) -> Res<()> {
    save_json(&state()?.join("tweaks.json"), s)
}

// ----- accessibility and mouse, through the same call Settings uses -----
fn spi_get<T>(action: u32, v: &mut T) -> bool {
    unsafe { SystemParametersInfoW(action, 0, v as *mut T as *mut c_void, 0) != 0 }
}
fn spi_set<T>(action: u32, v: &mut T, size_param: bool) -> Res<()> {
    let n = if size_param { size_of::<T>() as u32 } else { 0 };
    // Save to the profile and tell running apps.
    if unsafe { SystemParametersInfoW(action, n, v as *mut T as *mut c_void, 3) } == 0 {
        return Err(format!("setting {action:#x} was refused"));
    }
    Ok(())
}
const SPI_GETMOUSE: u32 = 0x03;
const SPI_SETMOUSE: u32 = 0x04;
/// (get, set) for sticky, filter and toggle keys. All three use flag 0x4 for the shortcut.
const HOTKEYS: [(u32, u32); 3] = [(0x3A, 0x3B), (0x32, 0x33), (0x34, 0x35)];
const HOTKEY_ACTIVE: u32 = 0x4;

#[repr(C)]
#[derive(Default)]
struct Keys {
    cb: u32,
    flags: u32,
    rest: [u32; 4],
}
fn keys_size(get: u32) -> u32 {
    if get == 0x32 { 24 } else { 8 }
}
fn read_keys(get: u32) -> Option<Keys> {
    let mut k = Keys { cb: keys_size(get), ..Default::default() };
    let ok = unsafe { SystemParametersInfoW(get, k.cb, &mut k as *mut Keys as *mut c_void, 0) != 0 };
    ok.then_some(k)
}
fn write_keys(set: u32, k: &mut Keys) -> Res<()> {
    if unsafe { SystemParametersInfoW(set, k.cb, k as *mut Keys as *mut c_void, 3) } == 0 {
        return Err("keyboard shortcut setting was refused".into());
    }
    Ok(())
}
fn mouse() -> [i32; 3] {
    let mut m = [6i32, 10, 1];
    spi_get(SPI_GETMOUSE, &mut m);
    m
}

fn dx_tokens() -> BTreeMap<String, String> {
    reg::string(reg::HKCU, DX, DX_GLOBAL)
        .unwrap_or_default()
        .split(';')
        .filter_map(|t| t.split_once('=').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
        .filter(|(k, _)| !k.is_empty())
        .collect()
}
fn set_dx_token(k: &str, v: &str) -> Res<()> {
    let mut t = dx_tokens();
    t.insert(k.into(), v.into());
    let s: String = t.iter().map(|(k, v)| format!("{k}={v};")).collect();
    reg::set_string(DX, DX_GLOBAL, &s)
}

/// Current state of each lasting setting, as Windows has it now.
pub fn current(id: &str) -> Option<bool> {
    Some(match id {
        "game_mode" => reg::dword(reg::HKCU, GAMEBAR, "AutoGameModeEnabled").unwrap_or(1) != 0,
        "no_bg_record" => reg::dword(reg::HKCU, DVR, "HistoricalCaptureEnabled").unwrap_or(0) == 0,
        "windowed_opt" => dx_tokens().get("SwapEffectUpgradeEnable").map(|v| v == "1").unwrap_or(false),
        "mouse_raw" => mouse()[2] == 0,
        "no_hotkeys" => HOTKEYS.iter().all(|(g, _)| read_keys(*g).is_some_and(|k| k.flags & HOTKEY_ACTIVE == 0)),
        "gpu_high" => load().gpu,
        _ => return None,
    })
}

fn snapshot(id: &str) -> Value {
    match id {
        "game_mode" => json!(reg::dword(reg::HKCU, GAMEBAR, "AutoGameModeEnabled")),
        "no_bg_record" => json!(reg::dword(reg::HKCU, DVR, "HistoricalCaptureEnabled")),
        "windowed_opt" => json!(reg::string(reg::HKCU, DX, DX_GLOBAL)),
        "mouse_raw" => json!(mouse()),
        "no_hotkeys" => json!(HOTKEYS.iter().map(|(g, _)| read_keys(*g).map(|k| k.flags)).collect::<Vec<_>>()),
        _ => Value::Null,
    }
}

fn write(id: &str, on: bool) -> Res<()> {
    match id {
        "game_mode" => reg::set_dword(GAMEBAR, "AutoGameModeEnabled", on as u32),
        "no_bg_record" => reg::set_dword(DVR, "HistoricalCaptureEnabled", (!on) as u32),
        "windowed_opt" => set_dx_token("SwapEffectUpgradeEnable", if on { "1" } else { "0" }),
        "mouse_raw" => spi_set(SPI_SETMOUSE, &mut if on { [0i32, 0, 0] } else { [6, 10, 1] }, false),
        "no_hotkeys" => {
            for (g, s) in HOTKEYS {
                if let Some(mut k) = read_keys(g) {
                    k.flags = if on { k.flags & !HOTKEY_ACTIVE } else { k.flags | HOTKEY_ACTIVE };
                    write_keys(s, &mut k)?;
                }
            }
            Ok(())
        }
        _ => Err("unknown setting".into()),
    }
}

pub fn set(id: &str, on: bool) -> Res<()> {
    let _l = lock();
    let mut s = load();
    if id == "gpu_high" {
        s.gpu = on;
        if !on {
            for exe in std::mem::take(&mut s.gpu_set) {
                // Only if it still holds what we wrote.
                if reg::string(reg::HKCU, DX, &exe).as_deref() == Some("GpuPreference=2;") {
                    reg::delete(DX, &exe)?;
                }
            }
        }
        return save(&s);
    }
    if !IDS.contains(&id) {
        return Err("unknown setting".into());
    }
    s.original.entry(id.into()).or_insert_with(|| snapshot(id));
    save(&s)?;
    write(id, on)
}

/// Puts back what was there before Hush changed anything.
pub fn restore_all() -> Res<()> {
    let _l = lock();
    let mut s = load();
    let mut err = Ok(());
    for (id, v) in std::mem::take(&mut s.original) {
        let r = match id.as_str() {
            "game_mode" | "no_bg_record" => {
                let (sub, name) = if id == "game_mode" { (GAMEBAR, "AutoGameModeEnabled") } else { (DVR, "HistoricalCaptureEnabled") };
                match v.as_u64() {
                    Some(n) => reg::set_dword(sub, name, n as u32),
                    None => reg::delete(sub, name),
                }
            }
            "windowed_opt" => match v.as_str() {
                Some(t) => reg::set_string(DX, DX_GLOBAL, t),
                None => reg::delete(DX, DX_GLOBAL),
            },
            "mouse_raw" => match serde_json::from_value::<[i32; 3]>(v) {
                Ok(mut m) => spi_set(SPI_SETMOUSE, &mut m, false),
                Err(_) => Ok(()),
            },
            "no_hotkeys" => {
                let flags: Vec<Option<u32>> = serde_json::from_value(v).unwrap_or_default();
                let mut r = Ok(());
                for ((g, st), f) in HOTKEYS.iter().zip(flags) {
                    if let (Some(mut k), Some(f)) = (read_keys(*g), f) {
                        k.flags = f;
                        r = r.and(write_keys(*st, &mut k));
                    }
                }
                r
            }
            _ => Ok(()),
        };
        err = err.and(r);
    }
    save(&s)?;
    drop(_l);
    set("gpu_high", false)?;
    err
}

pub fn changed_any() -> bool {
    let s = load();
    !s.original.is_empty() || !s.gpu_set.is_empty()
}

/// Called when a game starts: picks the high-performance GPU for it if that setting is on
/// and the user has not chosen a GPU for it already.
pub fn gpu_for(exe: &Path) -> Res<bool> {
    let _l = lock();
    let mut s = load();
    let name = exe.to_string_lossy().to_string();
    if !s.gpu || reg::string(reg::HKCU, DX, &name).is_some() {
        return Ok(false);
    }
    s.gpu_set.push(name.clone());
    save(&s)?;
    reg::set_string(DX, &name, "GpuPreference=2;")?;
    Ok(true)
}
