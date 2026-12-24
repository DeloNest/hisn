//! Power mode. Uses the same "Best performance" switch as Settings > System > Power.
//! A plan the user picked on purpose (High performance, Ultimate, or a custom one) is left alone.
use crate::util::*;
use serde::{Deserialize, Serialize};
use std::{mem::zeroed, ptr::null_mut, sync::OnceLock};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::LocalFree,
        System::{
            LibraryLoader::{GetProcAddress, LoadLibraryW},
            Power::{GetSystemPowerStatus, PowerGetActiveScheme, PowerSetActiveScheme, SYSTEM_POWER_STATUS},
        },
    },
};

const BALANCED: u128 = 0x381b4222_f694_41f0_9685_ff5bb260df2e;
const HIGH: u128 = 0x8c5e7fda_e8bf_4a96_9a85_a6e23a8c635c;
const SAVER: u128 = 0xa1841308_3541_4fab_bc81_f71556f20b4a;
const ULTIMATE: u128 = 0xe9a42b02_d5df_448d_aa00_03f14749eb61;
/// Overlays on top of Balanced.
const BEST: u128 = 0xded574b5_45a0_4f42_8737_46345c09c238;
const EFFICIENT: u128 = 0x961cc777_2547_4f9d_8174_7d86181b8a7a;

fn to_u(g: &GUID) -> u128 {
    ((g.data1 as u128) << 96) | ((g.data2 as u128) << 80) | ((g.data3 as u128) << 64) | u64::from_be_bytes(g.data4) as u128
}

pub fn active() -> Option<u128> {
    let mut p: *mut GUID = null_mut();
    unsafe {
        if PowerGetActiveScheme(null_mut(), &mut p) != 0 || p.is_null() {
            return None;
        }
        let r = to_u(&*p);
        LocalFree(p as _);
        Some(r)
    }
}
fn set_active(u: u128) -> Res<()> {
    let g = GUID::from_u128(u);
    match unsafe { PowerSetActiveScheme(null_mut(), &g) } {
        0 => Ok(()),
        e => Err(format!("power plan: error {e}")),
    }
}

// Exported by powrprof.dll and used by Settings; not in the SDK headers.
type GetOverlay = unsafe extern "system" fn(*mut GUID) -> u32;
type SetOverlay = unsafe extern "system" fn(*const GUID) -> u32;
fn overlay_fns() -> Option<(GetOverlay, SetOverlay)> {
    static F: OnceLock<(usize, usize)> = OnceLock::new();
    let (g, s) = *F.get_or_init(|| unsafe {
        let m = LoadLibraryW(wide("powrprof.dll").as_ptr());
        if m.is_null() {
            return (0, 0);
        }
        let g = GetProcAddress(m, c"PowerGetEffectiveOverlayScheme".as_ptr() as _).map_or(0, |f| f as usize);
        let s = GetProcAddress(m, c"PowerSetActiveOverlayScheme".as_ptr() as _).map_or(0, |f| f as usize);
        (g, s)
    });
    (g != 0 && s != 0).then(|| unsafe { (std::mem::transmute::<usize, GetOverlay>(g), std::mem::transmute::<usize, SetOverlay>(s)) })
}
pub fn overlay() -> Option<u128> {
    let (g, _) = overlay_fns()?;
    let mut x: GUID = unsafe { zeroed() };
    (unsafe { g(&mut x) } == 0).then(|| to_u(&x))
}
fn set_overlay(u: u128) -> Res<()> {
    let (_, s) = overlay_fns().ok_or("power mode is not available")?;
    let g = GUID::from_u128(u);
    match unsafe { s(&g) } {
        0 => Ok(()),
        e => Err(format!("power mode: error {e}")),
    }
}

/// What to put back afterwards.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Saved {
    pub scheme: Option<String>,
    pub overlay: Option<String>,
}
fn hex(u: u128) -> String {
    format!("{u:032x}")
}
fn unhex(s: &str) -> Option<u128> {
    u128::from_str_radix(s, 16).ok()
}

/// Returns None when nothing had to change.
pub fn boost() -> Res<Option<Saved>> {
    let a = active().ok_or("power plan is not readable")?;
    match a {
        BALANCED => {
            let ov = overlay().unwrap_or(0);
            if ov == BEST {
                return Ok(None);
            }
            set_overlay(BEST)?;
            Ok(Some(Saved { scheme: None, overlay: Some(hex(ov)) }))
        }
        SAVER => {
            let ov = overlay().unwrap_or(0);
            set_active(BALANCED)?;
            if let Err(e) = set_overlay(BEST) {
                let _ = set_active(SAVER);
                return Err(e);
            }
            Ok(Some(Saved { scheme: Some(hex(SAVER)), overlay: Some(hex(ov)) }))
        }
        _ => Ok(None),
    }
}

/// Switches to the Windows "High Performance" power plan during gaming if currently on
/// Balanced or Power Saver, falling back to Best Performance overlay on Modern Standby PCs.
pub fn boost_high_performance() -> Res<Option<Saved>> {
    let a = active().ok_or("power plan is not readable")?;
    match a {
        BALANCED | SAVER => {
            if set_active(HIGH).is_ok() {
                return Ok(Some(Saved { scheme: Some(hex(a)), overlay: None }));
            }
            // Modern Standby systems may not have the High Performance GUID; fall back cleanly.
            boost()
        }
        _ => Ok(None),
    }
}

pub fn restore(s: &Saved) -> Res<()> {
    let mut r = Ok(());
    if let Some(o) = s.overlay.as_deref().and_then(unhex) {
        // Only if we are still the ones in charge: the user may have changed it meanwhile.
        if overlay() == Some(BEST) {
            r = set_overlay(o);
        }
    }
    if let Some(p) = s.scheme.as_deref().and_then(unhex) {
        if active() == Some(BALANCED) || active() == Some(HIGH) {
            r = r.and(set_active(p));
        }
    }
    r
}

/// "balanced", "high", "ultimate", "saver" or "custom", plus the overlay: "best", "efficient" or "balanced".
pub fn describe() -> (String, String) {
    let k = match active() {
        Some(BALANCED) => "balanced",
        Some(HIGH) => "high",
        Some(ULTIMATE) => "ultimate",
        Some(SAVER) => "saver",
        Some(_) => "custom",
        None => "unknown",
    };
    let o = match overlay() {
        Some(BEST) => "best",
        Some(EFFICIENT) => "efficient",
        _ => "balanced",
    };
    (k.into(), o.into())
}

/// (plugged in, has a battery)
pub fn ac() -> (bool, bool) {
    let mut s: SYSTEM_POWER_STATUS = unsafe { zeroed() };
    if unsafe { GetSystemPowerStatus(&mut s) } == 0 {
        return (true, false);
    }
    (s.ACLineStatus != 0, s.BatteryFlag != 128 && s.BatteryFlag != 255)
}
