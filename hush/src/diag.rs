//! Read-only health check of things that commonly cost frames.
use crate::{power, reg, tweaks, util::*};
use serde::Serialize;
use std::{
    mem::{size_of, zeroed},
    ptr::null,
};
use windows_sys::Win32::{
    Graphics::Gdi::{EnumDisplayDevicesW, EnumDisplaySettingsW, DEVMODEW, DISPLAY_DEVICEW, DISPLAY_DEVICE_ATTACHED_TO_DESKTOP, ENUM_CURRENT_SETTINGS},
    Storage::FileSystem::GetDiskFreeSpaceExW,
    System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
};

#[derive(Serialize)]
pub struct Display {
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub hz: u32,
    pub max_hz: u32,
}

#[derive(Serialize)]
pub struct Facts {
    pub displays: Vec<Display>,
    pub hags: Option<bool>,
    pub hvci: Option<bool>,
    pub game_mode: bool,
    pub bg_record: bool,
    pub ac: bool,
    pub battery: bool,
    pub plan: String,
    pub mode: String,
    pub ram_gb: f64,
    pub ram_load: u32,
    pub disk_free_gb: f64,
    pub disk_free_pct: f64,
}

pub fn displays() -> Vec<Display> {
    let mut out = vec![];
    for i in 0.. {
        let mut d: DISPLAY_DEVICEW = unsafe { zeroed() };
        d.cb = size_of::<DISPLAY_DEVICEW>() as u32;
        if unsafe { EnumDisplayDevicesW(null(), i, &mut d, 0) } == 0 {
            break;
        }
        if d.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP == 0 {
            continue;
        }
        let mut cur: DEVMODEW = unsafe { zeroed() };
        cur.dmSize = size_of::<DEVMODEW>() as u16;
        if unsafe { EnumDisplaySettingsW(d.DeviceName.as_ptr(), ENUM_CURRENT_SETTINGS, &mut cur) } == 0 {
            continue;
        }
        let mut max = cur.dmDisplayFrequency;
        for m in 0..4000 {
            let mut dm: DEVMODEW = unsafe { zeroed() };
            dm.dmSize = size_of::<DEVMODEW>() as u16;
            if unsafe { EnumDisplaySettingsW(d.DeviceName.as_ptr(), m, &mut dm) } == 0 {
                break;
            }
            if dm.dmPelsWidth == cur.dmPelsWidth && dm.dmPelsHeight == cur.dmPelsHeight {
                max = max.max(dm.dmDisplayFrequency);
            }
        }
        let mut mon: DISPLAY_DEVICEW = unsafe { zeroed() };
        mon.cb = size_of::<DISPLAY_DEVICEW>() as u32;
        let name = if unsafe { EnumDisplayDevicesW(d.DeviceName.as_ptr(), 0, &mut mon, 0) } != 0 { from_wide(&mon.DeviceString) } else { String::new() };
        out.push(Display { name, width: cur.dmPelsWidth, height: cur.dmPelsHeight, hz: cur.dmDisplayFrequency, max_hz: max });
    }
    out
}

pub fn facts() -> Facts {
    let mut m: MEMORYSTATUSEX = unsafe { zeroed() };
    m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
    unsafe { GlobalMemoryStatusEx(&mut m) };
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()) + "\\";
    let (mut free, mut total, mut tfree) = (0u64, 0u64, 0u64);
    unsafe { GetDiskFreeSpaceExW(wide(&drive).as_ptr(), &mut free, &mut total, &mut tfree) };
    let (ac, battery) = power::ac();
    let (plan, mode) = power::describe();
    let gb = |b: u64| (b as f64 / 1073741824.0 * 10.0).round() / 10.0;
    Facts {
        displays: displays(),
        hags: reg::dword(reg::HKLM, r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode").map(|v| v == 2),
        hvci: reg::dword(reg::HKLM, r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled").map(|v| v == 1),
        game_mode: tweaks::current("game_mode").unwrap_or(true),
        bg_record: !tweaks::current("no_bg_record").unwrap_or(true),
        ac,
        battery,
        plan,
        mode,
        ram_gb: gb(m.ullTotalPhys),
        ram_load: m.dwMemoryLoad,
        disk_free_gb: gb(free),
        disk_free_pct: if total > 0 { (tfree as f64 / total as f64 * 1000.0).round() / 10.0 } else { 100.0 },
    }
}
