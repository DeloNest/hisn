//! Process list with image paths, read without opening any process.
//!
//! Names and parent ids come from a Toolhelp snapshot. Paths come from
//! NtQuerySystemInformation(SystemProcessIdInformation), which asks the kernel by process id
//! and needs no handle, so games protected by anti-cheat are never touched.
use crate::util::*;
use std::{
    collections::HashMap,
    ffi::c_void,
    mem::{size_of, zeroed},
    path::PathBuf,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
    Storage::FileSystem::QueryDosDeviceW,
    System::{
        Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS},
        LibraryLoader::{GetModuleHandleW, GetProcAddress},
    },
};

#[derive(Clone, Debug)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub path: Option<PathBuf>,
}
impl Proc {
    pub fn lname(&self) -> String {
        self.name.to_lowercase()
    }
}

type Cache = Mutex<HashMap<u32, (String, Option<PathBuf>)>>;
static CACHE: OnceLock<Cache> = OnceLock::new();

pub fn snapshot() -> Vec<Proc> {
    let mut out = vec![];
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut e: PROCESSENTRY32W = zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(h, &mut e);
        while ok != 0 {
            out.push(Proc { pid: e.th32ProcessID, ppid: e.th32ParentProcessID, name: from_wide(&e.szExeFile), path: None });
            ok = Process32NextW(h, &mut e);
        }
        CloseHandle(h);
    }
    let mut cache = CACHE.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    cache.retain(|pid, (n, _)| out.iter().any(|p| p.pid == *pid && p.name == *n));
    for p in &mut out {
        if p.pid > 4 {
            p.path = cache.entry(p.pid).or_insert_with(|| (p.name.clone(), image(p.pid))).1.clone();
        }
    }
    out
}

#[repr(C)]
struct UnicodeString {
    len: u16,
    max: u16,
    buf: *mut u16,
}
#[repr(C)]
struct ProcessIdInfo {
    pid: usize,
    name: UnicodeString,
}
type NtQsi = unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;
const SYSTEM_PROCESS_ID_INFORMATION: u32 = 0x58;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC0000004u32 as i32;

fn ntqsi() -> Option<NtQsi> {
    static F: OnceLock<usize> = OnceLock::new();
    let f = *F.get_or_init(|| unsafe {
        let m = GetModuleHandleW(wide("ntdll.dll").as_ptr());
        if m.is_null() {
            return 0;
        }
        GetProcAddress(m, c"NtQuerySystemInformation".as_ptr() as _).map_or(0, |f| f as usize)
    });
    (f != 0).then(|| unsafe { std::mem::transmute::<usize, NtQsi>(f) })
}

/// Kernel path, e.g. \Device\HarddiskVolume3\Games\x.exe
fn nt_image(pid: u32) -> Option<String> {
    let f = ntqsi()?;
    let mut buf = vec![0u16; 520];
    loop {
        let mut i = ProcessIdInfo { pid: pid as usize, name: UnicodeString { len: 0, max: (buf.len() * 2) as u16, buf: buf.as_mut_ptr() } };
        let s = unsafe { f(SYSTEM_PROCESS_ID_INFORMATION, &mut i as *mut _ as _, size_of::<ProcessIdInfo>() as u32, std::ptr::null_mut()) };
        if s == 0 {
            return Some(String::from_utf16_lossy(&buf[..i.name.len as usize / 2]));
        }
        if s == STATUS_INFO_LENGTH_MISMATCH && buf.len() < 32000 {
            buf = vec![0u16; (i.name.max as usize / 2 + 1).max(buf.len() * 2).min(32000)];
            continue;
        }
        return None;
    }
}

struct Devices {
    map: Vec<(String, String)>,
    at: Option<Instant>,
}
static DEVICES: Mutex<Devices> = Mutex::new(Devices { map: vec![], at: None });

fn refresh(d: &mut Devices) {
    d.map.clear();
    for l in b'A'..=b'Z' {
        let drive = format!("{}:", l as char);
        let mut b = [0u16; 512];
        if unsafe { QueryDosDeviceW(wide(&drive).as_ptr(), b.as_mut_ptr(), b.len() as u32) } != 0 {
            d.map.push((from_wide(&b), drive));
        }
    }
    d.at = Some(Instant::now());
}

fn to_dos(nt: &str) -> Option<PathBuf> {
    let mut d = DEVICES.lock().unwrap_or_else(|e| e.into_inner());
    for pass in 0..2 {
        for (dev, drive) in &d.map {
            if nt.get(..dev.len()).is_some_and(|p| p.eq_ignore_ascii_case(dev)) && nt[dev.len()..].starts_with('\\') {
                return Some(PathBuf::from(format!("{drive}{}", &nt[dev.len()..])));
            }
        }
        // A new drive may have appeared; look again at most once a minute.
        if pass == 0 && d.at.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
            refresh(&mut d);
        } else {
            break;
        }
    }
    None
}

pub fn image(pid: u32) -> Option<PathBuf> {
    to_dos(&nt_image(pid)?)
}

#[cfg(test)]
mod tests {
    #[test]
    fn finds_own_path() {
        let me = std::env::current_exe().unwrap();
        let got = super::image(std::process::id()).expect("path");
        assert_eq!(crate::util::path_key(&got), crate::util::path_key(&me));
        let all = super::snapshot();
        assert!(all.iter().any(|p| p.lname() == "explorer.exe" || p.lname() == "csrss.exe"));
    }
}
