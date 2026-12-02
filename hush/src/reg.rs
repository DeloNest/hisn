//! Small registry helpers. Writes go to HKCU only.
use crate::util::*;
use std::ptr::{null, null_mut};
use windows_sys::Win32::System::Registry::*;

pub use windows_sys::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER as HKCU, HKEY_LOCAL_MACHINE as HKLM};

pub fn dword(root: HKEY, sub: &str, name: &str) -> Option<u32> {
    let (mut v, mut n) = (0u32, 4u32);
    let r = unsafe { RegGetValueW(root, wide(sub).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_DWORD, null_mut(), &mut v as *mut u32 as _, &mut n) };
    (r == 0).then_some(v)
}

pub fn string(root: HKEY, sub: &str, name: &str) -> Option<String> {
    let (s, n) = (wide(sub), wide(name));
    let mut len = 0u32;
    unsafe {
        if RegGetValueW(root, s.as_ptr(), n.as_ptr(), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, null_mut(), null_mut(), &mut len) != 0 {
            return None;
        }
        let mut b = vec![0u16; len as usize / 2 + 1];
        len = (b.len() * 2) as u32;
        if RegGetValueW(root, s.as_ptr(), n.as_ptr(), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, null_mut(), b.as_mut_ptr() as _, &mut len) != 0 {
            return None;
        }
        Some(from_wide(&b))
    }
}

fn open_write(sub: &str) -> Res<HKEY> {
    let mut k: HKEY = null_mut();
    let r = unsafe { RegCreateKeyExW(HKCU, wide(sub).as_ptr(), 0, null(), REG_OPTION_NON_VOLATILE, KEY_SET_VALUE | KEY_QUERY_VALUE, null(), &mut k, null_mut()) };
    if r != 0 {
        return Err(format!("registry {sub}: error {r}"));
    }
    Ok(k)
}
fn set_raw(sub: &str, name: &str, kind: REG_VALUE_TYPE, data: &[u8]) -> Res<()> {
    let k = open_write(sub)?;
    let r = unsafe { RegSetValueExW(k, wide(name).as_ptr(), 0, kind, data.as_ptr(), data.len() as u32) };
    unsafe { RegCloseKey(k) };
    if r != 0 {
        return Err(format!("registry {sub}\\{name}: error {r}"));
    }
    Ok(())
}
pub fn set_dword(sub: &str, name: &str, v: u32) -> Res<()> {
    set_raw(sub, name, REG_DWORD, &v.to_le_bytes())
}
pub fn set_string(sub: &str, name: &str, v: &str) -> Res<()> {
    let w = wide(v);
    let b: Vec<u8> = w.iter().flat_map(|c| c.to_le_bytes()).collect();
    set_raw(sub, name, REG_SZ, &b)
}
/// Missing values count as deleted.
pub fn delete(sub: &str, name: &str) -> Res<()> {
    let r = unsafe { RegDeleteKeyValueW(HKCU, wide(sub).as_ptr(), wide(name).as_ptr()) };
    if r != 0 && r != 2 {
        return Err(format!("registry {sub}\\{name}: error {r}"));
    }
    Ok(())
}

pub fn subkeys(root: HKEY, sub: &str) -> Vec<String> {
    let mut out = vec![];
    let mut k: HKEY = null_mut();
    unsafe {
        if RegOpenKeyExW(root, wide(sub).as_ptr(), 0, KEY_READ, &mut k) != 0 {
            return out;
        }
        for i in 0.. {
            let mut b = [0u16; 256];
            let mut n = b.len() as u32;
            if RegEnumKeyExW(k, i, b.as_mut_ptr(), &mut n, null(), null_mut(), null_mut(), null_mut()) != 0 {
                break;
            }
            out.push(from_wide(&b));
        }
        RegCloseKey(k);
    }
    out
}

/// Every string value of a key: (name, data). Other value types are skipped.
pub fn values(root: HKEY, sub: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    let mut k: HKEY = null_mut();
    unsafe {
        if RegOpenKeyExW(root, wide(sub).as_ptr(), 0, KEY_READ, &mut k) != 0 {
            return out;
        }
        for i in 0.. {
            let mut name = [0u16; 512];
            let mut nlen = name.len() as u32;
            let mut data = vec![0u16; 4096];
            let mut dlen = (data.len() * 2) as u32;
            let mut kind = 0u32;
            let r = RegEnumValueW(k, i, name.as_mut_ptr(), &mut nlen, null(), &mut kind, data.as_mut_ptr() as _, &mut dlen);
            if r == 259 {
                break;
            }
            if r != 0 {
                continue;
            }
            if kind == REG_SZ || kind == REG_EXPAND_SZ {
                out.push((from_wide(&name[..nlen as usize]), from_wide(&data[..(dlen as usize / 2).min(data.len())])));
            }
        }
        RegCloseKey(k);
    }
    out
}

pub fn qword(root: HKEY, sub: &str, name: &str) -> Option<u64> {
    let (mut v, mut n) = (0u64, 8u32);
    let r = unsafe { RegGetValueW(root, wide(sub).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_QWORD, null_mut(), &mut v as *mut u64 as _, &mut n) };
    (r == 0).then_some(v)
}
