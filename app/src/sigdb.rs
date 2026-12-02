//! Hisn's own list of known malware, so a file can be recognised without Microsoft Defender.
//! Fingerprints (MD5) come from VirusShare's public hash lists; nothing about this PC is sent.
//! They are kept sorted in one binary file and looked up by binary search on disk, so the list
//! costs disk space, not memory.
use crate::{appdir, log, safe};
use hisn::util::*;
use hush::util::now;
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
};
use tauri::{AppHandle, Emitter};

const LIST: &str = "https://virusshare.com/hashes";
const FILE: &str = "https://virusshare.com/hashfiles/VirusShare_";
/// The newest lists hold the newest malware; older ones are mostly long-dead families.
const KEEP: u32 = 40;
const REC: u64 = 16;

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct Meta {
    /// List numbers already merged.
    pub have: Vec<u32>,
    pub count: u64,
    pub updated: u64,
}
static BUSY: AtomicBool = AtomicBool::new(false);

fn dir() -> Res<PathBuf> {
    let d = appdir()?.join("sigdb");
    fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    Ok(d)
}
pub fn meta() -> Meta {
    dir().and_then(|d| load_json(&d.join("meta.json"))).unwrap_or_default()
}
pub fn busy() -> bool {
    BUSY.load(Ordering::Relaxed)
}

pub fn md5_file(p: &Path) -> Option<[u8; 16]> {
    let m = fs::metadata(p).ok()?;
    // Malware is small; hashing huge files would only slow scans down.
    if !m.is_file() || m.len() > 100 << 20 {
        return None;
    }
    let mut f = fs::File::open(p).ok()?;
    let mut h = Md5::new();
    let mut b = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut b).ok()?;
        if n == 0 {
            break;
        }
        h.update(&b[..n]);
    }
    Some(h.finalize().into())
}

/// Binary search in the sorted file.
fn contains(h: &[u8; 16]) -> bool {
    let Ok(d) = dir() else { return false };
    let Ok(mut f) = fs::File::open(d.join("hashes.bin")) else { return false };
    let n = f.metadata().map(|m| m.len() / REC).unwrap_or(0);
    let (mut lo, mut hi) = (0u64, n);
    let mut rec = [0u8; 16];
    while lo < hi {
        let mid = (lo + hi) / 2;
        if f.seek(SeekFrom::Start(mid * REC)).is_err() || f.read_exact(&mut rec).is_err() {
            return false;
        }
        match rec.cmp(h) {
            std::cmp::Ordering::Equal => return true,
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    false
}
/// True when the file's fingerprint is on the list of known malware.
pub fn known(p: &Path) -> bool {
    md5_file(p).is_some_and(|h| contains(&h))
}

fn download(url: &str, to: &Path) -> Res<()> {
    // URL and target go in through the environment, never into the script text.
    let o = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", "$ProgressPreference='SilentlyContinue'; Invoke-WebRequest -UseBasicParsing -TimeoutSec 120 -Uri $env:HISN_URL -OutFile $env:HISN_OUT"])
        .env("HISN_URL", url)
        .env("HISN_OUT", to)
        .creation_flags(0x0800_0000)
        .output()
        .map_err(|e| e.to_string())?;
    if o.status.success() && to.is_file() {
        Ok(())
    } else {
        Err(format!("download failed: {}", String::from_utf8_lossy(&o.stderr).chars().take(200).collect::<String>()))
    }
}
fn parse(t: &str) -> Vec<[u8; 16]> {
    t.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.len() != 32 {
                return None;
            }
            let mut h = [0u8; 16];
            for i in 0..16 {
                h[i] = u8::from_str_radix(&l[i * 2..i * 2 + 2], 16).ok()?;
            }
            Some(h)
        })
        .collect()
}

/// Fetches the newest lists and merges them in. Safe to call often: it returns at once while
/// another update runs, and only downloads lists it does not have.
pub fn update(app: &AppHandle) -> Res<u64> {
    if BUSY.swap(true, Ordering::SeqCst) {
        return Err("التحديث يعمل الآن.".into());
    }
    let _ = app.emit("changed", ());
    let r = (|| {
        let d = dir()?;
        let page = d.join("list.html");
        download(LIST, &page)?;
        let html = fs::read_to_string(&page).unwrap_or_default();
        let _ = fs::remove_file(&page);
        let latest = html.match_indices("VirusShare_").filter_map(|(i, _)| html.get(i + 11..i + 16)?.parse::<u32>().ok()).max().ok_or("could not read the list of hash files")?;
        let mut m = meta();
        let want: Vec<u32> = (latest.saturating_sub(KEEP - 1)..=latest).filter(|n| !m.have.contains(n)).collect();
        if want.is_empty() {
            m.updated = now();
            save_json(&d.join("meta.json"), &m)?;
            return Ok(0);
        }
        let mut all: Vec<[u8; 16]> = fs::read(d.join("hashes.bin")).unwrap_or_default().chunks_exact(16).map(|c| c.try_into().unwrap()).collect();
        let before = all.len();
        for n in want {
            let tmp = d.join(format!("{n:05}.md5"));
            if download(&format!("{FILE}{n:05}.md5"), &tmp).is_ok() {
                all.extend(parse(&fs::read_to_string(&tmp).unwrap_or_default()));
                m.have.push(n);
            }
            let _ = fs::remove_file(&tmp);
        }
        all.sort_unstable();
        all.dedup();
        let tmp = d.join("hashes.new");
        fs::write(&tmp, all.concat()).map_err(|e| e.to_string())?;
        fs::rename(&tmp, d.join("hashes.bin")).map_err(|e| e.to_string())?;
        m.count = all.len() as u64;
        m.updated = now();
        save_json(&d.join("meta.json"), &m)?;
        Ok((all.len() - before) as u64)
    })();
    BUSY.store(false, Ordering::SeqCst);
    let _ = app.emit("changed", ());
    r
}

#[tauri::command(async)]
pub fn sigdb_update(app: AppHandle) -> Res<String> {
    let added = update(&app).map_err(|e| if e.contains("download") { "تعذّر الاتصال بقاعدة البصمات. تأكد من الإنترنت.".into() } else { safe(&e) })?;
    let m = meta();
    log(&app, "info", &format!("حُدّثت قاعدة البصمات: {} بصمة", m.count));
    Ok(if added > 0 { format!("أُضيفت {added} بصمة جديدة.") } else { "القاعدة محدّثة.".into() })
}

/// Once a day, never while playing. Checked about once a minute.
pub fn auto_update(app: &AppHandle) {
    if busy() || now().saturating_sub(meta().updated) < 86400 || crate::system::gaming(app) {
        return;
    }
    let a = app.clone();
    std::thread::spawn(move || {
        if update(&a).is_ok() {
            log(&a, "info", &format!("تحديث يومي لقاعدة البصمات: {} بصمة", meta().count));
        }
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_lines() {
        let v = super::parse("# header\n00000000000000000000000000000001\nnot a hash\nffffffffffffffffffffffffffffffff\n");
        assert_eq!(v.len(), 2);
        assert_eq!(v[1], [0xff; 16]);
    }
    /// Real list on this PC: cargo test -p hisnhush-app live_lookup -- --ignored --nocapture
    #[test]
    #[ignore]
    fn live_lookup() {
        let b = std::fs::read(super::dir().unwrap().join("hashes.bin")).unwrap();
        let n = b.len() / 16;
        for i in [0, n / 3, n - 1] {
            let h: [u8; 16] = b[i * 16..i * 16 + 16].try_into().unwrap();
            assert!(super::contains(&h));
        }
        assert!(!super::known(&std::env::current_exe().unwrap()));
        let t = std::time::Instant::now();
        for _ in 0..1000 { super::contains(&[7u8; 16]); }
        println!("{n} hashes, 1000 lookups in {:?}", t.elapsed());
    }
}
