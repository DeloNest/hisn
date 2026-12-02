//! Hisn's own judgement of an unknown program, for malware no list has seen yet. It reads the
//! file (never runs it): which Windows functions it imports, how its sections are built, and
//! the commands written inside it. Each habit of malware adds points; signed programs from a
//! known publisher are not judged. Scores are a warning, not a verdict: they lock and flag,
//! they never delete.
use goblin::pe::PE;
use std::{fs, io::Read, path::Path};

/// From here a program is flagged for review.
/// One habit alone is common in legitimate software (browsers inject into their own sandbox,
/// bots talk to Telegram); it takes two, or one that only malware has.
pub const SUSPICIOUS: u32 = 5;
/// From here it is very likely harmful.
pub const DANGEROUS: u32 = 8;

pub struct Verdict {
    pub score: u32,
    pub reasons: Vec<String>,
}

fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut c = [0usize; 256];
    for x in b {
        c[*x as usize] += 1;
    }
    let n = b.len() as f64;
    c.iter().filter(|&&k| k > 0).map(|&k| {
        let p = k as f64 / n;
        -p * p.log2()
    }).sum()
}

/// Commands and paths found inside the file, with their weight. Lower case, ASCII or UTF-16.
/// Stored back to front, so Hisn's own file never contains these commands and does not flag itself.
const STRINGS: &[(&str, u32, &str)] = &[
    ("swodahs eteled nimdassv", 6, "rules: deletes Windows restore copies (ransomware)"),
    ("eteled ypocwodahs cimw", 6, "rules: deletes Windows restore copies (ransomware)"),
    ("on delbaneyrevocer }tluafed{ tes/ tidedcb", 6, "rules: disables Windows recovery (ransomware)"),
    ("golatac eteled nimdabw", 6, "rules: deletes backups (ransomware)"),
    ("0evirdlacisyhp\\.\\\\", 4, "rules: writes to the raw disk"),
    ("elbasid- ecnereferppm-tes", 5, "rules: turns off Defender"),
    ("htapnoisulcxe- ecnereferppm-dda", 5, "rules: hides itself from Defender"),
    ("ffo etats seliforplla tes llawerifvda hsten", 4, "rules: turns off the firewall"),
    ("atad nigol\\tluafed\\atad resu\\emorhc\\elgoog\\", 3, "rules: reads saved browser passwords"),
    ("etats lacol\\", 1, ""),
    ("tad.tellaw", 3, "rules: looks for crypto wallets"),
    ("bdlevel\\egarots lacol\\drocsid\\", 3, "rules: steals Discord sessions"),
    ("atadt\\potksed margelet\\", 3, "rules: steals Telegram sessions"),
    ("nur\\noisrevtnerruc\\swodniw\\tfosorcim\\erawtfos", 1, "rules: adds itself to startup"),
    ("etaerc/ sksathcs", 2, "rules: creates scheduled tasks"),
    ("neddih w- llehsrewop", 3, "rules: runs hidden PowerShell"),
    ("cne- llehsrewop", 3, "rules: runs hidden PowerShell"),
    ("ssapyb ycilopnoitucexe-", 2, "rules: runs hidden PowerShell"),
    ("1.0.0.721 gnip c/ exe.dmc", 2, "rules: deletes itself after running"),
    ("tuoemit c/", 1, ""),
    ("tob/gro.margelet.ipa", 3, "rules: sends data to a Telegram bot"),
    ("skoohbew/ipa/moc.drocsid", 3, "rules: sends data to a Discord webhook"),
    ("war/moc.nibetsap", 2, "rules: downloads commands from Pastebin"),
];

fn find_strings(data: &[u8], score: &mut u32, reasons: &mut Vec<String>) {
    // ASCII lower-cased, and UTF-16 with the zero bytes dropped: the same text either way.
    let mut ascii: Vec<u8> = Vec::with_capacity(data.len());
    let mut wide: Vec<u8> = Vec::with_capacity(data.len() / 2);
    for (i, b) in data.iter().enumerate() {
        ascii.push(b.to_ascii_lowercase());
        if i % 2 == 0 && data.get(i + 1) == Some(&0) && *b != 0 {
            wide.push(b.to_ascii_lowercase());
        } else if i % 2 == 0 {
            wide.push(b'\n');
        }
    }
    let has = |hay: &[u8], n: &str| memchr::memmem::find(hay, n.as_bytes()).is_some();
    for (rev, w, why) in STRINGS {
        let needle: String = rev.chars().rev().collect();
        if has(&ascii, &needle) || has(&wide, &needle) {
            *score += w;
            if !why.is_empty() && !reasons.iter().any(|r| r == why) {
                reasons.push((*why).into());
            }
        }
    }
}

/// None when the file is not a Windows program or cannot be read.
pub fn judge(p: &Path) -> Option<Verdict> {
    let m = fs::metadata(p).ok()?;
    if !m.is_file() || m.len() > 40 << 20 || m.len() < 1024 {
        return None;
    }
    let mut data = vec![];
    fs::File::open(p).ok()?.take(40 << 20).read_to_end(&mut data).ok()?;
    let pe = PE::parse(&data).ok()?;
    let (mut score, mut reasons) = (0u32, vec![]);
    let mut add = |n: u32, why: &str, reasons: &mut Vec<String>| {
        score += n;
        if !reasons.iter().any(|r: &String| r == why) {
            reasons.push(why.into());
        }
    };

    // What it can do, from the functions it asks Windows for.
    let imp: Vec<String> = pe.imports.iter().map(|i| i.name.to_lowercase()).collect();
    // Prefix match: "loadlibrary" covers LoadLibraryA, LoadLibraryExW and the rest.
    let has = |n: &str| imp.iter().any(|x| x.starts_with(n));
    if has("writeprocessmemory") && (has("createremotethread") || has("ntcreatethreadex") || has("queueuserapc")) && has("virtualallocex") {
        add(3, "rules: injects code into other programs", &mut reasons);
    }
    if has("ntunmapviewofsection") || has("zwunmapviewofsection") {
        add(4, "rules: hollows out another program", &mut reasons);
    }
    // Interfaces hook the keyboard all the time; polling every key while watching which window
    // has focus, with no window of its own, is what loggers do.
    if has("getasynckeystate") && has("getforegroundwindow") && has("getwindowtext") && !has("createwindowex") {
        add(3, "rules: records the keyboard", &mut reasons);
    }
    if has("urldownloadtofile") || has("internetreadfile") && has("winexec") {
        add(2, "rules: downloads and runs files", &mut reasons);
    }
    if has("isdebuggerpresent") && has("checkremotedebuggerpresent") {
        add(1, "rules: hides from analysis", &mut reasons);
    }
    if has("cryptencrypt") && has("findfirstfile") && has("movefileex") {
        add(2, "rules: encrypts files in bulk", &mut reasons);
    }
    // A real program imports dozens of functions; a packed or hidden one only two or three.
    let real_imports = imp.len();
    if real_imports > 0 && real_imports <= 4 && has("getprocaddress") && has("loadlibrary") {
        add(2, "rules: hides which functions it uses", &mut reasons);
    }

    // How it is built.
    for s in &pe.sections {
        let name = String::from_utf8_lossy(&s.name).trim_end_matches('\0').to_lowercase();
        let (off, size) = (s.pointer_to_raw_data as usize, s.size_of_raw_data as usize);
        let body = data.get(off..off.saturating_add(size).min(data.len())).unwrap_or(&[]);
        let exec = s.characteristics & 0x2000_0000 != 0;
        let write = s.characteristics & 0x8000_0000 != 0;
        if [".vmp0", ".vmp1", ".themida", ".enigma1", ".aspack", ".adata", "mpress1", ".petite", ".nsp0"].contains(&name.as_str()) {
            add(3, "rules: packed with a tool that hides its contents", &mut reasons);
        } else if name.starts_with("upx") {
            add(2, "rules: packed with a tool that hides its contents", &mut reasons);
        }
        if exec && write {
            add(2, "rules: code that rewrites itself", &mut reasons);
        }
        if exec && body.len() > 4096 && entropy(body) > 7.4 {
            add(2, "rules: encrypted code", &mut reasons);
        }
    }

    find_strings(&data, &mut score, &mut reasons);
    reasons.retain(|r| r.starts_with("rules:"));
    Some(Verdict { score, reasons })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::MetadataExt;
    #[test]
    fn strings_add_up() {
        let (mut s, mut r) = (0, vec![]);
        let mut data = b"xx VSSADMIN Delete Shadows /all xx".to_vec();
        data.extend("api.telegram.org/bot".encode_utf16().flat_map(|c| c.to_le_bytes()));
        find_strings(&data, &mut s, &mut r);
        assert_eq!(s, 9);
        assert_eq!(r.len(), 2);
    }
    #[test]
    fn ordinary_programs_score_low() {
        for p in [r"C:\Windows\notepad.exe", r"C:\Windows\explorer.exe"] {
            let v = judge(Path::new(p)).unwrap();
            assert!(v.score < SUSPICIOUS, "{p}: {} {:?}", v.score, v.reasons);
        }
    }
    /// Every program on this PC: cargo test -p hisn-app live_rules -- --ignored --nocapture
    #[test]
    #[ignore]
    fn live_rules() {
        let home = std::env::var("USERPROFILE").unwrap();
        let roots = [r"C:\Program Files".to_string(), r"C:\Program Files (x86)".into(), format!(r"{home}\AppData"), format!(r"{home}\Downloads"), r"D:\".into()];
        let (mut n, mut flagged, mut unsigned) = (0, 0, 0);
        let mut stack: Vec<std::path::PathBuf> = roots.iter().map(Into::into).collect();
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
                if m.is_dir() && m.file_attributes() & 0x400 == 0 { stack.push(p); continue; }
                if !p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")) { continue; }
                n += 1;
                let signed = hisn::scan::trust(&p) == 0;
                if !signed { unsigned += 1; }
                if let Some(v) = judge(&p) { if v.score >= SUSPICIOUS { flagged += 1; println!("{} {} {} {:?}", if signed {"signed"} else {"UNSIGNED"}, v.score, p.display(), v.reasons); } }
            }
        }
        println!("{n} programs, {unsigned} unsigned, {flagged} scored >= {SUSPICIOUS}");
    }
}
