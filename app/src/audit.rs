//! Where malware hides once it is in: programs that start with Windows, programs running from
//! temporary folders, and a tampered hosts file. Defender's quick scan covers known threats;
//! this looks for the habits of unknown ones. Read only: nothing changes without the user.
use crate::safe;
use hisn::scan::trust;
use serde::Serialize;
use std::{
    collections::HashMap,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
};

const NO_WINDOW: u32 = 0x0800_0000;
const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const RUN_WOW: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";

#[derive(Serialize, Clone, Debug)]
pub struct Startup {
    /// "run_user", "run_machine", "folder_user", "folder_machine" or "task".
    pub source: &'static str,
    /// Value name, file name or task path.
    pub name: String,
    pub command: String,
    pub exe: Option<PathBuf>,
}
impl Startup {
    /// Stable identity, used to notice new entries.
    pub fn id(&self) -> String {
        format!("{}:{}", self.source, self.name).to_lowercase()
    }
}

fn env(var: &str) -> PathBuf {
    std::env::var_os(var).map(PathBuf::from).unwrap_or_default()
}
/// %SystemRoot% and friends, the way Windows expands them.
fn expand(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('%') {
            Some(j) => {
                let name = &after[..j];
                match std::env::var(name) {
                    Ok(v) if !name.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[j + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}
/// The program a command line starts: quoted, or up to the first ".exe".
pub fn exe_of(cmd: &str) -> Option<PathBuf> {
    let c = expand(cmd.trim());
    let path = if let Some(r) = c.strip_prefix('"') {
        r.split('"').next()?.to_string()
    } else {
        let l = c.to_lowercase();
        match l.find(".exe") {
            Some(i) => c[..i + 4].to_string(),
            None => c.split_whitespace().next()?.to_string(),
        }
    };
    let p = PathBuf::from(path.trim());
    if p.is_absolute() {
        return Some(p);
    }
    // "rundll32 x.dll" and the like: Windows looks in System32.
    let name = if p.extension().is_none() { p.with_extension("exe") } else { p };
    let sys = env("SystemRoot").join("System32").join(&name);
    // Found on PATH at run time (powershell.exe): the bare name still says what it is.
    Some(if sys.exists() { sys } else { name })
}

fn lnk_targets(files: &[PathBuf]) -> HashMap<PathBuf, String> {
    if files.is_empty() {
        return HashMap::new();
    }
    // One PowerShell for all shortcuts; paths go in through an environment variable, never into the script.
    let list = files.iter().map(|f| f.to_string_lossy()).collect::<Vec<_>>().join("|");
    // No double quotes inside: they do not survive the trip through the command line.
    let script = "$s=New-Object -ComObject WScript.Shell; foreach($f in $env:HISN_LNKS.Split([char]124)){ $l=$s.CreateShortcut($f); $f + [char]9 + [char]34 + $l.TargetPath + [char]34 + ' ' + $l.Arguments }";
    let o = Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", script]).env("HISN_LNKS", list).creation_flags(NO_WINDOW).output();
    let mut m = HashMap::new();
    if let Ok(o) = o {
        for l in String::from_utf8_lossy(&o.stdout).lines() {
            if let Some((f, t)) = l.split_once('\t') {
                m.insert(PathBuf::from(f), t.trim().to_string());
            }
        }
    }
    m
}

fn tasks() -> Vec<Startup> {
    // Windows' own tasks live under \Microsoft\; everything else was added by a program.
    let script = "Get-ScheduledTask -EA SilentlyContinue | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\\Microsoft\\*' } | ForEach-Object { $a = $_.Actions | Where-Object { $_.Execute } | Select-Object -First 1; if ($a) { \"$($_.TaskPath)$($_.TaskName)`t$($a.Execute) $($a.Arguments)\" } }";
    let Ok(o) = Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", script]).creation_flags(NO_WINDOW).output() else { return vec![] };
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .filter_map(|l| {
            let (name, cmd) = l.split_once('\t')?;
            Some(Startup { source: "task", name: name.trim().into(), command: cmd.trim().into(), exe: exe_of(cmd) })
        })
        .collect()
}

/// Everything set to start with Windows. Tasks cost a PowerShell call, so they are optional.
pub fn startups(with_tasks: bool) -> Vec<Startup> {
    use hisn::reg::{values, HKCU, HKLM};
    let mut out = vec![];
    for (root, sub, src) in [(HKCU, RUN, "run_user"), (HKCU, RUN_ONCE, "run_user"), (HKLM, RUN, "run_machine"), (HKLM, RUN_ONCE, "run_machine"), (HKLM, RUN_WOW, "run_machine")] {
        for (name, cmd) in values(root, sub) {
            out.push(Startup { source: src, exe: exe_of(&cmd), name, command: cmd });
        }
    }
    let folders = [
        (env("APPDATA").join(r"Microsoft\Windows\Start Menu\Programs\Startup"), "folder_user"),
        (env("ProgramData").join(r"Microsoft\Windows\Start Menu\Programs\StartUp"), "folder_machine"),
    ];
    let mut files = vec![];
    for (dir, src) in &folders {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("desktop.ini")) || !p.is_file() {
                continue;
            }
            files.push((p, *src));
        }
    }
    let lnks: Vec<PathBuf> = files.iter().filter(|(p, _)| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("lnk"))).map(|(p, _)| p.clone()).collect();
    let targets = lnk_targets(&lnks);
    for (p, src) in files {
        let cmd = targets.get(&p).cloned().unwrap_or_else(|| format!("\"{}\"", p.to_string_lossy()));
        out.push(Startup { source: src, name: p.to_string_lossy().into(), exe: exe_of(&cmd).or(Some(p.clone())), command: cmd });
    }
    if with_tasks {
        out.extend(tasks());
    }
    out
}

/// Cheap identities for change detection: registry and folders only.
pub fn startup_ids() -> Vec<String> {
    use hisn::reg::{values, HKCU, HKLM};
    let mut ids = vec![];
    for (root, sub, src) in [(HKCU, RUN, "run_user"), (HKCU, RUN_ONCE, "run_user"), (HKLM, RUN, "run_machine"), (HKLM, RUN_ONCE, "run_machine"), (HKLM, RUN_WOW, "run_machine")] {
        for (name, _) in values(root, sub) {
            ids.push(format!("{src}:{name}").to_lowercase());
        }
    }
    for (dir, src) in [(env("APPDATA").join(r"Microsoft\Windows\Start Menu\Programs\Startup"), "folder_user"), (env("ProgramData").join(r"Microsoft\Windows\Start Menu\Programs\StartUp"), "folder_machine")] {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if !e.file_name().eq_ignore_ascii_case("desktop.ini") {
                ids.push(format!("{src}:{}", e.path().to_string_lossy()).to_lowercase());
            }
        }
    }
    ids
}

/// Folders anyone (or any program) can write to without asking. Installed software lives
/// elsewhere; per-user installs under AppData\Local\Programs are left out on purpose.
fn writable(p: &Path) -> bool {
    let k = hisn::util::dir_key(p);
    let starts = |d: PathBuf| !d.as_os_str().is_empty() && k.starts_with(&hisn::util::dir_key(&d));
    let local = env("LOCALAPPDATA");
    if starts(local.join("Programs")) || starts(local.join(r"Microsoft\WindowsApps")) {
        return false;
    }
    starts(env("APPDATA")) || starts(local) || starts(env("TEMP")) || starts(env("ProgramData")) || starts(env("PUBLIC")) || starts(env("USERPROFILE").join("Downloads"))
}
fn in_temp(p: &Path) -> bool {
    let k = hisn::util::dir_key(p);
    let t = env("TEMP");
    (!t.as_os_str().is_empty() && k.starts_with(&hisn::util::dir_key(&t))) || k.contains(r"\windows\temp\")
}

/// Warning signs of one startup entry; empty when it looks ordinary.
pub fn judge(s: &Startup) -> Vec<String> {
    let mut r = vec![];
    let cmd = s.command.to_lowercase();
    let Some(exe) = &s.exe else { return r };
    let host = exe.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    match host.as_str() {
        "powershell.exe" | "pwsh.exe" => {
            if ["-enc", "-e ", "frombase64", "-w hidden", "-windowstyle hidden", "-window hidden", "iex", "invoke-expression", "downloadstring", "invoke-webrequest", "iwr "].iter().any(|x| cmd.contains(x)) {
                r.push("startup: hidden or encoded PowerShell".into());
            }
        }
        "mshta.exe" => r.push("startup: mshta".into()),
        "wscript.exe" | "cscript.exe" | "cmd.exe" | "rundll32.exe" | "regsvr32.exe" => {
            // The script or library it runs is what matters.
            let arg = expand(&s.command);
            let env_dirs = [env("APPDATA"), env("LOCALAPPDATA"), env("TEMP"), env("PUBLIC"), env("ProgramData")];
            let al = arg.to_lowercase();
            if env_dirs.iter().any(|d| !d.as_os_str().is_empty() && al.contains(&d.to_string_lossy().to_lowercase())) {
                r.push(format!("startup: {host} runs a file from a user folder"));
            }
        }
        _ => {
            if !exe.exists() {
                return r;
            }
            // Our own builds (Hisn, Hush) are unsigned local installs.
            if ["hisn-app.exe", "hush-app.exe", "hisnhush-app.exe", "hisn.exe", "hush.exe"].contains(&host.as_str()) {
                return r;
            }
            if in_temp(exe) {
                r.push("startup: from a temporary folder".into());
            } else if writable(exe) && ["exe", "scr", "com"].contains(&exe.extension().unwrap_or_default().to_string_lossy().to_lowercase().as_str()) && trust(exe) != 0 {
                r.push("startup: unsigned program in a user folder".into());
            }
            let (_, sig) = hisn::scan::signals(exe);
            r.extend(sig.into_iter().filter(|x| !x.contains("unsigned")));
        }
    }
    r
}

/// Programs running right now from a temporary or download folder without a signature.
/// Results per file are remembered, so each one is checked once per session.
pub fn odd_processes() -> Vec<(PathBuf, Vec<String>)> {
    static SEEN: Mutex<Option<HashMap<PathBuf, bool>>> = Mutex::new(None);
    let mut g = SEEN.lock().unwrap();
    let seen = g.get_or_insert_with(HashMap::new);
    let me = std::env::current_exe().ok();
    let mut out = vec![];
    for p in hisn::procs::snapshot() {
        let lname = p.lname();
        let Some(path) = p.path else { continue };
        if Some(&path) == me.as_ref() || hisn::proc_guard::protected(&lname) {
            continue;
        }
        let odd = *seen.entry(path.clone()).or_insert_with(|| {
            let k = hisn::util::dir_key(&path);
            let risky = in_temp(&path) || k.starts_with(&hisn::util::dir_key(&env("USERPROFILE").join("Downloads"))) || k.starts_with(&hisn::util::dir_key(&env("PUBLIC")));
            risky && path.is_file() && trust(&path) != 0
        });
        if odd && !out.iter().any(|(x, _): &(PathBuf, Vec<String>)| *x == path) {
            out.push((path, vec!["running: unsigned, from a temporary or download folder".into()]));
        }
    }
    out
}

/// Lines in the hosts file that block security updates or send well-known sites elsewhere.
pub fn hosts() -> Vec<String> {
    let f = env("SystemRoot").join(r"System32\drivers\etc\hosts");
    let Ok(t) = std::fs::read_to_string(f) else { return vec![] };
    // Blocking telemetry is a privacy choice; blocking updates and security is what malware does.
    const SECURITY: &[&str] = &["windowsupdate", "update.microsoft", "download.microsoft", "defender", "wdcp", "smartscreen", "msftncsi", "malwarebytes", "kaspersky", "avast", "avg.com", "eset.com", "bitdefender", "norton", "mcafee", "virustotal"];
    const POPULAR: &[&str] = &["google", "facebook", "paypal", "apple", "amazon", "steam", "epicgames", "discord", "instagram", "x.com", "twitter", "bank"];
    let mut out = vec![];
    for l in t.lines() {
        let l = l.split('#').next().unwrap_or("").trim();
        let mut it = l.split_whitespace();
        let (Some(ip), Some(_)) = (it.next(), l.split_whitespace().nth(1)) else { continue };
        let loopback = ip.starts_with("127.") || ip == "0.0.0.0" || ip == "::1" || ip == "::";
        for host in l.split_whitespace().skip(1) {
            let h = host.to_lowercase();
            if h == "localhost" {
                continue;
            }
            if loopback && SECURITY.iter().any(|x| h.contains(x)) {
                out.push(format!("hosts: blocks {}", safe(&h)));
            } else if !loopback && (POPULAR.iter().any(|x| h.contains(x)) || SECURITY.iter().any(|x| h.contains(x))) {
                out.push(format!("hosts: redirects {} to {}", safe(&h), safe(ip)));
            }
        }
    }
    out.truncate(10);
    out
}

/// Takes an entry out of startup where the user's rights allow it, reversibly when possible.
pub fn disable(s: &Startup) -> Result<String, String> {
    match s.source {
        "run_user" => {
            for sub in [RUN, RUN_ONCE] {
                if hisn::reg::values(hisn::reg::HKCU, sub).iter().any(|(n, _)| *n == s.name) {
                    hisn::reg::delete(sub, &s.name)?;
                }
            }
            Ok("أُزيل من بدء التشغيل.".into())
        }
        "folder_user" => {
            hisn::quarantine::add(Path::new(&s.name), "أُزيل من بدء التشغيل بطلبك").map_err(|e| e.to_string())?;
            Ok("نُقل الاختصار إلى الحجر، فلن يبدأ مع Windows. تقدر تسترجعه.".into())
        }
        "task" => {
            let o = Command::new("schtasks.exe").args(["/Change", "/TN", &s.name, "/DISABLE"]).creation_flags(NO_WINDOW).output().map_err(|e| e.to_string())?;
            if o.status.success() {
                Ok("عُطّلت المهمة المجدولة. تقدر تعيد تفعيلها من «جدولة المهام».".into())
            } else {
                Err("المهمة أنشأها برنامج بصلاحيات أعلى، فلا نقدر نعطّلها. افتح «جدولة المهام» كمسؤول.".into())
            }
        }
        _ => {
            let _ = Command::new("explorer.exe").arg("ms-settings:startupapps").spawn();
            Err("هذا الإدخال لكل المستخدمين ويحتاج صلاحيات مسؤول. فتحنا لك إعدادات بدء التشغيل لتطفئه من هناك.".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_the_program_in_a_command() {
        assert_eq!(exe_of(r#""C:\Program Files\X\x.exe" --tray"#), Some(PathBuf::from(r"C:\Program Files\X\x.exe")));
        assert_eq!(exe_of(r"C:\Tools\y.exe -min"), Some(PathBuf::from(r"C:\Tools\y.exe")));
        assert!(exe_of("rundll32.exe shell32.dll,Control_RunDLL").is_some_and(|p| p.ends_with("rundll32.exe")));
    }
    #[test]
    fn flags_hidden_powershell() {
        let s = Startup { source: "run_user", name: "x".into(), command: "powershell.exe -w hidden -enc AAAA".into(), exe: exe_of("powershell.exe") };
        assert!(!judge(&s).is_empty());
        let ok = Startup { source: "run_user", name: "y".into(), command: r"C:\Windows\explorer.exe".into(), exe: Some(PathBuf::from(r"C:\Windows\explorer.exe")) };
        assert!(judge(&ok).is_empty());
    }
    /// Prints what this PC has; run by hand: cargo test -p hisn-app live_audit -- --ignored --nocapture
    #[test]
    #[ignore]
    fn live_audit() {
        for s in startups(true) {
            println!("{} | {} | {:?} | {:?}", s.source, s.name, s.exe, judge(&s));
        }
        println!("processes: {:?}", odd_processes());
        println!("hosts: {:?}", hosts());
    }
}
