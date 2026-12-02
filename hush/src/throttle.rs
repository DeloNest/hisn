//! Efficiency mode for background apps, the same thing Task Manager does:
//! lower priority plus EcoQoS, so Windows prefers the game for CPU time and fast cores.
//! Nothing is closed or suspended, and every change is recorded so it can be undone.
use crate::guard::{self, Handle};
use serde::{Deserialize, Serialize};
use std::{ffi::c_void, mem::size_of};
use windows_sys::Win32::System::Threading::{
    GetPriorityClass, GetProcessInformation, ProcessPowerThrottling, SetPriorityClass, SetProcessInformation, ABOVE_NORMAL_PRIORITY_CLASS,
    BELOW_NORMAL_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    PROCESS_POWER_THROTTLING_STATE,
};

/// Apps that are safe to slow down while playing. Voice chat, music, capture and overlays are left alone.
pub const CATEGORIES: &[(&str, &[&str])] = &[
    ("browsers", &["chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "arc.exe", "zen.exe", "librewolf.exe", "waterfox.exe", "thorium.exe", "floorp.exe", "browser.exe"]),
    ("sync", &["onedrive.exe", "dropbox.exe", "googledrivefs.exe", "icloudservices.exe", "iclouddrive.exe", "megasync.exe", "pcloud.exe", "nextcloud.exe", "boxsync.exe", "syncthing.exe", "cloud-drive-ui.exe", "seafile-applet.exe"]),
    ("updaters", &[
        "googleupdate.exe", "microsoftedgeupdate.exe", "adobearm.exe", "adobe desktop service.exe", "ccxprocess.exe", "coresync.exe", "adobeipcbroker.exe",
        "creative cloud.exe", "acrotray.exe", "jusched.exe", "softwareupdate.exe", "widgets.exe", "widgetservice.exe", "phoneexperiencehost.exe",
        "crossdeviceresume.exe", "msteamsupdate.exe", "officeclicktorun.exe", "filecoauth.exe", "msoia.exe", "update.exe",
    ]),
    ("work", &["slack.exe", "notion.exe", "olk.exe", "outlook.exe", "code.exe", "figma.exe", "postman.exe", "obsidian.exe", "winword.exe", "excel.exe", "powerpnt.exe", "onenote.exe", "evernote.exe", "todoist.exe", "clickup.exe"]),
];

pub fn category_of(lname: &str) -> Option<&'static str> {
    CATEGORIES.iter().find(|(_, n)| n.contains(&lname)).map(|(c, _)| *c)
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Entry {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub created: u64,
    pub prior: u32,
    /// Power throttling state before we changed it.
    pub ctl: u32,
    pub state: u32,
    pub lowered: bool,
}

fn get_throttle(h: &Handle) -> Option<(u32, u32)> {
    let mut s = PROCESS_POWER_THROTTLING_STATE { Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION, ControlMask: 0, StateMask: 0 };
    let ok = unsafe { GetProcessInformation(h.raw(), ProcessPowerThrottling, &mut s as *mut _ as *mut c_void, size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32) };
    (ok != 0).then_some((s.ControlMask, s.StateMask))
}
fn set_throttle(h: &Handle, ctl: u32, state: u32) -> bool {
    let s = PROCESS_POWER_THROTTLING_STATE { Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION, ControlMask: ctl, StateMask: state };
    unsafe { SetProcessInformation(h.raw(), ProcessPowerThrottling, &s as *const _ as *const c_void, size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32) != 0 }
}

/// Reads what is there now; nothing changes yet. Save the entry first, then call `apply`.
pub fn prepare(h: &Handle, name: &str, path: &str, pid: u32) -> Result<Entry, String> {
    let created = guard::created(h)?;
    let prior = unsafe { GetPriorityClass(h.raw()) };
    let (ctl, state) = get_throttle(h).unwrap_or((0, 0));
    let lowered = prior == NORMAL_PRIORITY_CLASS || prior == ABOVE_NORMAL_PRIORITY_CLASS;
    Ok(Entry { pid, name: name.into(), path: path.into(), created, prior, ctl, state, lowered })
}

pub fn apply(h: &Handle, e: &Entry) -> Result<(), String> {
    let p = !e.lowered || unsafe { SetPriorityClass(h.raw(), BELOW_NORMAL_PRIORITY_CLASS) } != 0;
    let q = set_throttle(h, PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_EXECUTION_SPEED);
    if !p && !q {
        return Err("refused".into());
    }
    Ok(())
}

pub fn revert(h: &Handle, e: &Entry) {
    // If the app changed its own priority meanwhile, its choice wins.
    if e.lowered && unsafe { GetPriorityClass(h.raw()) } == BELOW_NORMAL_PRIORITY_CLASS {
        unsafe { SetPriorityClass(h.raw(), e.prior) };
    }
    set_throttle(h, e.ctl, e.state);
}
