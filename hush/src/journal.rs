//! Everything a game session changed, written to disk before each change.
//! If Hush or Windows stops mid-session, the next start puts it all back.
use crate::{fans, gpu, power, throttle, util::*};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GamePriorityEntry {
    pub pid: u32,
    pub name: String,
    pub created: u64,
    pub orig_prior: u32,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct Journal {
    pub active: bool,
    pub started: u64,
    pub power: Option<power::Saved>,
    pub gpu: Option<gpu::SavedGpu>,
    pub fan: Option<fans::SavedFan>,
    pub throttled: Vec<throttle::Entry>,
    pub game_priorities: Vec<GamePriorityEntry>,
}

fn file() -> Res<PathBuf> {
    Ok(state()?.join("journal.json"))
}
pub fn load() -> Journal {
    file().and_then(|f| load_json(&f)).unwrap_or_default()
}
pub fn save(j: &Journal) -> Res<()> {
    let _l = lock();
    save_json(&file()?, j)
}
pub fn clear() -> Res<()> {
    let _l = lock();
    match std::fs::remove_file(file()?) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}
