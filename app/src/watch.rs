//! Event-driven watching of the user's folders and other drives: no polling.
use crate::{log_at as log, system};
use hisn::util::*;
use notify::{event::ModifyKind, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::mpsc::{channel, RecvTimeoutError},
    time::{Duration, Instant, SystemTime},
};
use tauri::AppHandle;

pub struct Watch(#[allow(dead_code)] RecommendedWatcher); // dropping it stops the worker

const QUIET: Duration = Duration::from_secs(3);
const MAX_WAIT: Duration = Duration::from_secs(60);

/// ACL edits (Hisn makes them itself) also arrive as modifications; a recent write time tells them apart.
fn relevant(e: &EventKind, p: &Path) -> bool {
    match e {
        EventKind::Create(_) | EventKind::Modify(ModifyKind::Name(_)) => true,
        EventKind::Modify(_) => std::fs::metadata(p).is_ok_and(|m| {
            m.is_file() && m.modified().is_ok_and(|t| SystemTime::now().duration_since(t).map_or(true, |d| d < Duration::from_secs(120)))
        }),
        _ => false,
    }
}

pub fn start(app: AppHandle, roots: &[PathBuf]) -> Res<Watch> {
    let (tx, rx) = channel::<Option<PathBuf>>();
    let mut w = notify::recommended_watcher(move |r: notify::Result<Event>| match r {
        Ok(e) => {
            if e.need_rescan() {
                let _ = tx.send(None);
            }
            for p in e.paths {
                if relevant(&e.kind, &p) {
                    let _ = tx.send(Some(p));
                }
            }
        }
        Err(_) => {
            let _ = tx.send(None);
        }
    })
    .map_err(|e| e.to_string())?;
    for z in roots {
        if let Err(e) = w.watch(z, RecursiveMode::Recursive) {
            // One missing folder must not leave the other zones unwatched.
            log(&app, "warn", &format!("تعذّرت مراقبة المجلد: {}", crate::safe(&e.to_string())), z);
        }
    }
    std::thread::spawn(move || {
        let mut pending: HashSet<PathBuf> = HashSet::new();
        let mut first = None::<Instant>;
        loop {
            match rx.recv_timeout(QUIET) {
                Ok(x) => {
                    first.get_or_insert_with(Instant::now);
                    if let Some(p) = x {
                        pending.insert(p);
                    }
                    if first.is_some_and(|f| f.elapsed() < MAX_WAIT) {
                        continue;
                    }
                }
                Err(RecvTimeoutError::Timeout) if first.is_none() => continue,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            first = None;
            // While a game runs, still lock unsigned downloaded .exe files immediately;
            // only defer heavy Defender per-file scans until the game ends.
            if system::gaming(&app) {
                for p in &pending {
                    if p.is_file() && system::wants(&app, p) {
                        system::quick_lock_if_stranger(&app, p);
                    }
                }
                while system::gaming(&app) {
                    std::thread::sleep(Duration::from_secs(10));
                }
            }
            // Process in batches of 200 without dropping the rest of a large archive extraction.
            let batch: Vec<PathBuf> = pending.iter().take(200).cloned().collect();
            for p in &batch {
                pending.remove(p);
            }
            if !pending.is_empty() {
                first = Some(Instant::now());
            }
            let items: Vec<PathBuf> = batch.into_iter().filter(|p| p.is_file() && system::wants(&app, p)).collect();
            for p in items {
                if system::on_file(&app, &p).is_err() {
                    // Often still locked by the program writing it: try once more.
                    std::thread::sleep(QUIET);
                    if p.exists() {
                        let _ = system::on_file(&app, &p);
                    }
                }
            }
        }
    });
    Ok(Watch(w))
}
