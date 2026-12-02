//! What is holding a game back, from Windows performance counters (the same numbers Task
//! Manager shows). Counters are read by name; no process is opened.
use crate::{reg, util::*};
use serde::Serialize;
use std::{collections::HashMap, mem::size_of, ptr::null};
use windows_sys::Win32::System::{
    Performance::{
        PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW, PdhOpenQueryW, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_FMT_LARGE,
    },
    SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
};

const PDH_MORE_DATA: u32 = 0x800007D2;
const PDH_FMT_NOCAP100: u32 = 0x8000;

#[derive(Serialize, Clone, Debug, Default)]
pub struct Sample {
    /// 3D engine load caused by the game, percent.
    pub gpu_game: f64,
    /// 3D engine load from everything, percent.
    pub gpu_all: f64,
    pub cpu: f64,
    /// Busiest logical core, percent: games are often held back by one thread.
    pub core_max: f64,
    pub vram_game: u64,
    pub vram_total: u64,
    pub ram: u32,
    /// CPU speed as a percent of its rated (base) clock; above 100 is boost. 0 when unknown.
    pub cpu_speed: f64,
    /// Background programs using the most CPU, percent of the whole CPU.
    pub top: Vec<(String, f64)>,
}

pub struct Sampler {
    q: isize,
    gpu: isize,
    gmem: isize,
    cores: isize,
    procs: isize,
    speed: isize,
    threads: f64,
    vram_total: u64,
}

impl Drop for Sampler {
    fn drop(&mut self) {
        unsafe { PdhCloseQuery(self.q as _) };
    }
}

fn add(q: isize, path: &str) -> Option<isize> {
    let mut c = 0isize;
    (unsafe { PdhAddEnglishCounterW(q as _, wide(path).as_ptr(), 0, &mut c as *mut isize as _) } == 0).then_some(c)
}

/// (instance name, value) for every instance of a wildcard counter.
fn read(c: isize, fmt: u32) -> Vec<(String, f64, i64)> {
    let (mut size, mut count) = (0u32, 0u32);
    unsafe {
        if PdhGetFormattedCounterArrayW(c as _, fmt, &mut size, &mut count, std::ptr::null_mut()) != PDH_MORE_DATA || size == 0 {
            return vec![];
        }
        // u64 storage keeps the items aligned.
        let mut buf = vec![0u64; (size as usize).div_ceil(8) + 1];
        let items = buf.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W;
        if PdhGetFormattedCounterArrayW(c as _, fmt, &mut size, &mut count, items) != 0 {
            return vec![];
        }
        (0..count as usize)
            .filter_map(|i| {
                let it = &*items.add(i);
                if it.FmtValue.CStatus > 1 {
                    return None;
                }
                let mut n = 0;
                while *it.szName.add(n) != 0 {
                    n += 1;
                }
                let name = String::from_utf16_lossy(std::slice::from_raw_parts(it.szName, n));
                let (d, l) = if fmt & PDH_FMT_LARGE != 0 { (0.0, it.FmtValue.Anonymous.largeValue) } else { (it.FmtValue.Anonymous.doubleValue, 0) };
                Some((name, d, l))
            })
            .collect()
    }
}

/// "pid_1234_luid_..._engtype_3D" -> 1234
fn pid_of(instance: &str) -> Option<u32> {
    instance.strip_prefix("pid_")?.split('_').next()?.parse().ok()
}

/// Dedicated memory of the largest graphics card, from its driver's registry entry.
fn vram_total() -> u64 {
    let base = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
    reg::subkeys(reg::HKLM, base).iter().filter_map(|k| reg::qword(reg::HKLM, &format!("{base}\\{k}"), "HardwareInformation.qwMemorySize")).max().unwrap_or(0)
}

impl Sampler {
    pub fn new() -> Option<Self> {
        let mut q = 0isize;
        if unsafe { PdhOpenQueryW(null(), 0, &mut q as *mut isize as _) } != 0 {
            return None;
        }
        let s = Sampler {
            q,
            gpu: add(q, r"\GPU Engine(*)\Utilization Percentage").unwrap_or(0),
            gmem: add(q, r"\GPU Process Memory(*)\Dedicated Usage").unwrap_or(0),
            cores: add(q, r"\Processor(*)\% Processor Time")?,
            procs: add(q, r"\Process(*)\% Processor Time").unwrap_or(0),
            speed: add(q, r"\Processor Information(_Total)\% Processor Performance").unwrap_or(0),
            threads: std::thread::available_parallelism().map(|n| n.get() as f64).unwrap_or(1.0),
            vram_total: vram_total(),
        };
        // Rates need two readings; the first one only sets the baseline.
        unsafe { PdhCollectQueryData(s.q as _) };
        Some(s)
    }

    /// `game_names` are lower-case executable names without ".exe", to leave out of the background list.
    pub fn sample(&mut self, game_pids: &[u32], game_names: &[String]) -> Option<Sample> {
        if unsafe { PdhCollectQueryData(self.q as _) } != 0 {
            return None;
        }
        let mut s = Sample { vram_total: self.vram_total, ..Default::default() };
        if self.gpu != 0 {
            // Like Task Manager: add up each engine across processes, then the busiest engine
            // is the card's load. DirectX 12 games often draw on "graphics_1", not "3D".
            let mut all: HashMap<String, f64> = HashMap::new();
            let mut game: HashMap<String, f64> = HashMap::new();
            for (n, v, _) in read(self.gpu, PDH_FMT_DOUBLE) {
                let Some(engine) = n.find("_luid_").map(|i| n[i..].to_lowercase()) else { continue };
                *all.entry(engine.clone()).or_default() += v;
                if pid_of(&n).is_some_and(|p| game_pids.contains(&p)) {
                    *game.entry(engine).or_default() += v;
                }
            }
            s.gpu_all = all.values().fold(0.0f64, |a, b| a.max(*b)).min(100.0);
            s.gpu_game = game.values().fold(0.0f64, |a, b| a.max(*b)).min(100.0);
        }
        if self.gmem != 0 {
            s.vram_game = read(self.gmem, PDH_FMT_LARGE).into_iter().filter(|(n, _, _)| pid_of(n).is_some_and(|p| game_pids.contains(&p))).map(|(_, _, l)| l.max(0) as u64).sum();
        }
        for (n, v, _) in read(self.cores, PDH_FMT_DOUBLE) {
            if n == "_Total" {
                s.cpu = v;
            } else {
                s.core_max = s.core_max.max(v);
            }
        }
        if self.procs != 0 {
            let mut by: HashMap<String, f64> = HashMap::new();
            for (n, v, _) in read(self.procs, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100) {
                let base = n.split('#').next().unwrap_or(&n).to_string();
                let l = base.to_lowercase();
                if l == "_total" || l == "idle" || game_names.contains(&l) {
                    continue;
                }
                *by.entry(base).or_default() += v / self.threads;
            }
            let mut top: Vec<(String, f64)> = by.into_iter().filter(|(_, v)| *v >= 2.0).collect();
            top.sort_by(|a, b| b.1.total_cmp(&a.1));
            top.truncate(3);
            s.top = top.into_iter().map(|(n, v)| (n, (v * 10.0).round() / 10.0)).collect();
        }
        if self.speed != 0 {
            s.cpu_speed = read(self.speed, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100).first().map_or(0.0, |x| x.1);
        }
        let mut m: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
        m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        unsafe { GlobalMemoryStatusEx(&mut m) };
        s.ram = m.dwMemoryLoad;
        Some(s)
    }
}

/// What is holding the game back, judged over a few seconds of samples.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Limit {
    /// The graphics card is fully busy: lower graphics settings or resolution.
    Gpu,
    /// One core or the whole CPU is saturated.
    Cpu,
    /// The CPU runs below its rated speed under load: heat or a power limit.
    Throttle,
    /// The game's graphics memory is close to the card's limit.
    Vram,
    Ram,
    /// Nothing is saturated and the card is busy: a healthy balance.
    None,
    /// Nothing is saturated and the card is mostly idle: quality can go up, or frames are capped.
    Headroom,
    /// The game is not drawing: minimised, loading or in the background.
    Idle,
}

pub fn judge(window: &[Sample]) -> Option<(Limit, Sample)> {
    if window.is_empty() {
        return None;
    }
    let n = window.len() as f64;
    let avg = |f: fn(&Sample) -> f64| window.iter().map(f).sum::<f64>() / n;
    let last = window.last()?.clone();
    let a = Sample {
        gpu_game: avg(|s| s.gpu_game),
        gpu_all: avg(|s| s.gpu_all),
        cpu: avg(|s| s.cpu),
        core_max: avg(|s| s.core_max),
        vram_game: last.vram_game,
        vram_total: last.vram_total,
        ram: last.ram,
        cpu_speed: avg(|s| s.cpu_speed),
        top: last.top,
    };
    // Below 80% of the rated clock while busy is not power saving: it is heat or a power limit.
    let throttled = a.cpu_speed > 0.0 && a.cpu_speed < 80.0 && (a.cpu >= 40.0 || a.core_max >= 80.0);
    let vram = a.vram_total > 0 && a.vram_game as f64 >= a.vram_total as f64 * 0.95;
    let limit = if a.gpu_all >= 92.0 && vram {
        Limit::Vram
    } else if a.gpu_all >= 92.0 {
        Limit::Gpu
    } else if throttled {
        Limit::Throttle
    } else if a.cpu >= 90.0 || a.core_max >= 95.0 {
        Limit::Cpu
    } else if vram {
        Limit::Vram
    } else if a.ram >= 92 {
        Limit::Ram
    } else if a.gpu_game < 5.0 && a.gpu_all > 0.0 {
        // GPU counters work, yet the game draws nothing: minimised, loading or in the background.
        Limit::Idle
    } else if a.gpu_game < 65.0 {
        Limit::Headroom
    } else {
        Limit::None
    };
    Some((limit, a))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_instances() {
        assert_eq!(pid_of("pid_18860_luid_0x00000000_0x0000B08E_phys_0_eng_0_engtype_3D"), Some(18860));
        assert_eq!(pid_of("_Total"), None);
    }

    #[test]
    fn judges() {
        let s = |g: f64, c: f64, core: f64| Sample { gpu_game: g, gpu_all: g, cpu: c, core_max: core, vram_total: 6 << 30, vram_game: 4 << 30, ram: 50, ..Default::default() };
        assert_eq!(judge(&[s(99.0, 30.0, 60.0)]).unwrap().0, Limit::Gpu);
        assert_eq!(judge(&[s(60.0, 40.0, 99.0)]).unwrap().0, Limit::Cpu);
        assert_eq!(judge(&[s(50.0, 30.0, 60.0)]).unwrap().0, Limit::Headroom);
        assert_eq!(judge(&[s(80.0, 30.0, 60.0)]).unwrap().0, Limit::None);
        assert_eq!(judge(&[s(2.0, 5.0, 20.0)]).unwrap().0, Limit::Idle);
        let mut hot = s(60.0, 70.0, 90.0);
        hot.cpu_speed = 55.0;
        assert_eq!(judge(&[hot.clone()]).unwrap().0, Limit::Throttle);
        hot.cpu_speed = 120.0;
        assert_ne!(judge(&[hot]).unwrap().0, Limit::Throttle);
        let mut bg = s(0.0, 30.0, 70.0);
        bg.gpu_all = 20.0;
        assert_eq!(judge(&[bg]).unwrap().0, Limit::Idle);
    }

    #[test]
    fn samples_live() {
        let mut p = Sampler::new().expect("pdh");
        std::thread::sleep(std::time::Duration::from_millis(1200));
        let s = p.sample(&[], &[]).expect("sample");
        eprintln!("{s:?}");
        assert!(s.cpu >= 0.0 && s.ram > 0);
    }
}
