//! Session safety guard: standalone crash watchdog, journal restoration, and thermal/sensor fail-safe.
use crate::{
    guard::{self, Intent},
    journal::{self, Journal},
    power, procs,
    sensors::Telemetry,
    throttle,
};

pub const GPU_WARN_C: u32 = 83;
pub const GPU_REVERT_C: u32 = 85;
pub const CPU_REVERT_C: f64 = 90.0;

#[derive(Clone, Debug, PartialEq)]
pub enum ThermalAction {
    Ok,
    WarnGpuHot(u32),
    RevertGpuOverheat(u32),
    RevertCpuOverheat(f64),
    RevertSensorLost(&'static str),
}

/// Tracks whether sensors were previously readable during an active session so sudden
/// sensor failure triggers an immediate fail-safe revert.
#[derive(Default, Clone, Debug)]
pub struct ThermalMonitor {
    saw_gpu_temp: bool,
    saw_cpu_temp: bool,
    warned_gpu: bool,
}

impl ThermalMonitor {
    pub fn reset(&mut self) {
        self.saw_gpu_temp = false;
        self.saw_cpu_temp = false;
        self.warned_gpu = false;
    }

    pub fn check(&mut self, t: &Telemetry) -> ThermalAction {
        if let Some(gt) = t.gpu.temp_c {
            self.saw_gpu_temp = true;
            if gt >= GPU_REVERT_C {
                return ThermalAction::RevertGpuOverheat(gt);
            }
            if gt >= GPU_WARN_C && !self.warned_gpu {
                self.warned_gpu = true;
                return ThermalAction::WarnGpuHot(gt);
            }
        } else if self.saw_gpu_temp {
            return ThermalAction::RevertSensorLost("gpu_temp");
        }

        if let Some(ct) = t.cpu.temp_c {
            self.saw_cpu_temp = true;
            if ct >= CPU_REVERT_C {
                return ThermalAction::RevertCpuOverheat(ct);
            }
        } else if self.saw_cpu_temp {
            return ThermalAction::RevertSensorLost("cpu_temp");
        }

        ThermalAction::Ok
    }
}

/// Restores every process priority/EcoQoS/I/O/memory change and power plan recorded in `j`.
/// Returns how many background processes were restored.
pub fn restore_journal(j: &Journal) -> usize {
    let all = procs::snapshot();
    let mut n = 0;
    for e in j.throttled.iter().rev() {
        if let Some(p) = all.iter().find(|p| p.pid == e.pid && p.name == e.name) {
            if let Ok(h) = guard::open(p, Intent::Restore { created: e.created }, &|_| false, &[]) {
                throttle::revert(&h, e);
                n += 1;
            }
        }
    }
    for g in j.game_priorities.iter().rev() {
        if let Some(p) = all.iter().find(|p| p.pid == g.pid && p.name == g.name) {
            let _ = guard::restore_game_priority(p, g.created, g.orig_prior);
        }
    }
    if let Some(fn_saved) = &j.fan {
        let _ = crate::fans::restore(fn_saved);
    }
    if let Some(gp) = &j.gpu {
        let _ = crate::gpu::restore(gp);
    }
    if let Some(pw) = &j.power {
        let _ = power::restore(pw);
    }
    n
}

/// Entry point for the standalone `--boost-watchdog <parent_pid>` process.
/// Waits with zero polling until the parent exits; if a session journal is still active
/// (meaning the parent crashed or was force-killed), immediately restores everything.
pub fn run(parent_pid: u32) {
    guard::wait_exit(parent_pid);
    let j = journal::load();
    if j.active || !j.throttled.is_empty() || j.power.is_some() || j.gpu.is_some() || j.fan.is_some() || !j.game_priorities.is_empty() {
        let _ = restore_journal(&j);
        let _ = journal::clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sensors::{CpuReading, GpuReading};

    fn make_tel(gpu_c: Option<u32>, cpu_c: Option<f64>) -> Telemetry {
        Telemetry {
            gpu: GpuReading { temp_c: gpu_c, ..Default::default() },
            cpu: CpuReading { temp_c: cpu_c, ..Default::default() },
            ..Default::default()
        }
    }

    #[test]
    fn thermal_warns_at_83_and_reverts_at_85_gpu_and_90_cpu() {
        let mut m = ThermalMonitor::default();
        assert_eq!(m.check(&make_tel(Some(72), Some(68.0))), ThermalAction::Ok);
        assert_eq!(m.check(&make_tel(Some(83), Some(70.0))), ThermalAction::WarnGpuHot(83));
        // Warning does not spam repeatedly at 83°C
        assert_eq!(m.check(&make_tel(Some(84), Some(70.0))), ThermalAction::Ok);
        assert_eq!(m.check(&make_tel(Some(85), Some(70.0))), ThermalAction::RevertGpuOverheat(85));

        m.reset();
        assert_eq!(m.check(&make_tel(Some(70), Some(89.5))), ThermalAction::Ok);
        assert_eq!(m.check(&make_tel(Some(70), Some(90.0))), ThermalAction::RevertCpuOverheat(90.0));
    }

    #[test]
    fn thermal_reverts_on_sensor_loss() {
        let mut m = ThermalMonitor::default();
        assert_eq!(m.check(&make_tel(Some(65), None)), ThermalAction::Ok);
        // GPU temp suddenly disappears mid-session -> fail-safe revert!
        assert_eq!(m.check(&make_tel(None, None)), ThermalAction::RevertSensorLost("gpu_temp"));

        m.reset();
        assert_eq!(m.check(&make_tel(None, Some(60.0))), ThermalAction::Ok);
        assert_eq!(m.check(&make_tel(None, None)), ThermalAction::RevertSensorLost("cpu_temp"));
    }
}
