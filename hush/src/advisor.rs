//! Innovative features (Stage 5):
//! 1. A/B Lab: compares 3 baseline vs 3 candidate runs and keeps an option only if gain > jitter.
//! 2. Game Settings Advisor: non-destructive FSR/NIS/Shadow/VSync advice tailored to detected GPU.
//! 3. Post-game comparison report vs previous session.
use crate::{bench::FrameStats, hardware::HardwareInfo, profiles::SessionReport, sensors::Telemetry};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AbInput {
    pub baseline: Vec<FrameStats>,
    pub candidate: Vec<FrameStats>,
}

#[derive(Serialize, Clone, Debug)]
pub struct AbVerdict {
    pub keep: bool,
    pub avg_fps_before: f64,
    pub avg_fps_after: f64,
    pub avg_fps_delta: f64,
    pub avg_fps_jitter: f64,
    pub low_1_before: f64,
    pub low_1_after: f64,
    pub low_1_delta: f64,
    pub low_1_jitter: f64,
    pub reason: String,
}

fn mean_std(vals: &[f64]) -> (f64, f64) {
    if vals.is_empty() {
        return (0.0, 0.0);
    }
    let m = vals.iter().sum::<f64>() / vals.len() as f64;
    if vals.len() < 2 {
        return (m, 0.0);
    }
    let var = vals.iter().map(|v| (v - m).powi(2)).sum::<f64>() / (vals.len() - 1) as f64;
    (m, var.sqrt())
}

/// Evaluates an A/B experiment (recommended: 3 runs each).
/// Keeps the setting ONLY when the measured gain exceeds measurement jitter.
pub fn evaluate_ab(input: &AbInput) -> Result<AbVerdict, String> {
    if input.baseline.len() < 3 || input.candidate.len() < 3 {
        return Err("مختبر A/B يحتاج 3 قياسات على الأقل لكل حالة (قبل وبعد).".into());
    }
    let b_fps: Vec<f64> = input.baseline.iter().map(|s| s.avg_fps).collect();
    let c_fps: Vec<f64> = input.candidate.iter().map(|s| s.avg_fps).collect();
    let b_low: Vec<f64> = input.baseline.iter().map(|s| s.low_1_pct_fps).collect();
    let c_low: Vec<f64> = input.candidate.iter().map(|s| s.low_1_pct_fps).collect();

    let (avg_before, std_b_fps) = mean_std(&b_fps);
    let (avg_after, std_c_fps) = mean_std(&c_fps);
    let (low_before, std_b_low) = mean_std(&b_low);
    let (low_after, std_c_low) = mean_std(&c_low);

    let avg_delta = avg_after - avg_before;
    let avg_jitter = std_b_fps.max(std_c_fps).max(0.5);
    let low_delta = low_after - low_before;
    let low_jitter = std_b_low.max(std_c_low).max(0.5);

    let fps_improved = avg_delta > avg_jitter;
    let low_improved = low_delta > low_jitter;
    let no_regression = avg_delta >= -avg_jitter && low_delta >= -low_jitter;
    let keep = (fps_improved || low_improved) && no_regression;

    let reason = if keep {
        format!(
            "تحسّن حقيقي أكبر من تذبذب القياس: المتوسط {:+.1} FPS و 1% Low {:+.1} FPS — يُنصح بالإبقاء على الخيار.",
            avg_delta, low_delta
        )
    } else {
        format!(
            "الفرق ضمن نطاق تذبذب القياس (±{:.1} FPS) أو يسبب تراجعاً — لا يُفعّل هذا الخيار.",
            avg_jitter
        )
    };

    Ok(AbVerdict {
        keep,
        avg_fps_before: avg_before,
        avg_fps_after: avg_after,
        avg_fps_delta: avg_delta,
        avg_fps_jitter: avg_jitter,
        low_1_before: low_before,
        low_1_after: low_after,
        low_1_delta: low_delta,
        low_1_jitter: low_jitter,
        reason,
    })
}

#[derive(Serialize, Clone, Debug)]
pub struct AdviceItem {
    pub title: String,
    pub detail: String,
    pub impact: String,
}

/// Generates non-destructive in-game setting suggestions tailored to detected hardware & live load.
/// Never modifies any game file.
pub fn advise_settings(hw: &HardwareInfo, t: &Telemetry, stats: Option<&FrameStats>) -> Vec<AdviceItem> {
    let mut out = vec![];
    let gpu_low = hw.gpu_name.to_lowercase();
    let is_gtx = gpu_low.contains("gtx");
    let is_rtx = gpu_low.contains("rtx");

    // 1. Upscaling advice (GTX does NOT support DLSS -> suggest FSR / NIS)
    if is_gtx {
        out.push(AdviceItem {
            title: "استخدم AMD FSR أو NVIDIA NIS بدلاً من DLSS".into(),
            detail: format!(
                "كرتك ({}) من فئة GTX ولا يدعم DLSS. تفعيل FSR Quality داخل اللعبة أو NVIDIA Image Scaling يعطي زيادة تتجاوز 20% في الإطارات.",
                hw.gpu_name
            ),
            impact: "+20% أو أكثر".into(),
        });
    } else if is_rtx {
        out.push(AdviceItem {
            title: "فعّل DLSS (Quality / Balanced)".into(),
            detail: "يعطي زيادة كبيرة في FPS مع الحفاظ على جودة الصورة في الألعاب المدعومة.".into(),
            impact: "+20% إلى +40%".into(),
        });
    } else {
        out.push(AdviceItem {
            title: "فعّل AMD FSR / Intel XeSS".into(),
            detail: "رفع الدقة الذكي داخل إعدادات اللعبة هو أكبر مصدر مجاني لزيادة الإطارات.".into(),
            impact: "+20% أو أكثر".into(),
        });
    }

    // 2. Heavy graphics settings (always highest cost-to-visual ratio)
    out.push(AdviceItem {
        title: "خفّض الظلال والضباب الحجمي (Shadows & Volumetric Fog)".into(),
        detail: "تحويل الظلال والضباب الحجمي من Ultra إلى Medium/High يرفع الأداء بشكل ملحوظ بأقل تأثير بصري (اقتراح فقط، لا نعدّل ملفات اللعبة).".into(),
        impact: "+10% إلى +20%".into(),
    });

    // 3. Bottleneck / FPS-cap detection from live readings
    let gpu_u = t.gpu.usage_pct.unwrap_or(0);
    if gpu_u >= 92 {
        out.push(AdviceItem {
            title: "عنق الزجاجة حالياً في كرت الشاشة".into(),
            detail: "استخدام الكرت قريب من 100%: خفض دقة العرض أو تفعيل FSR سيعطي أكبر فرق فوري.".into(),
            impact: "محدد رئيسي".into(),
        });
    } else if gpu_u > 0 && gpu_u < 80 && t.cpu.core_max_pct >= 85.0 {
        out.push(AdviceItem {
            title: "عنق الزجاجة حالياً في المعالج (نواة مشغولة)".into(),
            detail: "الكرت لديه مساحة فارغة لكن نواة معالج مشغولة جداً: خفّض مسافة الرؤية (Draw Distance) وكثافة الشخصيات (Crowd Density).".into(),
            impact: "تحسين 1% Low".into(),
        });
    } else if gpu_u > 0 && gpu_u < 80 && t.cpu.core_max_pct < 75.0 && stats.is_some() {
        out.push(AdviceItem {
            title: "الإطارات قد تكون محدودة بـ VSync أو حد FPS".into(),
            detail: "كل من الكرت والمعالج يعملان بأقل من 80% — راجع إعدادات VSync أو حد الإطارات داخل اللعبة.".into(),
            impact: "فحص الإعدادات".into(),
        });
    }

    out
}

/// Formats a concise post-game Arabic summary comparing the finished session against the previous one.
pub fn format_post_game(cur: &SessionReport, prev: Option<&SessionReport>) -> String {
    let mut parts = vec![format!("المدة {} دقيقة", cur.duration_s / 60)];
    if let Some(fps) = cur.avg_fps {
        let mut s = format!("متوسط {:.0} FPS", fps);
        if let Some(pf) = prev.and_then(|p| p.avg_fps) {
            let d = fps - pf;
            if d.abs() >= 1.0 {
                s.push_str(&format!(" ({:+.0} عن الجلسة السابقة)", d));
            }
        }
        parts.push(s);
    }
    if let Some(low) = cur.low_1_pct_fps {
        parts.push(format!("1% Low: {:.0} FPS", low));
    }
    if let Some(gt) = cur.max_gpu_temp_c {
        parts.push(format!("أعلى حرارة للكرت {gt}°C"));
    }
    if cur.thermal_events > 0 {
        parts.push(format!("تنبيهات حرارة: {}", cur.thermal_events));
    }
    parts.join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fs(avg_fps: f64, low_1: f64) -> FrameStats {
        FrameStats { avg_fps, low_1_pct_fps: low_1, ..Default::default() }
    }

    #[test]
    fn ab_lab_keeps_real_gain_and_rejects_noise() {
        let real = AbInput {
            baseline: vec![fs(60.0, 45.0), fs(60.5, 45.2), fs(59.8, 44.9)],
            candidate: vec![fs(68.0, 52.0), fs(68.4, 52.5), fs(67.9, 51.8)],
        };
        let v = evaluate_ab(&real).unwrap();
        assert!(v.keep);
        assert!(v.avg_fps_delta > 7.0);

        let noisy = AbInput {
            baseline: vec![fs(60.0, 45.0), fs(64.0, 48.0), fs(58.0, 43.0)],
            candidate: vec![fs(61.0, 45.5), fs(62.0, 46.0), fs(60.5, 45.0)],
        };
        let v2 = evaluate_ab(&noisy).unwrap();
        assert!(!v2.keep);
    }

    #[test]
    fn gtx_advisor_recommends_fsr_nis_not_dlss() {
        let hw = HardwareInfo { gpu_name: "NVIDIA GeForce GTX 1660 Ti".into(), ..Default::default() };
        let advice = advise_settings(&hw, &Telemetry::default(), None);
        assert!(advice[0].title.contains("FSR"));
        assert!(advice[0].detail.contains("GTX"));
    }
}
