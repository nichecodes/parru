//! Strictly portable zero-SIMD Pareto MCS cooperative scheduling policies
//! transplanted from `wasmos-bench`'s `os_w64_coop_p3` (JAX `0.12.1` + Equinox
//! + Evosax + Optimistix + SymPy `1.14.0`).
//!
//! Zero `v128`, zero `relaxed-simd`, zero `f32.div` in ReLU, and zero floating
//! point in the SymPy closed-form integer law.

#![allow(clippy::excessive_precision)]

use core::hint::select_unpredictable;

/// Mixed-criticality scheduling (MCS) step-quantum policy mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum McsPolicyMode {
    /// No MCS adaptation; caller uses its static default quantum.
    Disabled = 0,
    /// Fixed conservative 64-round batch step.
    Fixed64 = 1,
    /// Fixed throughput-oriented 512-round batch step.
    Fixed512 = 2,
    /// Strictly portable scalar zero-SIMD ReLU MLP policy.
    ReLuScalar = 3,
    /// Formally verified SymPy closed-form fixed-point integer law (default).
    #[default]
    SymPyClosedForm = 4,
}

const W1_C0_LO: [f32; 4] = [6.651_976_7e-1, 7.476_625_4e-1, 1.876_417_0, -2.756_897_2e-1];
const W1_C0_HI: [f32; 4] = [-2.675_839_7, 4.811_303_9e-1, -7.166_796_2e-2, 1.534_997_9];
const W1_C1_LO: [f32; 4] = [
    3.868_624_6e-1,
    3.159_889_3e-1,
    7.313_079_2e-1,
    5.593_177_1e-1,
];
const W1_C1_HI: [f32; 4] = [1.847_709_3, -1.479_337_3, 4.833_725_7e-1, -3.385_493_5e-1];
const W1_C2_LO: [f32; 4] = [-6.981_448_5e-1, -5.147_078_0e-1, 1.275_878_3, -3.023_436_3];
const W1_C2_HI: [f32; 4] = [-3.281_234_3, -3.933_400_5e-1, -2.527_149_0, -1.564_588_7e-1];
const W1_C3_LO: [f32; 4] = [-2.157_629_7, -7.591_587_9e-1, -8.852_739_9e-1, -1.287_863_1];
const W1_C3_HI: [f32; 4] = [-2.147_805_5, 2.600_413_3e-1, -5.150_088_1e-1, 3.319_746_5];
const B1_LO: [f32; 4] = [
    -6.047_303_2e-2,
    -2.602_673_8e-1,
    -8.453_984_3e-1,
    -1.424_374_3e-1,
];
const B1_HI: [f32; 4] = [2.616_468_0, 6.885_168_0e-2, 1.230_785_7, -5.141_974_4];
const W2_LO: [f32; 4] = [1.958_308_2, -1.884_625_1e-1, 7.695_701_1e-1, 5.214_765_1e-1];
const W2_HI: [f32; 4] = [-1.877_836_9, -1.433_480_7, -6.567_947_9e-1, 6.697_884_8e-1];
const B2: f32 = 2.003_006_3e-1;

const SYMPY_M_RT_NS: u64 = 1800;
const SYMPY_M_BUD_NS: u64 = 300;
const SYMPY_ALPHA_Q10: u64 = 159; // 159/1024 rounds/ns
const SYMPY_S_MIN: u32 = 48;
const SYMPY_S_MAX: u32 = 3600;

/// Strictly portable zero-SIMD scalar ReLU MLP MCS policy (`24..=3600` rounds).
#[inline]
pub fn select_step_rounds_relu_scalar(
    rem_rt_ns: u64,
    rem_budget_ns: u64,
    rt_suspended: u32,
) -> u32 {
    let x0 = (rem_rt_ns.min(50_000) as f32) * (1.0f32 / 50_000.0f32);
    let x1 = (rem_budget_ns.min(20_000) as f32) * (1.0f32 / 20_000.0f32);
    let x2 = (rem_rt_ns.min(5_000) as f32) * (1.0f32 / 5_000.0f32);
    let x3 = if rt_suspended != 0 { 1.0f32 } else { 0.0f32 };

    let mut y = B2;
    let mut i = 0usize;
    while i < 4 {
        let mut h_lo =
            B1_LO[i] + x0 * W1_C0_LO[i] + x1 * W1_C1_LO[i] + x2 * W1_C2_LO[i] + x3 * W1_C3_LO[i];
        if h_lo < 0.0f32 {
            h_lo = 0.0f32;
        }
        let mut h_hi =
            B1_HI[i] + x0 * W1_C0_HI[i] + x1 * W1_C1_HI[i] + x2 * W1_C2_HI[i] + x3 * W1_C3_HI[i];
        if h_hi < 0.0f32 {
            h_hi = 0.0f32;
        }
        y += h_lo * W2_LO[i] + h_hi * W2_HI[i];
        i += 1;
    }

    let u = (0.5f32 + 0.25f32 * y).clamp(0.0f32, 1.0f32);
    let r = (24.0f32 + 3576.0f32 * (u * u * u) + 0.5f32) as u32;
    r.clamp(24, 3600)
}

/// Formally verified SymPy-distilled fixed-point integer MCS law
/// (`48..=3600` rounds, zero FP, zero `v128`).
#[inline]
pub fn select_step_rounds_sympy(rem_rt_ns: u64, rem_budget_ns: u64, rt_suspended: u32) -> u32 {
    let eff_rt = rem_rt_ns.saturating_sub(SYMPY_M_RT_NS);
    let eff_bud = rem_budget_ns.saturating_sub(SYMPY_M_BUD_NS);
    let slack = select_unpredictable(eff_rt < eff_bud, eff_rt, eff_bud);
    let clamped_slack = select_unpredictable(slack < 50_000, slack, 50_000);
    let delta = (clamped_slack.wrapping_mul(SYMPY_ALPHA_Q10) >> 10) as u32;
    let r = SYMPY_S_MIN.saturating_add(delta);
    let capped = select_unpredictable(r > SYMPY_S_MAX, SYMPY_S_MAX, r);
    select_unpredictable(rt_suspended == 0, SYMPY_S_MIN, capped)
}

/// Dispatch step-quantum selection according to `mode`.
#[inline]
pub fn select_step_rounds(
    mode: McsPolicyMode,
    rem_rt_ns: u64,
    rem_budget_ns: u64,
    rt_suspended: u32,
) -> u32 {
    match mode {
        McsPolicyMode::Disabled | McsPolicyMode::Fixed64 => 64,
        McsPolicyMode::Fixed512 => 512,
        McsPolicyMode::ReLuScalar => {
            select_step_rounds_relu_scalar(rem_rt_ns, rem_budget_ns, rt_suspended)
        }
        McsPolicyMode::SymPyClosedForm => {
            select_step_rounds_sympy(rem_rt_ns, rem_budget_ns, rt_suspended)
        }
    }
}
