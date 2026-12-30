pub const AUDIO_RATE: u32 = 48_000;
pub const SAMPLE_RATE: u32 = 1_200_000;
pub const DECIMATION: usize = 25;
pub const TAP_COUNT: usize = 65;
pub const DEEMPHASIS_TAU_US: u32 = 50;

pub fn lowpass_taps(taps: usize, cutoff: f32) -> Vec<f32> {
    let taps = taps.max(3);
    let middle = (taps - 1) as f32 / 2.0;
    let mut out = Vec::with_capacity(taps);
    let mut sum = 0.0f32;
    for index in 0..taps {
        let offset = index as f32 - middle;
        let sinc = if offset.abs() < 1e-6 {
            2.0 * cutoff
        } else {
            (2.0 * std::f32::consts::PI * cutoff * offset).sin() / (std::f32::consts::PI * offset)
        };
        let window =
            0.54 - 0.46 * (2.0 * std::f32::consts::PI * index as f32 / (taps - 1) as f32).cos();
        let value = sinc * window;
        sum += value;
        out.push(value);
    }
    if sum.abs() > 1e-12 {
        for value in out.iter_mut() {
            *value /= sum;
        }
    }
    out
}

pub struct FirDecimator {
    taps: Vec<f32>,
    factor: usize,
    history: Vec<f32>,
    phase: usize,
}

impl FirDecimator {
    pub fn new(taps: usize, cutoff: f32, factor: usize) -> Self {
        let taps = taps.max(3);
        Self {
            history: vec![0.0; taps - 1],
            taps: lowpass_taps(taps, cutoff),
            factor: factor.max(1),
            phase: 0,
        }
    }

    pub fn process(&mut self, samples: &[f32]) -> Vec<f32> {
        let mut out = Vec::with_capacity(samples.len() / self.factor + 1);
        for sample in samples {
            self.history.push(*sample);
            self.phase += 1;
            if self.phase < self.factor {
                continue;
            }
            self.phase = 0;
            let window = &self.history[self.history.len() - self.taps.len()..];
            let mut sum = 0.0f32;
            for (tap, value) in self.taps.iter().zip(window.iter()) {
                sum += tap * value;
            }
            out.push(sum);
            let excess = self.history.len() + 1 - self.taps.len();
            if excess > 0 {
                self.history.drain(0..excess);
            }
        }
        out
    }
}

pub fn iq_to_centered(buf: &[u8], out: &mut Vec<(f32, f32)>) {
    out.clear();
    out.reserve(buf.len() / 2);
    let (pairs, _) = buf.as_chunks::<2>();
    for pair in pairs {
        out.push((
            (pair[0] as f32 - 127.5) / 128.0,
            (pair[1] as f32 - 127.5) / 128.0,
        ));
    }
}

pub fn fm_discriminate(iq: &[(f32, f32)], out: &mut Vec<f32>) {
    out.clear();
    if iq.len() < 2 {
        return;
    }
    let mut previous = iq[0];
    for current in &iq[1..] {
        let real = current.0 * previous.0 + current.1 * previous.1;
        let imag = current.1 * previous.0 - current.0 * previous.1;
        out.push(imag.atan2(real));
        previous = *current;
    }
}

pub fn deemphasis(samples: &mut [f32], sample_rate: u32, tau_us: u32) {
    let tau = tau_us as f32 * 1e-6;
    if tau <= 0.0 || sample_rate == 0 {
        return;
    }
    let alpha = (1.0 / (1.0 + 1.0 / (sample_rate as f32 * tau))).min(1.0);
    let mut previous = 0.0f32;
    for sample in samples.iter_mut() {
        previous = alpha * *sample + (1.0 - alpha) * previous;
        *sample = previous;
    }
}

pub fn dc_block(samples: &mut [f32]) {
    let mean = if samples.is_empty() {
        0.0
    } else {
        samples.iter().sum::<f32>() / samples.len() as f32
    };
    for sample in samples.iter_mut() {
        *sample -= mean;
    }
}

pub fn process_block(iq_bytes: &[u8], decimator: &mut FirDecimator, out: &mut Vec<f32>) {
    let mut centered = Vec::with_capacity(iq_bytes.len() / 2);
    iq_to_centered(iq_bytes, &mut centered);
    let mut demodulated = Vec::with_capacity(centered.len());
    fm_discriminate(&centered, &mut demodulated);
    let mut audio = decimator.process(&demodulated);
    deemphasis(&mut audio, AUDIO_RATE, DEEMPHASIS_TAU_US);
    dc_block(&mut audio);
    out.extend_from_slice(&audio);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_taps_are_normalized_and_symmetric() {
        let taps = lowpass_taps(65, 0.02);
        assert_eq!(taps.len(), 65);
        let sum: f32 = taps.iter().sum();
        assert!((sum - 1.0).abs() < 1e-3);
        for index in 0..32 {
            assert!((taps[index] - taps[64 - index]).abs() < 1e-6);
        }
    }

    #[test]
    fn test_fm_discriminate_constant_phase() {
        let step = 0.3f32;
        let iq: Vec<(f32, f32)> = (0..64)
            .map(|index| {
                let phase = index as f32 * step;
                (phase.cos(), phase.sin())
            })
            .collect();
        let mut out = Vec::new();
        fm_discriminate(&iq, &mut out);
        assert_eq!(out.len(), 63);
        for value in &out {
            assert!((value - step).abs() < 1e-4);
        }
        fm_discriminate(&[], &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn test_iq_to_centered_spans_full_range() {
        let mut out = Vec::new();
        iq_to_centered(&[0, 255, 128, 128, 127], &mut out);
        assert_eq!(out.len(), 2);
        assert!((out[0].0 + 0.996).abs() < 1e-3);
        assert!((out[0].1 - 0.996).abs() < 1e-3);
        assert!(out[1].0.abs() < 1e-2);
        assert!(out[1].1.abs() < 1e-2);
    }

    #[test]
    fn test_decimator_keeps_dc_and_reduces_rate() {
        let mut decimator = FirDecimator::new(65, 0.02, 25);
        let input = vec![0.5f32; 25_000];
        let output = decimator.process(&input);
        assert!(output.len() >= 990 && output.len() <= 1000);
        assert!((output[500] - 0.5).abs() < 0.01);
    }

    #[test]
    fn test_deemphasis_smooths_step() {
        let mut samples = vec![1.0f32; 32];
        deemphasis(&mut samples, 48_000, 50);
        assert!((samples[0] - 0.706).abs() < 0.01);
        assert!(samples[31] > samples[0]);
        let mut blocked = vec![1.0f32, 1.0, 3.0];
        dc_block(&mut blocked);
        assert!((blocked.iter().sum::<f32>()).abs() < 1e-4);
    }
}
