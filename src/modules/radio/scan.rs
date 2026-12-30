use super::rtl_tcp::RtlStream;

pub const BAND_START_HZ: u32 = 87_500_000;
pub const BAND_END_HZ: u32 = 108_000_000;
pub const BAND_STEP_HZ: u32 = 100_000;
pub const BLOCK_SAMPLES: usize = 65_536;
pub const MIN_SPACING_HZ: u32 = 300_000;
pub const MAX_STATIONS: usize = 12;
pub const PEAK_THRESHOLD_DB: f32 = 6.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StationPeak {
    pub freq_hz: u32,
    pub power_db: f32,
}

pub fn find_peaks(powers: &[f32], floor_db: f32, threshold_db: f32) -> Vec<usize> {
    let mut peaks = Vec::new();
    for index in 1..powers.len().saturating_sub(1) {
        let value = powers[index];
        if value < floor_db + threshold_db {
            continue;
        }
        if value > powers[index - 1] && value >= powers[index + 1] {
            peaks.push(index);
        }
    }
    peaks
}

pub fn power_db(iq_bytes: &[u8]) -> f32 {
    if iq_bytes.len() < 2 {
        return -120.0;
    }
    let mut sum = 0.0f64;
    let mut count = 0usize;
    let (pairs, _) = iq_bytes.as_chunks::<2>();
    for pair in pairs {
        let i = (pair[0] as f64 - 127.5) / 128.0;
        let q = (pair[1] as f64 - 127.5) / 128.0;
        sum += i * i + q * q;
        count += 1;
    }
    if count == 0 {
        return -120.0;
    }
    let power = sum / count as f64;
    if power <= 1e-12 {
        return -120.0;
    }
    (10.0 * power.log10()) as f32
}

pub fn peaks_to_stations(powers: &[f32], start_hz: u32) -> Vec<StationPeak> {
    let floor = powers.iter().copied().fold(f32::INFINITY, f32::min);
    let floor = if floor.is_finite() { floor } else { -120.0 };
    let mut candidates: Vec<StationPeak> = find_peaks(powers, floor, PEAK_THRESHOLD_DB)
        .into_iter()
        .map(|index| StationPeak {
            freq_hz: start_hz + index as u32 * BAND_STEP_HZ,
            power_db: powers[index],
        })
        .collect();
    candidates.sort_by(|a, b| b.power_db.total_cmp(&a.power_db));
    let mut kept: Vec<StationPeak> = Vec::new();
    for candidate in candidates {
        if kept.len() >= MAX_STATIONS {
            break;
        }
        if kept
            .iter()
            .any(|other| other.freq_hz.abs_diff(candidate.freq_hz) < MIN_SPACING_HZ)
        {
            continue;
        }
        kept.push(candidate);
    }
    kept
}

pub fn scan_band(stream: &mut RtlStream) -> Result<Vec<StationPeak>, String> {
    let mut powers =
        Vec::with_capacity((BAND_END_HZ - BAND_START_HZ) as usize / BAND_STEP_HZ as usize);
    let mut buffer = vec![0u8; BLOCK_SAMPLES * 2];
    let mut freq = BAND_START_HZ;
    while freq <= BAND_END_HZ {
        stream.retune(freq)?;
        let read = stream.read_block(&mut buffer)?;
        powers.push(power_db(&buffer[..read]));
        freq += BAND_STEP_HZ;
    }
    Ok(peaks_to_stations(&powers, BAND_START_HZ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_peaks_locates_maximum() {
        let powers = vec![-70.0, -68.0, -40.0, -66.0, -69.0, -55.0, -67.0];
        let peaks = find_peaks(&powers, -70.0, 6.0);
        assert_eq!(peaks, vec![2, 5]);
    }

    #[test]
    fn test_power_db_of_silence_and_strong_signal() {
        assert_eq!(power_db(&[]), -120.0);
        assert!(power_db(&[127, 127, 128, 128]) < -40.0);
        let strong: Vec<u8> = (0..64).flat_map(|_| [0u8, 255u8]).collect();
        assert!(power_db(&strong) > -6.0);
    }

    #[test]
    fn test_peaks_to_stations_sorts_and_spaces() {
        let mut powers = vec![-80.0f32; 205];
        powers[10] = -30.0;
        powers[11] = -35.0;
        powers[100] = -40.0;
        powers[190] = -45.0;
        let stations = peaks_to_stations(&powers, BAND_START_HZ);
        assert!(!stations.is_empty());
        assert!(stations.len() <= MAX_STATIONS);
        assert!(stations[0].power_db >= stations[stations.len() - 1].power_db);
        assert_eq!(stations[0].freq_hz, BAND_START_HZ + 10 * BAND_STEP_HZ);
        for pair in stations.windows(2) {
            assert!(pair[0].freq_hz.abs_diff(pair[1].freq_hz) >= MIN_SPACING_HZ);
        }
    }
}
