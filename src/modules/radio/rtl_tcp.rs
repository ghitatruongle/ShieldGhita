use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub const CMD_SET_FREQ: u8 = 0x01;
pub const CMD_SET_SAMPLE_RATE: u8 = 0x02;
pub const CMD_SET_GAIN_MODE: u8 = 0x03;
#[allow(dead_code)]
pub const CMD_SET_GAIN: u8 = 0x04;
#[allow(dead_code)]
pub const CMD_SET_PPM: u8 = 0x05;

pub const HEADER_LEN: usize = 12;

pub fn command_frame(cmd: u8, param: u32) -> [u8; 5] {
    let value = param.to_le_bytes();
    [cmd, value[0], value[1], value[2], value[3]]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtlHeader {
    pub tuner_type: u32,
    pub gain_count: u32,
}

pub fn parse_header(bytes: &[u8]) -> Result<RtlHeader, String> {
    if bytes.len() < HEADER_LEN {
        return Err("rtl_tcp header too short".to_string());
    }
    if &bytes[0..4] != b"RTL0" {
        return Err("rtl_tcp magic mismatch".to_string());
    }
    Ok(RtlHeader {
        tuner_type: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        gain_count: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
    })
}

pub struct RtlStream {
    stream: TcpStream,
    header: RtlHeader,
    #[allow(dead_code)]
    sample_rate: u32,
}

impl RtlStream {
    pub fn connect(host: &str, port: u16, sample_rate: u32, freq_hz: u32) -> Result<Self, String> {
        let address = format!("{host}:{port}");
        let stream = TcpStream::connect(address.as_str())
            .map_err(|error| format!("rtl_tcp connect {address}: {error}"))?;
        stream
            .set_read_timeout(Some(Duration::from_millis(400)))
            .map_err(|error| format!("rtl_tcp read timeout: {error}"))?;
        stream
            .set_nodelay(true)
            .map_err(|error| format!("rtl_tcp nodelay: {error}"))?;
        let mut guard = Self {
            stream,
            header: RtlHeader {
                tuner_type: 0,
                gain_count: 0,
            },
            sample_rate,
        };
        let mut raw = [0u8; HEADER_LEN];
        guard.read_exact(&mut raw)?;
        guard.header = parse_header(&raw)?;
        guard.send(CMD_SET_SAMPLE_RATE, sample_rate)?;
        guard.send(CMD_SET_FREQ, freq_hz)?;
        guard.send(CMD_SET_GAIN_MODE, 0)?;
        Ok(guard)
    }

    pub fn header(&self) -> RtlHeader {
        self.header
    }

    #[allow(dead_code)]
    pub fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    fn send(&mut self, cmd: u8, param: u32) -> Result<(), String> {
        let frame = command_frame(cmd, param);
        self.stream
            .write_all(&frame)
            .map_err(|error| format!("rtl_tcp send cmd {cmd}: {error}"))
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), String> {
        self.stream
            .read_exact(buf)
            .map_err(|error| format!("rtl_tcp read: {error}"))
    }

    pub fn retune(&mut self, freq_hz: u32) -> Result<(), String> {
        self.send(CMD_SET_FREQ, freq_hz)
    }

    #[allow(dead_code)]
    pub fn set_gain(&mut self, gain_tenths_db: u32) -> Result<(), String> {
        self.send(CMD_SET_GAIN_MODE, 1)?;
        self.send(CMD_SET_GAIN, gain_tenths_db)
    }

    #[allow(dead_code)]
    pub fn set_ppm(&mut self, ppm: u32) -> Result<(), String> {
        self.send(CMD_SET_PPM, ppm)
    }

    pub fn read_block(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        let mut filled = 0;
        while filled < buf.len() {
            match self.stream.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(count) => filled += count,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    if filled == 0 {
                        return Err("rtl_tcp read timeout".to_string());
                    }
                    break;
                }
                Err(error) => return Err(format!("rtl_tcp read: {error}")),
            }
        }
        if filled == 0 {
            return Err("rtl_tcp closed".to_string());
        }
        Ok(filled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_command_frames() {
        assert_eq!(
            command_frame(CMD_SET_FREQ, 100_000_000),
            [0x01, 0x00, 0xE1, 0xF5, 0x05]
        );
        assert_eq!(
            command_frame(CMD_SET_SAMPLE_RATE, 1_200_000),
            [0x02, 0x80, 0x4F, 0x12, 0x00]
        );
    }

    #[test]
    fn test_parse_header() {
        let mut raw = [0u8; 12];
        raw[0..4].copy_from_slice(b"RTL0");
        raw[4..8].copy_from_slice(&5u32.to_le_bytes());
        raw[8..12].copy_from_slice(&29u32.to_le_bytes());
        let header = parse_header(&raw).expect("valid header");
        assert_eq!(header.tuner_type, 5);
        assert_eq!(header.gain_count, 29);
        assert!(parse_header(b"NOPE").is_err());
        assert!(parse_header(b"RTL0").is_err());
    }
}
