pub mod demod;
pub mod internet;
pub mod output;
pub mod rtl_tcp;
pub mod scan;
pub mod sdr;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

pub struct RadioSession {
    pub stream: Option<rtl_tcp::RtlStream>,
    pub live: Option<internet::LiveStream>,
    pub stop: Arc<AtomicBool>,
    pub running: Arc<AtomicBool>,
    pub queue: Arc<output::PcmQueue>,
}

impl RadioSession {
    pub fn new() -> Self {
        Self {
            stream: None,
            live: None,
            stop: Arc::new(AtomicBool::new(false)),
            running: Arc::new(AtomicBool::new(false)),
            queue: output::PcmQueue::new(),
        }
    }
}

impl Default for RadioSession {
    fn default() -> Self {
        Self::new()
    }
}
