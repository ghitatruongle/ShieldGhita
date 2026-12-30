use super::demod::AUDIO_RATE;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Duration;

pub const QUEUE_CAP: usize = 480_000;

pub struct PcmQueue {
    inner: Arc<(Mutex<VecDeque<f32>>, Condvar)>,
    closed: Arc<AtomicBool>,
}

impl PcmQueue {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new((Mutex::new(VecDeque::new()), Condvar::new())),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn push(&self, samples: &[f32]) {
        let (lock, cv) = &*self.inner;
        let mut queue = match lock.lock() {
            Ok(queue) => queue,
            Err(poisoned) => poisoned.into_inner(),
        };
        queue.extend(samples.iter().copied());
        if queue.len() > QUEUE_CAP {
            let extra = queue.len() - QUEUE_CAP;
            queue.drain(0..extra);
        }
        cv.notify_all();
    }

    pub fn len(&self) -> usize {
        let (lock, _) = &*self.inner;
        match lock.lock() {
            Ok(queue) => queue.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        let (lock, _) = &*self.inner;
        let mut queue = match lock.lock() {
            Ok(queue) => queue,
            Err(poisoned) => poisoned.into_inner(),
        };
        queue.clear();
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.inner.1.notify_all();
    }

    #[allow(dead_code)]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

pub struct PcmFeed {
    queue: Arc<PcmQueue>,
}

impl PcmFeed {
    pub fn new(queue: Arc<PcmQueue>) -> Self {
        Self { queue }
    }
}

impl Iterator for PcmFeed {
    type Item = f32;

    fn next(&mut self) -> Option<f32> {
        let (lock, cv) = &*self.queue.inner;
        let mut queue = match lock.lock() {
            Ok(queue) => queue,
            Err(poisoned) => poisoned.into_inner(),
        };
        loop {
            if let Some(sample) = queue.pop_front() {
                return Some(sample);
            }
            if self.queue.closed.load(Ordering::SeqCst) {
                return None;
            }
            queue = match cv.wait_timeout(queue, Duration::from_millis(20)) {
                Ok((next, _)) => next,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }
}

impl rodio::Source for PcmFeed {
    fn current_span_len(&self) -> Option<usize> {
        None
    }

    fn channels(&self) -> rodio::ChannelCount {
        std::num::NonZero::new(1).expect("mono")
    }

    fn sample_rate(&self) -> rodio::SampleRate {
        std::num::NonZero::new(AUDIO_RATE).expect("sample rate")
    }

    fn total_duration(&self) -> Option<Duration> {
        None
    }
}

pub struct AudioOut {
    handle: rodio::MixerDeviceSink,
    player: rodio::Player,
}

impl AudioOut {
    pub fn open() -> Result<Self, String> {
        let handle = rodio::DeviceSinkBuilder::open_default_sink()
            .map_err(|error| format!("audio device: {error}"))?;
        let player = rodio::Player::connect_new(handle.mixer());
        handle.mixer().add(rodio::source::Zero::new(
            std::num::NonZero::new(1).expect("mono"),
            std::num::NonZero::new(AUDIO_RATE).expect("sample rate"),
        ));
        Ok(Self { handle, player })
    }

    pub fn play_feed(&self, queue: Arc<PcmQueue>) {
        self.handle.mixer().add(PcmFeed::new(queue));
    }

    pub fn play_source<S: rodio::Source + Send + 'static>(&self, source: S) {
        self.handle.mixer().add(source);
    }

    pub fn set_volume(&self, value: f32) {
        self.player.set_volume(value.clamp(0.0, 1.0));
    }

    pub fn stop(&self) {
        self.player.stop();
    }
}

pub enum AudioCmd {
    PlayFeed(Arc<PcmQueue>),
    PlayStream(Box<super::internet::LiveStream>),
    Stop,
    Volume(f32),
}

#[derive(Clone)]
pub struct AudioHandle {
    tx: mpsc::Sender<AudioCmd>,
}

impl AudioHandle {
    pub fn spawn() -> Self {
        let (tx, rx) = mpsc::channel::<AudioCmd>();
        std::thread::Builder::new()
            .name("sg-radio-audio".to_string())
            .spawn(move || {
                let mut current: Option<AudioOut> = None;
                let mut volume = 0.7f32;
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        AudioCmd::PlayFeed(queue) => {
                            if let Some(out) = current.take() {
                                out.stop();
                            }
                            if let Ok(out) = AudioOut::open() {
                                out.set_volume(volume);
                                out.play_feed(queue);
                                current = Some(out);
                            }
                        }
                        AudioCmd::PlayStream(stream) => {
                            if let Some(out) = current.take() {
                                out.stop();
                            }
                            if let Ok(out) = AudioOut::open() {
                                out.set_volume(volume);
                                if let Ok(decoder) = rodio::Decoder::try_from(
                                    std::io::BufReader::new((*stream).clone()),
                                ) {
                                    out.play_source(decoder);
                                }
                                current = Some(out);
                            }
                        }
                        AudioCmd::Volume(value) => {
                            volume = value.clamp(0.0, 1.0);
                            if let Some(out) = current.as_ref() {
                                out.set_volume(volume);
                            }
                        }
                        AudioCmd::Stop => {
                            if let Some(out) = current.take() {
                                out.stop();
                            }
                        }
                    }
                }
            })
            .expect("audio thread");
        Self { tx }
    }

    pub fn send(&self, cmd: AudioCmd) {
        let _ = self.tx.send(cmd);
    }
}

impl Default for AudioHandle {
    fn default() -> Self {
        Self::spawn()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn test_audio_handle_is_send_sync() {
        assert_send_sync::<AudioHandle>();
    }

    #[test]
    fn test_pcm_queue_is_send_sync() {
        assert_send_sync::<Arc<PcmQueue>>();
    }

    #[test]
    fn test_pcm_feed_keeps_order() {
        let queue = PcmQueue::new();
        queue.push(&[1.0, 2.0, 3.0]);
        queue.close();
        let mut feed = PcmFeed::new(queue);
        assert_eq!(feed.next(), Some(1.0));
        assert_eq!(feed.next(), Some(2.0));
        assert_eq!(feed.next(), Some(3.0));
        assert_eq!(feed.next(), None);
    }

    #[test]
    fn test_pcm_queue_drops_oldest_beyond_cap() {
        let queue = PcmQueue::new();
        let block = vec![0.25f32; QUEUE_CAP / 2];
        queue.push(&block);
        queue.push(&block);
        queue.push(&block);
        assert_eq!(queue.len(), QUEUE_CAP);
    }

    #[test]
    fn test_feed_waits_for_late_samples() {
        let queue = PcmQueue::new();
        let producer = queue.clone();
        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            producer.push(&[0.5]);
            producer.close();
        });
        let mut feed = PcmFeed::new(queue);
        assert_eq!(feed.next(), Some(0.5));
        assert_eq!(feed.next(), None);
        worker.join().expect("producer");
    }
}
