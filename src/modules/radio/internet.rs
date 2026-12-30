use std::collections::VecDeque;
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub const SEARCH_LIMIT_MAX: usize = 60;
pub const BUFFER_CAP: usize = 1_048_576;

#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
pub struct RbStation {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub url_resolved: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub tags: String,
    #[serde(default)]
    pub codec: String,
    #[serde(default)]
    pub bitrate: u32,
    #[serde(default)]
    pub favicon: String,
}

pub fn parse_stations(json: &str) -> Vec<RbStation> {
    serde_json::from_str(json).unwrap_or_default()
}

pub fn search_url(country: &str, limit: usize) -> String {
    let code = country.trim().to_uppercase();
    let limit = limit.clamp(1, SEARCH_LIMIT_MAX);
    format!(
        "https://de1.api.radio-browser.info/json/stations/search?countrycode={code}&hidebroken=true&order=clickcount&reverse=true&limit={limit}"
    )
}

pub async fn search_stations(country: &str, limit: usize) -> Result<Vec<RbStation>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|error| format!("http client: {error}"))?;
    let response = client
        .get(search_url(country, limit))
        .send()
        .await
        .map_err(|error| format!("radio-browser: {error}"))?;
    let response = response
        .error_for_status()
        .map_err(|error| format!("radio-browser status: {error}"))?;
    let text = response
        .text()
        .await
        .map_err(|error| format!("radio-browser body: {error}"))?;
    let stations: Vec<RbStation> = parse_stations(&text)
        .into_iter()
        .filter(|station| !station.url_resolved.trim().is_empty())
        .collect();
    if stations.is_empty() {
        return Err("radio-browser returned no station".to_string());
    }
    Ok(stations)
}

pub struct LiveStream {
    inner: Arc<(Mutex<VecDeque<u8>>, Condvar)>,
    closed: Arc<AtomicBool>,
    pos: u64,
}

impl Clone for LiveStream {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            closed: self.closed.clone(),
            pos: self.pos,
        }
    }
}

struct LiveWriter {
    inner: Arc<(Mutex<VecDeque<u8>>, Condvar)>,
    closed: Arc<AtomicBool>,
}

impl LiveWriter {
    fn push(&self, bytes: &[u8]) {
        let (lock, cv) = &*self.inner;
        let mut queue = match lock.lock() {
            Ok(queue) => queue,
            Err(poisoned) => poisoned.into_inner(),
        };
        queue.extend(bytes.iter().copied());
        if queue.len() > BUFFER_CAP {
            let extra = queue.len() - BUFFER_CAP;
            queue.drain(0..extra);
        }
        cv.notify_all();
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.inner.1.notify_all();
    }
}

impl LiveStream {
    fn make() -> (Self, LiveWriter) {
        let inner = Arc::new((Mutex::new(VecDeque::new()), Condvar::new()));
        let closed = Arc::new(AtomicBool::new(false));
        (
            Self {
                inner: inner.clone(),
                closed: closed.clone(),
                pos: 0,
            },
            LiveWriter { inner, closed },
        )
    }

    #[allow(dead_code)]
    pub fn for_test(bytes: Vec<u8>) -> Self {
        let (stream, writer) = Self::make();
        writer.push(&bytes);
        writer.close();
        stream
    }

    pub fn spawn(url: String, runtime: &tokio::runtime::Runtime) -> Result<Self, String> {
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err("stream url must be http(s)".to_string());
        }
        let (stream, writer) = Self::make();
        runtime.spawn(async move {
            let client = match reqwest::Client::builder()
                .timeout(Duration::from_secs(12))
                .build()
            {
                Ok(client) => client,
                Err(_) => {
                    writer.close();
                    return;
                }
            };
            let mut response = match client.get(url.as_str()).send().await {
                Ok(response) => response,
                Err(_) => {
                    writer.close();
                    return;
                }
            };
            loop {
                match response.chunk().await {
                    Ok(Some(chunk)) => writer.push(chunk.as_ref()),
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
            writer.close();
        });
        Ok(stream)
    }

    #[allow(dead_code)]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

impl Read for LiveStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let (lock, cv) = &*self.inner;
        let mut queue = match lock.lock() {
            Ok(queue) => queue,
            Err(poisoned) => poisoned.into_inner(),
        };
        loop {
            if !queue.is_empty() {
                let count = buf.len().min(queue.len());
                for slot in buf.iter_mut().take(count) {
                    *slot = queue.pop_front().unwrap_or(0);
                }
                self.pos += count as u64;
                return Ok(count);
            }
            if self.closed.load(Ordering::SeqCst) {
                return Ok(0);
            }
            queue = match cv.wait_timeout(queue, Duration::from_millis(200)) {
                Ok((next, _)) => next,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }
}

impl Seek for LiveStream {
    fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
        match from {
            SeekFrom::Start(0) => {
                self.pos = 0;
                Ok(0)
            }
            SeekFrom::Current(0) => Ok(self.pos),
            other => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!("live stream seek {other:?}"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_stations_skips_unknown_fields() {
        let json = r#"[{"name":"VOV1","url_resolved":"https://example/vov1.mp3","country":"Vietnam","tags":"news","codec":"MP3","bitrate":128,"favicon":"https://example/i.png","extra":1}]"#;
        let stations = parse_stations(json);
        assert_eq!(stations.len(), 1);
        assert_eq!(stations[0].name, "VOV1");
        assert_eq!(stations[0].bitrate, 128);
        assert!(parse_stations("nope").is_empty());
    }

    #[test]
    fn test_live_stream_reads_and_seeks_to_start() {
        let stream = LiveStream::for_test(b"abcd".to_vec());
        let mut reader = std::io::BufReader::new(stream);
        let mut buf = [0u8; 4];
        std::io::Read::read_exact(&mut reader, &mut buf).expect("read");
        assert_eq!(&buf, b"abcd");
        assert!(std::io::Seek::seek(&mut reader, std::io::SeekFrom::Start(5)).is_err());
    }

    #[test]
    fn test_live_stream_traits() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<LiveStream>();
        assert_eq!(
            search_url(" vn ", 500),
            "https://de1.api.radio-browser.info/json/stations/search?countrycode=VN&hidebroken=true&order=clickcount&reverse=true&limit=60"
        );
    }
}
