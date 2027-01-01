use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{info, warn};

pub struct SilentSinkhole {
    pub absorbed_count: Arc<AtomicU64>,
    silent_sinkhole_enabled: Option<Arc<AtomicBool>>,
    running: Arc<AtomicBool>,
    permits: Arc<tokio::sync::Semaphore>,
}

fn parse_request_path(raw: &str) -> &str {
    let first_line = raw.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let _method = parts.next();
    let target = parts.next().unwrap_or("/");
    target.split('?').next().unwrap_or(target)
}

fn build_sinkhole_response(raw: &str, gif_data: &[u8]) -> Vec<u8> {
    let path = parse_request_path(raw).to_ascii_lowercase();
    if path.ends_with(".gif")
        || path.ends_with(".png")
        || path.ends_with(".jpg")
        || path.ends_with(".jpeg")
        || path.ends_with(".webp")
    {
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\n\
            Content-Type: image/gif\r\n\
            Access-Control-Allow-Origin: *\r\n\
            Content-Length: {}\r\n\
            Connection: close\r\n\r\n",
            gif_data.len()
        )
        .into_bytes();
        resp.extend_from_slice(gif_data);
        resp
    } else if path.ends_with(".json") {
        let body = "{}";
        format!(
            "HTTP/1.1 200 OK\r\n\
            Content-Type: application/json\r\n\
            Access-Control-Allow-Origin: *\r\n\
            Content-Length: {}\r\n\
            Connection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    } else {
        let body = "";
        format!(
            "HTTP/1.1 200 OK\r\n\
            Content-Type: application/javascript\r\n\
            Access-Control-Allow-Origin: *\r\n\
            Content-Length: {}\r\n\
            Connection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    }
}

async fn run_https_fast_fail(running: Arc<AtomicBool>, counter: Arc<AtomicU64>) {
    let listener = match TcpListener::bind("127.0.0.1:443").await {
        Ok(l) => {
            info!("Silent Ad Sinkhole HTTPS fast-fail listening on 127.0.0.1:443");
            l
        }
        Err(e) => {
            warn!("Sinkhole HTTPS fast-fail port 443 unavailable: {}", e);
            return;
        }
    };
    let tls_fatal_unrecognized_name: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70];
    while running.load(Ordering::Relaxed) {
        let Ok((mut sock, _)) = listener.accept().await else {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            continue;
        };
        counter.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ =
                tokio::time::timeout(std::time::Duration::from_millis(200), sock.read(&mut buf))
                    .await;
            let _ = sock.write_all(&tls_fatal_unrecognized_name).await;
            let _ = sock.shutdown().await;
        });
    }
}

impl SilentSinkhole {
    pub fn new() -> Self {
        Self {
            absorbed_count: Arc::new(AtomicU64::new(0)),
            silent_sinkhole_enabled: None,
            running: Arc::new(AtomicBool::new(true)),
            permits: Arc::new(tokio::sync::Semaphore::new(64)),
        }
    }

    pub fn with_dns_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.silent_sinkhole_enabled = Some(flag);
        self
    }

    #[allow(dead_code)]
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    fn set_silent_mode(&self, enabled: bool) {
        if let Some(flag) = &self.silent_sinkhole_enabled {
            flag.store(enabled, Ordering::SeqCst);
        }
    }

    pub async fn start(self: Arc<Self>) {
        let ports = [80u16, 8080u16, 8888u16];
        let mut active_listener = None;
        let mut bound_port: u16 = 0;

        for port in ports {
            match TcpListener::bind(format!("127.0.0.1:{}", port)).await {
                Ok(l) => {
                    info!(
                        "Silent Ad Sinkhole HTTP Server listening on 127.0.0.1:{}",
                        port
                    );
                    bound_port = port;
                    active_listener = Some(l);
                    break;
                }
                Err(e) => {
                    warn!("Sinkhole port {} unavailable: {}", port, e);
                }
            }
        }

        let listener = match active_listener {
            Some(l) => l,
            None => {
                warn!(
                    "Could not bind any sinkhole HTTP port. Disabling silent sinkhole so DNS answers 0.0.0.0."
                );
                self.set_silent_mode(false);
                return;
            }
        };

        self.set_silent_mode(bound_port == 80);

        if bound_port == 80 {
            let run_443 = self.running.clone();
            let cnt_443 = self.absorbed_count.clone();
            tokio::spawn(run_https_fast_fail(run_443, cnt_443));
        }

        let transparent_gif: &[u8] = &[
            0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c,
            0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00,
            0x3b,
        ];

        loop {
            if !self.running.load(Ordering::Relaxed) {
                break;
            }
            let (mut socket, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            };

            let counter = self.absorbed_count.clone();
            let gif_data = transparent_gif.to_vec();

            let permit = match self.permits.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => continue,
            };

            tokio::spawn(async move {
                let _permit = permit;
                let mut buf = [0u8; 1024];
                let n = match tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    socket.read(&mut buf),
                )
                .await
                {
                    Ok(Ok(n)) if n > 0 => n,
                    _ => return,
                };

                let request = String::from_utf8_lossy(&buf[..n]);
                counter.fetch_add(1, Ordering::Relaxed);
                let response = build_sinkhole_response(&request, &gif_data);

                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    socket.write_all(&response),
                )
                .await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_request_path_ignores_headers() {
        let req = "GET /api/beacon?ref=x.gif HTTP/1.1\r\nHost: ads.example\r\nUser-Agent: foo.json\r\n\r\n";
        assert_eq!(parse_request_path(req), "/api/beacon");
        let resp = build_sinkhole_response(req, b"GIF");
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("application/javascript"));
    }

    #[test]
    fn test_sinkhole_response_by_extension() {
        let gif = build_sinkhole_response("GET /px.gif?a=1 HTTP/1.1\r\n", b"GIF89a");
        assert!(String::from_utf8_lossy(&gif).contains("image/gif"));
        let json = build_sinkhole_response("GET /cfg.json HTTP/1.1\r\n", b"GIF89a");
        assert!(String::from_utf8_lossy(&json).contains("application/json"));
    }
}
