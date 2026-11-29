//! TCP-пинг серверов: время установки TCP-соединения до host:port.
//!
//! Потоки создаются только на время проверки и сразу завершаются — в простое
//! приложение не держит ни одного фонового потока.

use std::collections::VecDeque;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_WORKERS: usize = 8;
const WORKER_STACK: usize = 128 * 1024;

pub fn tcp_ping(host: &str, port: u16, timeout: Duration) -> Result<u32, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|_| "DNS: адрес не найден".to_string())?
        .take(2)
        .collect();
    if addrs.is_empty() {
        return Err("DNS: адрес не найден".into());
    }
    let mut last_err = String::from("нет ответа");
    for addr in addrs {
        let start = Instant::now();
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;
                drop(stream);
                return Ok(ms.max(1));
            }
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => last_err = "таймаут".into(),
            Err(_) => last_err = "недоступен".into(),
        }
    }
    Err(last_err)
}

/// Запускает пинг списка серверов в ограниченном пуле потоков.
/// `on_result` вызывается из рабочих потоков для каждого результата.
pub fn ping_many<F>(targets: Vec<(String, String, u16)>, timeout: Duration, on_result: F)
where
    F: Fn(String, Result<u32, String>) + Send + Sync + 'static,
{
    if targets.is_empty() {
        return;
    }
    let workers = targets.len().min(MAX_WORKERS);
    let queue = Arc::new(Mutex::new(VecDeque::from(targets)));
    let on_result = Arc::new(on_result);
    for i in 0..workers {
        let queue = Arc::clone(&queue);
        let on_result = Arc::clone(&on_result);
        let spawned = std::thread::Builder::new()
            .name(format!("vc-ping-{i}"))
            .stack_size(WORKER_STACK)
            .spawn(move || {
                loop {
                    let next = queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
                    let Some((id, host, port)) = next else { break };
                    on_result(id, tcp_ping(&host, port, timeout));
                }
            });
        if let Err(e) = spawned {
            log::error!("Не удалось запустить поток пинга: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;

    #[test]
    fn ping_local_listener_and_closed_port() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert!(tcp_ping("127.0.0.1", port, Duration::from_secs(2)).is_ok());
        drop(l);
        assert!(tcp_ping("127.0.0.1", port, Duration::from_secs(2)).is_err());
    }

    #[test]
    fn ping_many_reports_every_target() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let targets: Vec<_> = (0..20).map(|i| (i.to_string(), "127.0.0.1".to_string(), port)).collect();
        ping_many(targets, Duration::from_secs(2), move |id, r| {
            tx.lock().unwrap().send((id, r.is_ok())).unwrap();
        });
        let got: Vec<_> = (0..20).map(|_| rx.recv_timeout(Duration::from_secs(5)).unwrap()).collect();
        assert!(got.iter().all(|(_, ok)| *ok));
    }
}
