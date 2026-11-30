//! Пинг серверов: TCP-соединение или «реальная задержка» через ядро.
//!
//! Реальная задержка — время HTTP-запроса к `cp.cloudflare.com/generate_204`
//! через сервер. Для этого ядро запускается один раз на группу серверов с
//! отдельным SOCKS-портом на 127.0.0.1 для каждого сервера и после замера сразу
//! останавливается. UDP-протоколы (Hysteria, TUIC, WireGuard) TCP-пингом не
//! проверить, поэтому для них всегда используется реальная задержка.
//!
//! Потоки живут только во время пинга; в простое ничего не работает.

use crate::core_process::{CoreBin, CoreProcess};
use crate::cores::Choice;
use crate::model::{CoreKind, PingMode, Server, Settings};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TEST_HOST: &str = "cp.cloudflare.com";
const TEST_PORT: u16 = 80;
/// Серверов на один запуск ядра.
const BATCH: usize = 48;
const WORKERS: usize = 8;
const STACK: usize = 128 * 1024;

pub type Callback = Arc<dyn Fn(String, Result<u32, String>) + Send + Sync>;

/// HTTP-запрос через SOCKS5 на 127.0.0.1:`port`. Возвращает миллисекунды.
pub fn http_via_socks(port: u16, timeout: Duration) -> Result<u32, String> {
    let start = Instant::now();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = TcpStream::connect_timeout(&addr, timeout).map_err(|_| "ядро не отвечает".to_string())?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(timeout)).ok();
    let _ = s.set_nodelay(true);
    s.write_all(&[5, 1, 0]).map_err(|e| io_at("SOCKS greeting", e))?;
    let mut hello = [0u8; 2];
    s.read_exact(&mut hello).map_err(|e| io_at("SOCKS greeting response", e))?;
    if hello != [5, 0] {
        return Err("ошибка SOCKS".into());
    }
    let mut req = vec![5, 1, 0, 3, TEST_HOST.len() as u8];
    req.extend_from_slice(TEST_HOST.as_bytes());
    req.extend_from_slice(&TEST_PORT.to_be_bytes());
    s.write_all(&req).map_err(|e| io_at("SOCKS CONNECT request", e))?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(|e| io_at("SOCKS CONNECT response", e))?;
    if head[1] != 0 {
        return Err("сервер не соединился".into());
    }
    let skip = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).map_err(|e| io_at("SOCKS address length", e))?;
            len[0] as usize + 2
        }
        _ => return Err("ошибка SOCKS".into()),
    };
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).map_err(|e| io_at("SOCKS address", e))?;
    s.write_all(format!("GET /generate_204 HTTP/1.1\r\nHost: {TEST_HOST}\r\nUser-Agent: VC\r\nConnection: close\r\n\r\n").as_bytes())
        .map_err(|e| io_at("HTTP request", e))?;
    let mut line = Vec::with_capacity(64);
    loop {
        let mut byte = [0u8; 1];
        s.read_exact(&mut byte).map_err(|e| io_at("HTTP response", e))?;
        line.push(byte[0]);
        if line.ends_with(b"\r\n") {
            break;
        }
        if line.len() >= 256 {
            return Err("слишком длинная строка HTTP-ответа".into());
        }
    }
    let status_line = String::from_utf8_lossy(&line);
    validate_probe_status(&status_line)?;
    if start.elapsed() > timeout {
        return Err("таймаут".into());
    }
    Ok((start.elapsed().as_millis().min(u32::MAX as u128) as u32).max(1))
}

fn io_at(stage: &str, error: std::io::Error) -> String {
    let detail = match error.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => "таймаут",
        _ => "нет ответа",
    };
    format!("{stage}: {detail}")
}

fn validate_probe_status(line: &str) -> Result<(), String> {
    let mut parts = line.split_ascii_whitespace();
    let version = parts.next().unwrap_or_default();
    let status = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") || status.len() != 3 || !status.bytes().all(|b| b.is_ascii_digit()) {
        return Err("сервер вернул некорректный HTTP-ответ".into());
    }
    if status != "204" {
        return Err(format!("сервер вернул HTTP {status}, ожидался 204"));
    }
    Ok(())
}

fn free_ports(n: usize) -> Result<Vec<u16>, String> {
    // Слушатели держим до конца выбора, чтобы порты не повторялись.
    let listeners: Vec<TcpListener> =
        (0..n).map(|_| TcpListener::bind("127.0.0.1:0")).collect::<Result<_, _>>().map_err(|e| format!("Нет свободных портов: {e}"))?;
    listeners.iter().map(|l| l.local_addr().map(|a| a.port()).map_err(|e| e.to_string())).collect()
}

fn wait_listening(port: u16, deadline: Instant) -> bool {
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_millis(200)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Параллельно выполняет `job` для элементов очереди в небольшом пуле потоков.
fn pool<T: Send + 'static>(items: Vec<T>, job: Arc<dyn Fn(T) + Send + Sync>) {
    let queue = Arc::new(Mutex::new(VecDeque::from(items)));
    let handles: Vec<_> = (0..WORKERS)
        .filter_map(|i| {
            let queue = Arc::clone(&queue);
            let job = Arc::clone(&job);
            std::thread::Builder::new()
                .name(format!("vc-probe-{i}"))
                .stack_size(STACK)
                .spawn(move || {
                    loop {
                        let next = queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
                        let Some(item) = next else { break };
                        job(item);
                    }
                })
                .ok()
        })
        .collect();
    for h in handles {
        let _ = h.join();
    }
}

/// Один запуск ядра для группы серверов.
fn run_batch(bin: &CoreBin, servers: &[Server], dir: &Path, timeout: Duration, cb: &Callback) -> Result<(), String> {
    let ports = free_ports(servers.len())?;
    let items: Vec<(&Server, u16)> = servers.iter().zip(ports.iter().copied()).collect();
    let config = crate::cores::build_probe(bin.kind, &items);
    let tag = crate::model::new_id();
    let cfg_path = dir.join(format!("probe-{tag}.{}", bin.kind.config_ext()));
    let log_path = dir.join(format!("probe-{tag}.log"));
    crate::storage::write_atomic(&cfg_path, config.as_bytes()).map_err(|e| format!("Не удалось записать конфигурацию: {e}"))?;
    let cleanup = || {
        let _ = std::fs::remove_file(&cfg_path);
        let _ = std::fs::remove_file(&log_path);
        let _ = std::fs::remove_file(log_path.with_extension("prev.log"));
    };
    let mut process = match CoreProcess::start(bin, &cfg_path, &log_path) {
        Ok(p) => p,
        Err(e) => {
            cleanup();
            return Err(e);
        }
    };
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    let targets: Vec<(String, u16)> = servers.iter().zip(ports).map(|(s, p)| (s.id.clone(), p)).collect();
    let cb2 = Arc::clone(cb);
    pool(
        targets,
        Arc::new(move |(id, port): (String, u16)| {
            let r = if wait_listening(port, ready_deadline) { http_via_socks(port, timeout) } else { Err("ядро не отвечает".into()) };
            cb2(id, r);
        }),
    );
    process.stop();
    cleanup();
    Ok(())
}

/// Реальная задержка для серверов одного ядра. Если ядро не приняло общую
/// конфигурацию, серверы проверяются по одному — чтобы ошибка одного не
/// портила результат остальных.
pub fn real_delay(bin: &CoreBin, servers: Vec<Server>, dir: &Path, timeout: Duration, cb: &Callback) {
    for chunk in servers.chunks(BATCH) {
        if let Err(e) = run_batch(bin, chunk, dir, timeout, cb) {
            if chunk.len() == 1 {
                cb(chunk[0].id.clone(), Err(short(&e)));
                continue;
            }
            for s in chunk {
                if let Err(e) = run_batch(bin, std::slice::from_ref(s), dir, timeout, cb) {
                    cb(s.id.clone(), Err(short(&e)));
                }
            }
        }
    }
}

fn short(e: &str) -> String {
    let e = e.split(": ").last().unwrap_or(e);
    e.chars().take(80).collect()
}

/// Пинг списка серверов. Выполняется в собственном потоке и сразу возвращает управление.
pub fn ping_servers(servers: Vec<Server>, settings: Settings, core_dir: PathBuf, runtime_dir: PathBuf, cb: Callback) {
    let spawned = std::thread::Builder::new().name("vc-ping".into()).stack_size(256 * 1024).spawn(move || {
        let timeout = Duration::from_millis(settings.ping_timeout_ms.clamp(500, 30_000));
        let mut tcp = Vec::new();
        let mut by_core: HashMap<CoreKind, Vec<Server>> = HashMap::new();
        for s in servers {
            let real = settings.ping_mode == PingMode::Real || s.is_udp_based();
            if !real {
                tcp.push(s);
                continue;
            }
            match crate::cores::choose_installed(&s, &settings, &core_dir) {
                Choice::Use { core, .. } => by_core.entry(core).or_default().push(s),
                Choice::Need(kind) => cb(s.id, Err(format!("нужно ядро {}", kind.label()))),
                Choice::Unsupported(_) => cb(s.id, Err("не поддерживается".into())),
            }
        }
        let tcp_cb = Arc::clone(&cb);
        let tcp_targets: Vec<(String, String, u16)> = tcp.into_iter().map(|s| (s.id, s.address, s.port)).collect();
        if !tcp_targets.is_empty() {
            pool(tcp_targets, Arc::new(move |(id, host, port): (String, String, u16)| tcp_cb(id, crate::ping::tcp_ping(&host, port, timeout))));
        }
        let _ = std::fs::create_dir_all(&runtime_dir);
        for (kind, list) in by_core {
            match CoreBin::locate(kind, &core_dir) {
                Some(bin) => real_delay(&bin, list, &runtime_dir, timeout, &cb),
                None => list.into_iter().for_each(|s| cb(s.id, Err(format!("нужно ядро {}", kind.label())))),
            }
        }
    });
    if let Err(e) = spawned {
        log::error!("Не удалось запустить пинг: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    /// Обрабатывает один SOCKS5 CONNECT и отвечает локальным HTTP 204.
    fn serve_fake_socks(mut c: TcpStream) -> Result<(), String> {
        // На Windows accepted socket наследует non-blocking режим listener.
        // Переключаем его в blocking до SOCKS5 handshake.
        c.set_nonblocking(false).map_err(|e| format!("blocking socket mode: {e}"))?;
        c.set_read_timeout(Some(Duration::from_secs(15))).map_err(|e| format!("read timeout: {e}"))?;
        c.set_write_timeout(Some(Duration::from_secs(5))).map_err(|e| format!("write timeout: {e}"))?;

        let mut greeting = [0u8; 3];
        c.read_exact(&mut greeting).map_err(|e| format!("SOCKS greeting: {e}"))?;
        if greeting != [5, 1, 0] {
            return Err(format!("unexpected SOCKS greeting: {greeting:?}"));
        }
        c.write_all(&[5, 0]).map_err(|e| format!("SOCKS greeting response: {e}"))?;

        let mut request = [0u8; 4];
        c.read_exact(&mut request).map_err(|e| format!("SOCKS CONNECT header: {e}"))?;
        if request[..3] != [5, 1, 0] {
            return Err(format!("unexpected SOCKS CONNECT header: {request:?}"));
        }

        let host = match request[3] {
            1 => {
                let mut address = [0u8; 4];
                c.read_exact(&mut address).map_err(|e| format!("SOCKS IPv4 address: {e}"))?;
                std::net::Ipv4Addr::from(address).to_string()
            }
            3 => {
                let mut length = [0u8; 1];
                c.read_exact(&mut length).map_err(|e| format!("SOCKS domain length: {e}"))?;
                let mut address = vec![0u8; length[0] as usize];
                c.read_exact(&mut address).map_err(|e| format!("SOCKS domain: {e}"))?;
                String::from_utf8_lossy(&address).into_owned()
            }
            4 => {
                let mut address = [0u8; 16];
                c.read_exact(&mut address).map_err(|e| format!("SOCKS IPv6 address: {e}"))?;
                std::net::Ipv6Addr::from(address).to_string()
            }
            atyp => return Err(format!("unexpected SOCKS address type: {atyp}")),
        };
        let mut port = [0u8; 2];
        c.read_exact(&mut port).map_err(|e| format!("SOCKS destination port: {e}"))?;
        if host != TEST_HOST {
            return Err(format!("unexpected SOCKS host: {host}"));
        }

        c.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
            .map_err(|e| format!("SOCKS CONNECT response: {e}"))?;

        let mut http_request = Vec::with_capacity(256);
        loop {
            let mut byte = [0u8; 1];
            c.read_exact(&mut byte).map_err(|e| format!("HTTP request headers: {e}"))?;
            http_request.push(byte[0]);
            if http_request.ends_with(b"\r\n\r\n") {
                break;
            }
            if http_request.len() > 4096 {
                return Err("HTTP request headers are too large".into());
            }
        }
        if !http_request.starts_with(b"GET /generate_204 ") {
            return Err(format!("unexpected HTTP request: {}", String::from_utf8_lossy(&http_request)));
        }

        c.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .map_err(|e| format!("HTTP response: {e}"))?;
        c.flush().map_err(|e| format!("flush HTTP response: {e}"))?;
        Ok(())
    }

    /// Мини-SOCKS5 сервер для интеграционных тестов с реальным ядром.
    fn fake_socks() -> (u16, mpsc::Receiver<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (request_tx, request_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = ready_tx.send(());
            if let Some(stream) = listener.incoming().flatten().next() {
                let _ = request_tx.send(serve_fake_socks(stream).is_ok());
            }
        });
        ready_rx.recv_timeout(Duration::from_secs(5)).expect("fake SOCKS server did not start");
        (port, request_rx)
    }

    #[test]
    fn probe_requires_success_status_not_just_http() {
        assert!(validate_probe_status("HTTP/1.1 204 No Content\r\n").is_ok());
        assert!(validate_probe_status("HTTP/1.1 200 OK\r\n").unwrap_err().contains("200"));
        assert!(validate_probe_status("garbage").is_err());
    }

    #[test]
    fn socks_http_probe() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let client = std::thread::spawn(move || http_via_socks(port, Duration::from_secs(5)));
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("fake SOCKS server did not accept the probe: {error}"),
            }
        };

        let server_result = serve_fake_socks(stream);
        let result = client.join().expect("probe client thread panicked");
        assert!(server_result.is_ok(), "fake SOCKS server failed: {server_result:?}");
        assert!(result.is_ok(), "probe failed: {result:?}");

        let closed = free_ports(1).unwrap()[0];
        assert!(http_via_socks(closed, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn missing_core_reported() {
        let dir = std::env::temp_dir().join(format!("vc-probe-{}", crate::model::new_id()));
        let tuic = crate::uri::parse_link("tuic://b831381d-6324-4d53-ad4f-8cda48b30811:p@127.0.0.1:9#t").unwrap();
        let id = tuic.id.clone();
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        ping_servers(vec![tuic], Settings::default(), dir.join("core"), dir.join("rt"), Arc::new(move |id, r| tx.lock().unwrap().send((id, r)).unwrap()));
        let (got, r) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got, id);
        assert_eq!(r.unwrap_err(), "нужно ядро sing-box");
    }

    /// Реальное ядро (`XRAY_TEST_BIN`/`SINGBOX_TEST_BIN`/`MIHOMO_TEST_BIN`) и
    /// локальный SOCKS-«сервер»: задержка измеряется через ядро. Сеть не нужна —
    /// ядро соединяется с нашим фейковым SOCKS5, который отвечает 204.
    #[test]
    fn real_core_probe_through_socks_server() {
        for (var, kind) in [("XRAY_TEST_BIN", CoreKind::Xray), ("SINGBOX_TEST_BIN", CoreKind::SingBox), ("MIHOMO_TEST_BIN", CoreKind::Mihomo)] {
            let Ok(path) = std::env::var(var) else { continue };
            let bin = CoreBin { kind, path: PathBuf::from(path) };
            let dir = std::env::temp_dir().join(format!("vc-probe-{}", crate::model::new_id()));
            std::fs::create_dir_all(&dir).unwrap();
            let (up, _request_rx) = fake_socks();
            let ok = crate::uri::parse_link(&format!("socks5://127.0.0.1:{up}#ok")).unwrap();
            let dead_port = free_ports(1).unwrap()[0];
            let dead = crate::uri::parse_link(&format!("socks5://127.0.0.1:{dead_port}#dead")).unwrap();
            let (ok_id, dead_id) = (ok.id.clone(), dead.id.clone());
            let results = Arc::new(Mutex::new(HashMap::new()));
            let r2 = Arc::clone(&results);
            let cb: Callback = Arc::new(move |id, r| {
                r2.lock().unwrap().insert(id, r);
            });
            real_delay(&bin, vec![ok, dead], &dir, Duration::from_secs(4), &cb);
            let res = results.lock().unwrap();
            assert!(res[&ok_id].is_ok(), "{kind:?}: {:?}", res[&ok_id]);
            assert!(res[&dead_id].is_err(), "{kind:?}");
            // Временные файлы удалены.
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "{kind:?}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Сквозная проверка протоколов: локальный сервер sing-box (TLS с
    /// самоподписанным сертификатом) и клиент через каждое ядро, которое этот
    /// протокол поддерживает. Запрос уходит в интернет: нужен `VC_TEST_NET=1`.
    #[test]
    fn e2e_protocols_against_local_server() {
        let (Ok(sb), Ok(_)) = (std::env::var("SINGBOX_TEST_BIN"), std::env::var("VC_TEST_NET")) else { return };
        let dir = std::env::temp_dir().join(format!("vc-e2e-{}", crate::model::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
        let ok = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=test.local", "-addext", "subjectAltName=DNS:test.local"])
            .arg("-keyout").arg(&key).arg("-out").arg(&cert)
            .output().unwrap();
        assert!(ok.status.success());
        let der = std::process::Command::new("openssl").args(["x509", "-outform", "der", "-in"]).arg(&cert).output().unwrap().stdout;
        let pin: String = sha2::Digest::finalize(<sha2::Sha256 as sha2::Digest>::new_with_prefix(&der)).iter().map(|b| format!("{b:02x}")).collect();

        const U: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let p = free_ports(10).unwrap();
        let tls = |alpn: &[&str]| serde_json::json!({ "enabled": true, "alpn": alpn, "certificate_path": cert, "key_path": key });
        let server = serde_json::json!({
            "log": { "level": "error" },
            "inbounds": [
                { "type": "hysteria2", "listen": "127.0.0.1", "listen_port": p[0], "users": [{ "password": "pw" }], "obfs": { "type": "salamander", "password": "obfspass" }, "tls": tls(&["h3"]) },
                { "type": "tuic", "listen": "127.0.0.1", "listen_port": p[1], "users": [{ "uuid": U, "password": "pw" }], "tls": tls(&["h3"]) },
                { "type": "anytls", "listen": "127.0.0.1", "listen_port": p[2], "users": [{ "password": "pw" }], "tls": tls(&[]) },
                { "type": "vless", "listen": "127.0.0.1", "listen_port": p[3], "users": [{ "uuid": U }], "tls": tls(&["h2"]), "transport": { "type": "http", "path": "/h2" } },
                { "type": "vless", "listen": "127.0.0.1", "listen_port": p[4], "users": [{ "uuid": U }], "tls": tls(&["h3"]), "transport": { "type": "quic" } },
                { "type": "trojan", "listen": "127.0.0.1", "listen_port": p[5], "users": [{ "password": "pw" }], "tls": tls(&[]), "transport": { "type": "ws", "path": "/ws" } },
                { "type": "shadowsocks", "listen": "127.0.0.1", "listen_port": p[6], "method": "aes-256-gcm", "password": "pw" },
                { "type": "hysteria", "listen": "127.0.0.1", "listen_port": p[7], "users": [{ "auth_str": "au" }], "up_mbps": 100, "down_mbps": 100, "obfs": "xo", "tls": tls(&["hysteria"]) },
                { "type": "socks", "listen": "127.0.0.1", "listen_port": p[8], "users": [{ "username": "u", "password": "p" }] },
                { "type": "naive", "listen": "127.0.0.1", "listen_port": p[9], "users": [{ "username": "u", "password": "p" }], "tls": tls(&[]) }
            ],
            "outbounds": [{ "type": "direct" }]
        });
        let srv_cfg = dir.join("server.json");
        std::fs::write(&srv_cfg, server.to_string()).unwrap();
        let mut srv = std::process::Command::new(&sb).args(["run", "-c"]).arg(&srv_cfg).stderr(std::process::Stdio::piped()).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        assert!(srv.try_wait().unwrap().is_none(), "сервер sing-box не запустился");

        let b64 = |t: &str| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, t);
        let links = vec![
            format!("hysteria2://pw@127.0.0.1:{}?sni=test.local&insecure=1&obfs=salamander&obfs-password=obfspass#hy2", p[0]),
            format!("hysteria2://pw@127.0.0.1:{}?sni=test.local&pinSHA256={pin}&obfs=salamander&obfs-password=obfspass#hy2-pin", p[0]),
            format!("tuic://{U}:pw@127.0.0.1:{}?sni=test.local&allow_insecure=1&congestion_control=bbr#tuic", p[1]),
            format!("anytls://pw@127.0.0.1:{}?sni=test.local&insecure=1#anytls", p[2]),
            format!("vless://{U}@127.0.0.1:{}?type=h2&security=tls&sni=test.local&path=%2Fh2&allowInsecure=1#h2", p[3]),
            format!("vless://{U}@127.0.0.1:{}?type=quic&security=tls&sni=test.local&allowInsecure=1#quic", p[4]),
            format!("trojan://pw@127.0.0.1:{}?type=ws&path=%2Fws&sni=test.local&allowInsecure=1#trojan-ws", p[5]),
            format!("trojan://pw@127.0.0.1:{}?type=ws&path=%2Fws&sni=test.local&pcs={pin}#trojan-ws-pin", p[5]),
            format!("ss://{}@127.0.0.1:{}#ss", b64("aes-256-gcm:pw"), p[6]),
            format!("hysteria://127.0.0.1:{}?auth=au&peer=test.local&insecure=1&upmbps=50&downmbps=50&obfsParam=xo#hy1", p[7]),
            format!("socks5://u:p@127.0.0.1:{}#socks", p[8]),
            // NaiveProxy (Cronet) не умеет отключать проверку сертификата, а
            // самоподписанному он не доверяет: ожидаем понятный отказ, а не зависание.
        ];
        let mut cores = vec![(CoreKind::SingBox, PathBuf::from(&sb))];
        for (var, kind) in [("XRAY_TEST_BIN", CoreKind::Xray), ("MIHOMO_TEST_BIN", CoreKind::Mihomo)] {
            if let Ok(b) = std::env::var(var) {
                cores.push((kind, PathBuf::from(b)));
            }
        }
        let mut failures = Vec::new();
        let mut passed = Vec::new();
        for (kind, path) in &cores {
            let bin = CoreBin { kind: *kind, path: path.clone() };
            for link in &links {
                let s = crate::uri::parse_link(link).unwrap_or_else(|e| panic!("{link}: {e}"));
                if !matches!(crate::cores::support(*kind, &s), crate::cores::Support::Full) {
                    continue;
                }
                let res = Arc::new(Mutex::new(None));
                let r2 = Arc::clone(&res);
                let cb: Callback = Arc::new(move |_, r| *r2.lock().unwrap() = Some(r));
                real_delay(&bin, vec![s.clone()], &dir, Duration::from_secs(8), &cb);
                match res.lock().unwrap().take() {
                    Some(Ok(ms)) => passed.push(format!("{} {} {ms} мс", kind.label(), s.name)),
                    other => failures.push(format!("{} {}: {other:?}", kind.label(), s.name)),
                }
            }
        }
        let naive = crate::uri::parse_link(&format!("naive+https://u:p@127.0.0.1:{}?sni=test.local#naive", p[9])).unwrap();
        let res = Arc::new(Mutex::new(None));
        let r2 = Arc::clone(&res);
        let cb: Callback = Arc::new(move |_, r| *r2.lock().unwrap() = Some(r));
        real_delay(&CoreBin { kind: CoreKind::SingBox, path: PathBuf::from(&sb) }, vec![naive], &dir, Duration::from_secs(8), &cb);
        assert!(matches!(res.lock().unwrap().take(), Some(Err(_))), "naive с недоверенным сертификатом должен завершиться ошибкой");
        let _ = srv.kill();
        let _ = srv.wait();
        let _ = std::fs::remove_dir_all(&dir);
        eprintln!("успешно:\n  {}", passed.join("\n  "));
        assert!(failures.is_empty(), "ошибки:\n{}", failures.join("\n"));
    }
}
