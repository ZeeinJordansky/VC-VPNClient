//! Локальная веб-панель управления. Сервер слушает только loopback и
//! требует случайный токен, который не передаётся в URL-запросах.

use super::app::{Event, Notifier};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Clone, Debug)]
pub enum WebCommand {
    State,
    Connect,
    Disconnect,
    Ping,
    Select(String),
    Import(String),
    Enable,
    Disable,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ControlInfo {
    port: u16,
    token: String,
}

pub struct WebServer {
    enabled: Arc<AtomicBool>,
    stopping: Arc<AtomicBool>,
    port: u16,
    token: String,
    control_file: PathBuf,
    thread: Option<JoinHandle<()>>,
}

impl WebServer {
    pub fn start(bootstrap_dir: PathBuf, notifier: Notifier, enabled: bool) -> Result<Self, String> {
        fs::create_dir_all(&bootstrap_dir).map_err(|e| format!("Не удалось создать папку веб-панели: {e}"))?;
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("Не удалось запустить локальную веб-панель: {e}"))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();

        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|e| format!("Не удалось получить случайный ключ веб-панели: {e}"))?;
        let token = secret.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let token_for_thread = Arc::new(token.clone());
        let enabled_flag = Arc::new(AtomicBool::new(enabled));
        let stopping = Arc::new(AtomicBool::new(false));
        let control_file = bootstrap_dir.join("web-control.json");
        let control = serde_json::to_vec(&ControlInfo { port, token: token.clone() }).map_err(|e| e.to_string())?;
        vc::storage::write_atomic(&control_file, &control).map_err(|e| format!("Не удалось записать параметры локальной панели: {e}"))?;

        let enabled_for_thread = Arc::clone(&enabled_flag);
        let stopping_for_thread = Arc::clone(&stopping);
        let notifier_for_thread = notifier.clone();
        let active_requests = Arc::new(AtomicUsize::new(0));
        let active_for_thread = Arc::clone(&active_requests);
        let server_thread = match thread::Builder::new().name("vc-web-server".into()).spawn(move || {
            while !stopping_for_thread.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, address)) => {
                        if !address.ip().is_loopback() {
                            continue;
                        }
                        let enabled = Arc::clone(&enabled_for_thread);
                        let token = Arc::clone(&token_for_thread);
                        let active = active_for_thread.fetch_add(1, Ordering::AcqRel);
                        if active >= 8 {
                            active_for_thread.fetch_sub(1, Ordering::AcqRel);
                            let mut stream = stream;
                            respond(&mut stream, 503, "text/plain; charset=utf-8", "Too many local requests", None);
                            continue;
                        }
                        let active_slot = Arc::clone(&active_for_thread);
                        let active_on_error = Arc::clone(&active_for_thread);
                        let notifier = notifier_for_thread.clone();
                        if let Err(error) = thread::Builder::new().name("vc-web-request".into()).spawn(move || {
                            let _slot = ActiveRequest(active_slot);
                            handle_request(stream, port, &token, &enabled, &notifier);
                        }) {
                            active_on_error.fetch_sub(1, Ordering::AcqRel);
                            log::warn!("Не удалось обработать запрос веб-панели: {error}");
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(35));
                    }
                    Err(error) => {
                        log::warn!("Локальная веб-панель: {error}");
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        }) {
            Ok(thread) => thread,
            Err(error) => {
                let _ = fs::remove_file(&control_file);
                return Err(format!("Не удалось создать поток веб-панели: {error}"));
            }
        };

        Ok(Self {
            enabled: enabled_flag,
            stopping,
            port,
            token,
            control_file,
            thread: Some(server_thread),
        })
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/#token={}", self.port, self.token)
    }
}

impl Drop for WebServer {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = fs::remove_file(&self.control_file);
    }
}

struct ActiveRequest(Arc<AtomicUsize>);

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::with_capacity(max_bytes.min(256));
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Incomplete HTTP line"))
            };
        }

        let bytes_to_read = available
            .iter()
            .position(|byte| *byte == b'\\n')
            .map_or(available.len(), |index| index + 1);
        if line.len().saturating_add(bytes_to_read) > max_bytes {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP line is too large"));
        }

        line.extend_from_slice(&available[..bytes_to_read]);
        reader.consume(bytes_to_read);
        if line.last() == Some(&b'\\n') {
            return Ok(Some(line));
        }
    }
}

fn handle_request(mut stream: TcpStream, port: u16, token: &str, enabled: &AtomicBool, notifier: &Notifier) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
    match stream.peer_addr() {
        Ok(address) if address.ip().is_loopback() => {}
        _ => {
            respond(&mut stream, 403, "text/plain; charset=utf-8", "Forbidden", None);
            return;
        }
    }

    let cloned = match stream.try_clone() {
        Ok(stream) => stream,
        Err(_) => return,
    };
    let mut reader = BufReader::new(cloned);
    const MAX_REQUEST_LINE: usize = 4096;
    const MAX_HEADER_BYTES: usize = 16 * 1024;

    let request_bytes = match read_bounded_line(&mut reader, MAX_REQUEST_LINE) {
        Ok(Some(line)) => line,
        Ok(None) | Err(_) => {
            respond(&mut stream, 400, "text/plain; charset=utf-8", "Bad request", None);
            return;
        }
    };
    let request_line = match String::from_utf8(request_bytes.clone()) {
        Ok(line) => line,
        Err(_) => {
            respond(&mut stream, 400, "text/plain; charset=utf-8", "Bad request", None);
            return;
        }
    };
    let mut request = request_line.split_ascii_whitespace();
    let method = request.next().unwrap_or_default();
    let target = request.next().unwrap_or_default();
    let version = request.next().unwrap_or_default();
    let path = target.split('?').next().unwrap_or_default();
    if request.next().is_some()
        || !matches!(method, "GET" | "POST")
        || !target.starts_with('/')
        || path.is_empty()
        || version != "HTTP/1.1"
    {
        respond(&mut stream, 400, "text/plain; charset=utf-8", "Bad request", None);
        return;
    }

    let mut headers = HashMap::new();
    let mut header_bytes = request_bytes.len();
    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(header_bytes);
        if remaining == 0 {
            respond(&mut stream, 431, "text/plain; charset=utf-8", "Headers too large", None);
            return;
        }
        let line = match read_bounded_line(&mut reader, remaining.min(4096)) {
            Ok(Some(line)) => line,
            Ok(None) | Err(_) => {
                respond(&mut stream, 400, "text/plain; charset=utf-8", "Bad header", None);
                return;
            }
        };
        header_bytes += line.len();
        let line = match String::from_utf8(line) {
            Ok(line) => line,
            Err(_) => {
                respond(&mut stream, 400, "text/plain; charset=utf-8", "Bad header", None);
                return;
            }
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            respond(&mut stream, 400, "text/plain; charset=utf-8", "Bad header", None);
            return;
        };
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() || headers.insert(name, value.trim().to_string()).is_some() {
            respond(&mut stream, 400, "text/plain; charset=utf-8", "Duplicate or empty header", None);
            return;
        }
    }

    if headers.contains_key("transfer-encoding") {
        respond(&mut stream, 400, "text/plain; charset=utf-8", "Unsupported transfer encoding", None);
        return;
    }

    let host = headers.get("host").map(String::as_str).unwrap_or_default();
    let expected_host = format!("127.0.0.1:{port}");
    if host != expected_host && host != format!("localhost:{port}") {
        respond(&mut stream, 403, "text/plain; charset=utf-8", "Invalid host", None);
        return;
    }
    if let Some(origin) = headers.get("origin") {
        let expected_origin = format!("http://127.0.0.1:{port}");
        let localhost_origin = format!("http://localhost:{port}");
        if origin != &expected_origin && origin != &localhost_origin {
            respond(&mut stream, 403, "text/plain; charset=utf-8", "Invalid origin", None);
            return;
        }
    }

    // Главная страница не содержит состояния приложения. Ключ доступа хранится
    // во fragment части URL и используется только в заголовке API-запросов.
    if method == "GET" && path == "/" {
        if !enabled.load(Ordering::Acquire) {
            respond(&mut stream, 403, "text/plain; charset=utf-8", "Веб-панель отключена. Запустите vclient web.", None);
            return;
        }
        respond(&mut stream, 200, "text/html; charset=utf-8", DASHBOARD, Some("default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'"));
        return;
    }

    if !headers.get("authorization").is_some_and(|value| value == &format!("Bearer {token}")) {
        respond_json(&mut stream, 401, r#"{"error":"Требуется ключ доступа"}"#);
        return;
    }

    let content_length = match headers.get("content-length") {
        Some(value) => match value.parse::<usize>() {
            Ok(length) => length,
            Err(_) => {
                respond(&mut stream, 400, "text/plain; charset=utf-8", "Invalid content length", None);
                return;
            }
        },
        None => 0,
    };
    if content_length > 8192 {
        respond(&mut stream, 413, "text/plain; charset=utf-8", "Body too large", None);
        return;
    }
    let mut body = vec![0u8; content_length];
    if reader.read_exact(&mut body).is_err() {
        respond(&mut stream, 400, "text/plain; charset=utf-8", "Incomplete body", None);
        return;
    }

    if path == "/__control/web/start" && method == "POST" {
        match dispatch(notifier, WebCommand::Enable) {
            Ok(message) => respond_json(&mut stream, 200, &serde_json::json!({"ok": true, "message": message}).to_string()),
            Err(error) => respond_json(&mut stream, 500, &serde_json::json!({"error": error}).to_string()),
        }
        return;
    }
    if path == "/__control/web/off" && method == "POST" {
        match dispatch(notifier, WebCommand::Disable) {
            Ok(message) => respond_json(&mut stream, 200, &serde_json::json!({"ok": true, "message": message}).to_string()),
            Err(error) => respond_json(&mut stream, 500, &serde_json::json!({"error": error}).to_string()),
        }
        return;
    }

    if !enabled.load(Ordering::Acquire) {
        respond_json(&mut stream, 403, r#"{"error":"Веб-панель отключена"}"#);
        return;
    }

    if method == "POST" && path == "/api/import" {
        let text = match String::from_utf8(body) {
            Ok(text) if text.len() <= 8192 => text,
            _ => {
                respond_json(&mut stream, 400, r#"{"error":"QR-код содержит некорректный или слишком большой текст"}"#);
                return;
            }
        };
        match dispatch(notifier, WebCommand::Import(text)) {
            Ok(payload) => respond_json(&mut stream, 200, &payload),
            Err(error) => respond_json(&mut stream, 400, &serde_json::json!({"error": error}).to_string()),
        }
        return;
    }

    let command = match (method, path) {
        ("GET", "/api/state") => WebCommand::State,
        ("POST", "/api/connect") => WebCommand::Connect,
        ("POST", "/api/disconnect") => WebCommand::Disconnect,
        ("POST", "/api/ping") => WebCommand::Ping,
        ("POST", "/api/select") => {
            #[derive(serde::Deserialize)]
            struct SelectRequest {
                id: String,
            }
            match serde_json::from_slice::<SelectRequest>(&body) {
                Ok(data) if !data.id.is_empty() && data.id.len() <= 128 => WebCommand::Select(data.id),
                _ => {
                    respond_json(&mut stream, 400, r#"{"error":"Некорректный идентификатор сервера"}"#);
                    return;
                }
            }
        }
        _ => {
            respond_json(&mut stream, 404, r#"{"error":"Маршрут не найден"}"#);
            return;
        }
    };

    match dispatch(notifier, command) {
        Ok(payload) => respond_json(&mut stream, 200, &payload),
        Err(error) => respond(&mut stream, 504, "application/json; charset=utf-8", &serde_json::json!({"error": error}).to_string(), None),
    }
}

fn dispatch(notifier: &Notifier, command: WebCommand) -> Result<String, String> {
    let (reply_tx, reply_rx) = std::sync::mpsc::channel();
    notifier.send(Event::WebControl { command, reply: reply_tx });
    reply_rx.recv_timeout(Duration::from_secs(6)).map_err(|_| "Приложение не ответило. Проверьте, открыто ли окно VC.".to_string())?
}

fn respond_json(stream: &mut TcpStream, status: u16, body: &str) {
    respond(stream, status, "application/json; charset=utf-8", body, None);
}

fn respond(stream: &mut TcpStream, status: u16, content_type: &str, body: &str, csp: Option<&str>) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        504 => "Gateway Timeout",
        _ => "Error",
    };
    let mut headers = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n",
        body.len()
    );
    if let Some(csp) = csp {
        headers.push_str(&format!("Content-Security-Policy: {csp}\r\n"));
    }
    headers.push_str("\r\n");
    let _ = stream.write_all(headers.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn bounded_http_line_accepts_valid_lines_and_eof() {
        let mut input = Cursor::new(b"Host: 127.0.0.1:1234\\r\\n\\r\\n".to_vec());
        assert_eq!(
            read_bounded_line(&mut input, 64).unwrap().unwrap(),
            b"Host: 127.0.0.1:1234\\r\\n"
        );
        assert_eq!(read_bounded_line(&mut input, 64).unwrap().unwrap(), b"\\r\\n");
        assert!(read_bounded_line(&mut input, 64).unwrap().is_none());
    }

    #[test]
    fn bounded_http_line_rejects_long_or_incomplete_lines() {
        let mut long = Cursor::new(b"123456789\\n".to_vec());
        assert_eq!(
            read_bounded_line(&mut long, 8).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let mut incomplete = Cursor::new(b"Host: value".to_vec());
        assert_eq!(
            read_bounded_line(&mut incomplete, 32).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}

const DASHBOARD: &str = r#"<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VC · Веб-панель</title>
<style>
:root{color-scheme:dark;font-family:Inter,"Segoe UI",sans-serif;background:#101419;color:#e8edf2;font-synthesis:none}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:linear-gradient(145deg,#141b22,#0f1318 55%,#111a20)}
main{max-width:1040px;margin:0 auto;padding:32px 22px 64px}
header{display:flex;align-items:center;justify-content:space-between;gap:18px;margin-bottom:28px}
.brand{display:flex;align-items:center;gap:13px}.logo{width:44px;height:44px;display:grid;place-items:center;border:1px solid #3b4a56;border-radius:13px;background:#1a242d;font-weight:800;letter-spacing:-1px}
h1{font-size:21px;margin:0 0 4px;letter-spacing:-.4px}.sub{color:#8f9eaa;font-size:13px}
.pill{border:1px solid #34434e;border-radius:999px;padding:8px 12px;color:#a8c9b4;font-size:12px}
.panel{background:#192129;border:1px solid #2b3944;border-radius:17px;padding:20px;margin:14px 0}
.panel-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px}
h2{font-size:15px;margin:0;font-weight:650}button,select{font:inherit}
button{border:1px solid #43515c;background:#25323c;color:#e8edf2;border-radius:10px;padding:10px 14px;cursor:pointer;transition:background .15s,border-color .15s}
button:hover{background:#30414d;border-color:#637684}button:disabled{opacity:.5;cursor:default}
.primary{background:#b3d9c0;border-color:#b3d9c0;color:#14221a;font-weight:700}.primary:hover{background:#c9e8d2;border-color:#c9e8d2}
.danger{background:#40292b;border-color:#694144}.actions{display:flex;gap:8px;flex-wrap:wrap}
.metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.metric{padding:14px;border:1px solid #2d3b46;border-radius:12px;background:#151d24}.metric small{display:block;color:#8f9eaa;margin-bottom:7px}.metric strong{font-size:16px}
.servers{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.server{padding:15px;border:1px solid #2e3b46;border-radius:13px;background:#151d24;min-width:0}
.server.selected{border-color:#8fbaa0;background:#192720}
.server-top{display:flex;justify-content:space-between;gap:12px;align-items:center}.server-name{font-weight:650;overflow-wrap:anywhere}
.server-meta{color:#94a3af;font-size:12px;margin:8px 0 12px;overflow-wrap:anywhere}.server-actions{display:flex;justify-content:space-between;align-items:center;gap:8px}
.muted{color:#93a1ac;font-size:12px}.error{color:#f0a3a3;min-height:20px;margin:12px 0 0}
.file-button{border:1px solid #43515c;background:#25323c;color:#e8edf2;border-radius:10px;padding:10px 14px;cursor:pointer}
#qr-video{display:none;width:min(100%,520px);margin-top:14px;border:1px solid #34434e;border-radius:12px;background:#0d1216}

@media(max-width:680px){main{padding:20px 14px 40px}.servers{grid-template-columns:1fr}.metrics{grid-template-columns:1fr}header{align-items:flex-start;flex-direction:column}}
</style>
</head>
<body>
<main>
<header>
 <div class="brand"><div class="logo">VC</div><div><h1>VC · VPNClient</h1><div class="sub">Локальная панель управления</div></div></div>
 <div class="pill" id="status">Соединение с приложением…</div>
</header>
<section class="panel">
 <div class="panel-head"><h2>Подключение</h2><span class="muted" id="mode">—</span></div>
 <div class="metrics">
  <div class="metric"><small>Состояние</small><strong id="connection">—</strong></div>
  <div class="metric"><small>Текущий сервер</small><strong id="current">—</strong></div>
  <div class="metric"><small>Серверов в списке</small><strong id="count">—</strong></div>
 </div>
 <div class="actions" style="margin-top:16px">
  <button class="primary" id="connect">Подключить VPN</button>
  <button id="refresh">Обновить</button>
  <button id="ping">Проверить задержку</button>
 </div>
</section>
<section class="panel">
 <div class="panel-head"><h2>Импорт по QR-коду</h2><span class="muted">Сервер или подписка</span></div>
 <div class="actions">
  <button class="primary" id="start-camera">Открыть камеру</button>
  <label class="file-button">Выбрать изображение <input id="qr-file" type="file" accept="image/*" hidden></label>
  <button id="stop-camera" disabled>Остановить камеру</button>
 </div>
 <video id="qr-video" playsinline muted></video>
 <div class="muted" id="qr-hint" style="margin-top:10px">Наведите камеру на QR-код ссылки сервера или подписки.</div>
</section>
<section class="panel">
 <div class="panel-head"><h2>Серверы</h2><span class="muted">Порядок как в приложении</span></div>
 <div class="servers" id="servers"></div>
 <div class="muted" style="margin-top:14px">Ссылки, ключи и пароли серверов в браузер не передаются.</div>
</section>
<div class="error" id="error" role="status"></div>
</main>
<script>
(() => {
 const fragment = new URLSearchParams(location.hash.slice(1));
 const supplied = fragment.get("token");
 if (supplied) sessionStorage.setItem("vc-web-token", supplied);
 history.replaceState(null, "", location.pathname);
 const token = sessionStorage.getItem("vc-web-token");
 const $ = id => document.getElementById(id);
 if (!token) { $("error").textContent = "Нет ключа доступа. Запустите панель командой vclient web."; return; }
 async function api(path, method="GET", body=null) {
  const options = {method, headers:{"Authorization":"Bearer "+token}};
  if (body !== null) { options.headers["Content-Type"]="application/json"; options.body=JSON.stringify(body); }
  const response = await fetch(path, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Ошибка запроса: "+response.status);
  return data;
 }
 function button(label, action, primary=false) {
  const node=document.createElement("button"); node.textContent=label;
  if(primary) node.className="primary";
  node.addEventListener("click", async () => { try { $("error").textContent=""; await action(); await refresh(); } catch(e) { $("error").textContent=e.message; } });
  return node;
 }
 async function refresh() {
  try {
   const state=await api("/api/state");
   $("status").textContent="VC доступен · только localhost";
   $("connection").textContent=state.connection_label;
   $("current").textContent=state.current_server || "Не выбран";
   $("count").textContent=String(state.servers.length);
   $("mode").textContent=state.mode;
   $("connect").textContent=state.connection==="connected" ? "Отключить VPN" : "Подключить VPN";
   $("connect").className=state.connection==="connected" ? "danger" : "primary";
   $("connect").disabled=state.connection==="connecting";
   $("connect").onclick=async()=>{try{await api(state.connection==="connected"?"/api/disconnect":"/api/connect","POST",{});await refresh();}catch(e){$("error").textContent=e.message;}};
   const list=$("servers"); list.replaceChildren();
   for(const server of state.servers) {
    const card=document.createElement("article"); card.className="server"+(server.selected?" selected":"");
    const top=document.createElement("div"); top.className="server-top";
    const name=document.createElement("div"); name.className="server-name"; name.textContent=server.name;
    const ping=document.createElement("span"); ping.className="muted"; ping.textContent=server.ping;
    top.append(name,ping);
    const meta=document.createElement("div"); meta.className="server-meta"; meta.textContent=server.protocol+" · "+server.endpoint;
    const actions=document.createElement("div"); actions.className="server-actions";
    const selected=document.createElement("span"); selected.className="muted"; selected.textContent=server.selected?"Выбран":"";
    actions.append(selected,button(server.selected?"Выбран":"Выбрать",()=>api("/api/select","POST",{id:server.id})));
    card.append(top,meta,actions); list.append(card);
   }
   $("error").textContent="";
  } catch(e) { $("status").textContent="Нет связи с VC"; $("error").textContent=e.message; }
 }
 let scanner=null, camera=null, scanning=false;
 async function importQr(value) {
  const response=await fetch("/api/import",{method:"POST",headers:{"Authorization":"Bearer "+token,"Content-Type":"text/plain; charset=utf-8"},body:value});
  const data=await response.json().catch(()=>({}));
  if(!response.ok) throw new Error(data.error||"Не удалось импортировать QR-код");
  $("qr-hint").textContent=data.message||"QR-код импортирован";
  stopCamera(); await refresh();
 }
 function stopCamera() {
  scanning=false;
  if(camera) { camera.getTracks().forEach(track=>track.stop()); camera=null; }
  $("qr-video").srcObject=null; $("qr-video").style.display="none"; $("stop-camera").disabled=true;
 }
 async function scanVideo() {
  if(!scanning||!camera) return;
  try {
   const codes=await scanner.detect($("qr-video"));
   if(codes.length) { await importQr(codes[0].rawValue); return; }
   requestAnimationFrame(scanVideo);
  } catch(e) { $("qr-hint").textContent=e.message; stopCamera(); }
 }
 $("start-camera").addEventListener("click",async()=>{
  try {
   if(!("BarcodeDetector" in window)) throw new Error("Сканирование камерой не поддерживается этим браузером. Выберите изображение QR-кода.");
   scanner=new BarcodeDetector({formats:["qr_code"]});
   camera=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:"environment"}},audio:false});
   $("qr-video").srcObject=camera; $("qr-video").style.display="block"; await $("qr-video").play();
   $("stop-camera").disabled=false; $("qr-hint").textContent="Камера активна. Наведите QR-код в кадр.";
   scanning=true; requestAnimationFrame(scanVideo);
  } catch(e) { $("qr-hint").textContent=e.message; stopCamera(); }
 });
 $("stop-camera").addEventListener("click",stopCamera);
 $("qr-file").addEventListener("change",async event=>{
  const file=event.target.files?.[0]; if(!file) return;
  try {
   if(!("BarcodeDetector" in window)) throw new Error("Этот браузер не умеет читать QR-коды из изображений.");
   scanner=new BarcodeDetector({formats:["qr_code"]});
   const bitmap=await createImageBitmap(file);
   const codes=await scanner.detect(bitmap); bitmap.close();
   if(!codes.length) throw new Error("QR-код на изображении не найден.");
   await importQr(codes[0].rawValue);
  } catch(e) { $("qr-hint").textContent=e.message; }
  finally { event.target.value=""; }
 });
 $("refresh").addEventListener("click",refresh);
 $("ping").addEventListener("click",async()=>{try{await api("/api/ping","POST",{});await refresh();}catch(e){$("error").textContent=e.message;}});
 refresh(); setInterval(refresh,3000);
})();
</script>
</body>
</html>"#;
