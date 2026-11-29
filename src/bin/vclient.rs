use serde::Deserialize;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[derive(Deserialize)]
struct ControlInfo {
    port: u16,
    token: String,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("vclient: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("web") {
        println!("VC command line\n\n  vclient web       Запустить локальную веб-панель и открыть браузер\n  vclient web off   Выключить веб-панель");
        return Ok(());
    }

    let off = args.get(1).map(String::as_str) == Some("off");
    if args.len() > 2 || (args.len() == 2 && !off) {
        return Err("использование: vclient web [off]".into());
    }

    let control_file = vc::storage::default_bootstrap_dir().join("web-control.json");
    if off {
        let Some(info) = load_control(&control_file) else {
            println!("Веб-панель уже выключена или приложение VC не запущено.");
            return Ok(());
        };
        match request(&info, "/__control/web/off") {
            Ok(body) => println!("{}", response_message(&body, "Веб-панель выключена.")),
            Err(_) => println!("Веб-панель уже выключена или приложение VC не запущено."),
        }
        return Ok(());
    }

    let info = match load_control(&control_file) {
        Some(info) if request(&info, "/__control/web/start").is_ok() => info,
        _ => start_application(&control_file)?,
    };

    let url = format!("http://127.0.0.1:{}/#token={}", info.port, info.token);
    vc::platform::open_local_url(&url);
    println!("Веб-панель запущена: http://127.0.0.1:{}/", info.port);
    println!("Для завершения: vclient web off");
    Ok(())
}

fn load_control(path: &Path) -> Option<ControlInfo> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn start_application(control_file: &Path) -> Result<ControlInfo, String> {
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    let app = current.with_file_name("VC.exe");
    if !app.is_file() {
        return Err(format!("Не найден {}. Поместите vclient.exe рядом с VC.exe.", app.display()));
    }
    Command::new(&app)
        .arg("--start-web")
        .spawn()
        .map_err(|e| format!("Не удалось запустить VC: {e}"))?;

    for _ in 0..100 {
        if let Some(info) = load_control(control_file)
            && request(&info, "/__control/web/start").is_ok()
        {
            return Ok(info);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("VC не запустил локальную веб-панель за 10 секунд. Проверьте, не запущена ли другая версия приложения.".into())
}

fn request(info: &ControlInfo, path: &str) -> Result<String, String> {
    let address = SocketAddr::from(([127, 0, 0, 1], info.port));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))
        .map_err(|e| format!("локальный сервер недоступен: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(4))).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(Duration::from_secs(4))).map_err(|e| e.to_string())?;
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        info.port, info.token
    )
    .map_err(|e| e.to_string())?;

    let mut response = Vec::new();
    stream.read_to_end(&mut response).map_err(|e| e.to_string())?;
    let response = String::from_utf8_lossy(&response);
    let (headers, body) = response.split_once("\r\n\r\n").ok_or("некорректный ответ локального сервера")?;
    let status = headers.lines().next().unwrap_or_default();
    if !status.contains(" 200 ") {
        return Err(format!("локальный сервер ответил {status}: {body}"));
    }
    Ok(body.trim().to_string())
}

fn response_message(body: &str, fallback: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value.get("message").and_then(|message| message.as_str()).map(str::to_string))
        .unwrap_or_else(|| fallback.to_string())
}
