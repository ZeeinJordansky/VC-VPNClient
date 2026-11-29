//! Генерация JSON-конфигурации xray-core для выбранного сервера и режима.
//!
//! Формат сверен с xray-core v26.11.9 (`xray run -test`): в этой версии удалён
//! `allowInsecure` (вместо него `pinnedPeerCertSha256`/`verifyPeerCertByName`),
//! а TUN-входящий умеет сам настраивать маршруты и блокировать DNS-утечки.

use crate::model::{Protocol, Server, VpnMode};
use serde_json::{Map, Value, json};
use std::net::IpAddr;

pub const TUN_NAME: &str = "VC-VPN-TUN";

/// Адреса, которые не нужно отправлять в туннель при включённом «обходе локальной сети».
pub const PRIVATE_CIDRS: [&str; 9] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
    "fe80::/10",
    "::1/128",
];

fn tun_adapter_name() -> String {
    format!("{TUN_NAME}-{}", crate::model::new_id())
}

#[derive(Clone, Debug)]
pub struct BuildOptions {
    pub mode: VpnMode,
    pub socks_port: u16,
    pub http_port: u16,
    pub bypass_lan: bool,
    pub bypass_domains: Vec<String>,
    pub bypass_apps: Vec<String>,
    pub log_level: String,
    pub tun_dns: String,
    /// В режиме TUN адрес сервера заранее разрешается в IP, чтобы ядру не
    /// требовался системный DNS, который уже направлен в туннель (иначе петля).
    pub resolved_ip: Option<IpAddr>,
}

/// Предупреждения, которые стоит показать пользователю (параметр ссылки проигнорирован и т.п.).
pub fn compatibility_notes(server: &Server) -> Vec<String> {
    let mut notes = Vec::new();
    if server.opts.insecure && server.transport.pinned_cert_sha256.is_empty() {
        notes.push("Параметр allowInsecure удалён в xray v26 и проигнорирован; при ошибке TLS попросите у провайдера ссылку с pcs/vcn.".into());
    }
    notes
}

pub fn build(server: &Server, opts: &BuildOptions) -> Value {
    let log_level = opts.log_level.as_str();
    let access = if matches!(log_level, "debug" | "info") { Value::Null } else { json!("none") };
    let mut log = json!({ "loglevel": log_level, "dnsLog": false });
    if !access.is_null() {
        log["access"] = access;
    }

    let mut inbounds = Vec::new();
    let mut rules = Vec::new();
    match opts.mode {
        VpnMode::Proxy => {
            let sniff = json!({ "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true });
            inbounds.push(json!({
                "tag": "socks", "listen": "127.0.0.1", "port": opts.socks_port,
                "protocol": "socks", "settings": { "udp": true, "auth": "noauth" }, "sniffing": sniff
            }));
            inbounds.push(json!({
                "tag": "http", "listen": "127.0.0.1", "port": opts.http_port,
                "protocol": "http", "settings": {}, "sniffing": sniff
            }));
        }
        VpnMode::Tun => {
            inbounds.push(json!({
                "tag": "tun", "port": 0, "protocol": "tun",
                "settings": {
                    "name": tun_adapter_name(),
                    "desc": "VC VPN",
                    "mtu": 1500,
                    "gateway": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                    "dns": [opts.tun_dns],
                    "autoSystemRoutingTable": ["0.0.0.0/0", "::/0"],
                    "autoOutboundsInterface": "auto",
                    "autoSystemWfpBlockLeak": ["dns", "misconfigtun"]
                },
                "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
            }));
            rules.push(json!({ "type": "field", "inboundTag": ["tun"], "port": "53", "outboundTag": "dns-out" }));
        }
    }
    if !opts.bypass_domains.is_empty() {
        let domains: Vec<String> = opts.bypass_domains.iter().map(|domain| format!("domain:{domain}")).collect();
        rules.push(json!({ "type": "field", "domain": domains, "outboundTag": "direct" }));
    }
    if opts.mode == VpnMode::Tun && !opts.bypass_apps.is_empty() {
        let processes: Vec<String> = opts.bypass_apps.iter()
            .map(|app| app.replace('\\', "/"))
            .collect();
        rules.push(json!({ "type": "field", "process": processes, "outboundTag": "direct" }));
    }
    if opts.bypass_lan {
        rules.push(json!({ "type": "field", "ip": PRIVATE_CIDRS, "outboundTag": "direct" }));
    }

    let mut outbounds = vec![outbound(server, "proxy", opts.resolved_ip)];
    outbounds.push(json!({ "tag": "direct", "protocol": "freedom" }));
    outbounds.push(json!({ "tag": "block", "protocol": "blackhole" }));
    if opts.mode == VpnMode::Tun {
        outbounds.push(json!({ "tag": "dns-out", "protocol": "dns" }));
    }

    let mut cfg = json!({
        "log": log,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": { "domainStrategy": "AsIs", "rules": rules }
    });
    if opts.mode == VpnMode::Tun {
        cfg["dns"] = json!({ "servers": [opts.tun_dns, "8.8.8.8"], "queryStrategy": "UseIP" });
    }
    cfg
}

/// Если адрес сервера заменён на IP (режим TUN), исходный домен нужен для SNI/Host.
pub fn original_domain(server: &Server, resolved_ip: Option<IpAddr>) -> Option<&str> {
    (resolved_ip.is_some() && server.address.parse::<IpAddr>().is_err()).then_some(server.address.as_str())
}

pub fn target_address(server: &Server, resolved_ip: Option<IpAddr>) -> String {
    resolved_ip.map(|ip| ip.to_string()).unwrap_or_else(|| server.address.clone())
}

pub fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

/// Исходящее соединение xray для сервера с заданным тегом.
pub fn outbound(server: &Server, tag: &str, resolved_ip: Option<IpAddr>) -> Value {
    let address = target_address(server, resolved_ip);
    let original_domain = original_domain(server, resolved_ip);
    let o = &server.opts;

    let (protocol, settings) = match server.protocol {
        Protocol::Vless => {
            let mut user = json!({ "id": server.secret, "encryption": if server.method.is_empty() { "none" } else { server.method.as_str() } });
            if !server.flow.is_empty() {
                user["flow"] = json!(server.flow);
            }
            ("vless", json!({ "vnext": [{ "address": address, "port": server.port, "users": [user] }] }))
        }
        Protocol::Vmess => {
            let sec = if server.method.is_empty() { "auto" } else { server.method.as_str() };
            ("vmess", json!({ "vnext": [{ "address": address, "port": server.port, "users": [{ "id": server.secret, "security": sec }] }] }))
        }
        Protocol::Trojan => ("trojan", json!({ "servers": [{ "address": address, "port": server.port, "password": server.secret }] })),
        Protocol::Shadowsocks => (
            "shadowsocks",
            json!({ "servers": [{ "address": address, "port": server.port, "method": server.method, "password": server.secret }] }),
        ),
        Protocol::Socks => {
            let mut st = json!({ "address": address, "port": server.port });
            if !o.username.is_empty() || !server.secret.is_empty() {
                st["user"] = json!(o.username);
                st["pass"] = json!(server.secret);
            }
            ("socks", st)
        }
        Protocol::WireGuard => {
            let mut peer = json!({
                "endpoint": host_port(&address, server.port),
                "publicKey": o.peer_public_key,
                "allowedIPs": ["0.0.0.0/0", "::/0"]
            });
            if !o.preshared_key.is_empty() {
                peer["preSharedKey"] = json!(o.preshared_key);
            }
            let mut st = json!({ "secretKey": server.secret, "address": o.local_address, "peers": [peer] });
            if o.mtu != 0 {
                st["mtu"] = json!(o.mtu);
            }
            if o.reserved.len() == 3 {
                st["reserved"] = json!(o.reserved);
            }
            // У WireGuard свой UDP-транспорт: streamSettings не нужны.
            return json!({ "tag": tag, "protocol": "wireguard", "settings": st });
        }
        Protocol::Hysteria2 => {
            let settings = json!({ "version": 2, "address": address, "port": server.port });
            let mut ss = Map::new();
            ss.insert("network".into(), json!("hysteria"));
            ss.insert("security".into(), json!("tls"));
            ss.insert("tlsSettings".into(), tls_settings(server, original_domain));
            ss.insert("hysteriaSettings".into(), json!({ "version": 2, "auth": server.secret }));
            if o.obfs == "salamander" {
                ss.insert("finalmask".into(), json!({ "udp": [{ "type": "salamander", "settings": { "password": o.obfs_password } }] }));
            }
            return json!({ "tag": tag, "protocol": "hysteria", "settings": settings, "streamSettings": Value::Object(ss) });
        }
        // Остальные протоколы обслуживают другие ядра (см. cores::support). На случай
        // ошибки в матрице — blackhole, а не freedom: трафик не должен пойти мимо VPN.
        _ => ("blackhole", json!({})),
    };
    json!({
        "tag": tag,
        "protocol": protocol,
        "settings": settings,
        "streamSettings": stream_settings(server, original_domain),
    })
}

fn tls_settings(server: &Server, original_domain: Option<&str>) -> Value {
    let t = &server.transport;
    let sni = if t.sni.is_empty() { original_domain.unwrap_or("") } else { t.sni.as_str() };
    let mut tls = Map::new();
    non_empty(&mut tls, "serverName", sni);
    non_empty(&mut tls, "fingerprint", &t.fingerprint);
    if !t.alpn.is_empty() {
        tls.insert("alpn".into(), json!(t.alpn));
    }
    non_empty(&mut tls, "pinnedPeerCertSha256", &t.pinned_cert_sha256);
    non_empty(&mut tls, "verifyPeerCertByName", &t.verify_cert_by_name);
    Value::Object(tls)
}

/// Конфигурация для замера реальной задержки: на каждый сервер свой SOCKS-вход
/// на 127.0.0.1, связанный правилом маршрутизации со своим выходом.
pub fn build_probe(items: &[(&Server, u16)]) -> Value {
    let mut inbounds = Vec::new();
    let mut outbounds = Vec::new();
    let mut rules = Vec::new();
    for (i, (server, port)) in items.iter().enumerate() {
        inbounds.push(json!({ "tag": format!("in{i}"), "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": { "udp": false, "auth": "noauth" } }));
        outbounds.push(outbound(server, &format!("out{i}"), None));
        rules.push(json!({ "type": "field", "inboundTag": [format!("in{i}")], "outboundTag": format!("out{i}") }));
    }
    json!({
        "log": { "loglevel": "none", "access": "none" },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": { "domainStrategy": "AsIs", "rules": rules }
    })
}

fn non_empty(map: &mut Map<String, Value>, key: &str, value: &str) {
    if !value.is_empty() {
        map.insert(key.into(), json!(value));
    }
}

fn stream_settings(server: &Server, original_domain: Option<&str>) -> Value {
    let t = &server.transport;
    let network = if t.network.is_empty() { "tcp" } else { t.network.as_str() };
    let mut ss = Map::new();
    ss.insert("network".into(), json!(network));
    ss.insert("security".into(), json!(t.security));

    let sni = if t.sni.is_empty() { original_domain.unwrap_or("") } else { t.sni.as_str() };
    let host = if t.host.is_empty() { original_domain.unwrap_or("") } else { t.host.as_str() };

    match t.security.as_str() {
        "tls" => {
            ss.insert("tlsSettings".into(), tls_settings(server, original_domain));
        }
        "reality" => {
            let mut r = Map::new();
            non_empty(&mut r, "serverName", sni);
            r.insert("fingerprint".into(), json!(if t.fingerprint.is_empty() { "chrome" } else { t.fingerprint.as_str() }));
            r.insert("publicKey".into(), json!(t.public_key));
            r.insert("shortId".into(), json!(t.short_id));
            non_empty(&mut r, "spiderX", &t.spider_x);
            ss.insert("realitySettings".into(), Value::Object(r));
        }
        _ => {}
    }

    match network {
        "ws" => {
            let mut m = Map::new();
            m.insert("path".into(), json!(if t.path.is_empty() { "/" } else { t.path.as_str() }));
            non_empty(&mut m, "host", host);
            ss.insert("wsSettings".into(), Value::Object(m));
        }
        "httpupgrade" => {
            let mut m = Map::new();
            m.insert("path".into(), json!(if t.path.is_empty() { "/" } else { t.path.as_str() }));
            non_empty(&mut m, "host", host);
            ss.insert("httpupgradeSettings".into(), Value::Object(m));
        }
        "xhttp" => {
            let mut m = Map::new();
            m.insert("path".into(), json!(if t.path.is_empty() { "/" } else { t.path.as_str() }));
            non_empty(&mut m, "host", host);
            m.insert("mode".into(), json!(if t.mode.is_empty() { "auto" } else { t.mode.as_str() }));
            if let Ok(Value::Object(extra)) = serde_json::from_str::<Value>(&t.extra) {
                m.insert("extra".into(), Value::Object(extra));
            }
            ss.insert("xhttpSettings".into(), Value::Object(m));
        }
        "grpc" => {
            ss.insert(
                "grpcSettings".into(),
                json!({ "serviceName": t.service_name, "multiMode": t.mode == "multi" }),
            );
        }
        "kcp" => {
            let mut m = Map::new();
            if !t.header_type.is_empty() && t.header_type != "none" {
                m.insert("header".into(), json!({ "type": t.header_type }));
            }
            non_empty(&mut m, "seed", &t.seed);
            ss.insert("kcpSettings".into(), Value::Object(m));
        }
        _ => {
            if t.header_type == "http" {
                let path = if t.path.is_empty() { "/" } else { t.path.as_str() };
                let mut request = json!({ "path": [path] });
                if !host.is_empty() {
                    let hosts: Vec<&str> = host.split(',').map(str::trim).filter(|h| !h.is_empty()).collect();
                    request["headers"] = json!({ "Host": hosts });
                }
                ss.insert("tcpSettings".into(), json!({ "header": { "type": "http", "request": request } }));
            }
        }
    }
    Value::Object(ss)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uri::parse_link;

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    const WG: &str = "cH8Ff5lLXhl9VtHx6SPBxPCpkoe5yBdrzGJvjwwsuEY%3D";

    fn opts(mode: VpnMode, ip: Option<IpAddr>) -> BuildOptions {
        BuildOptions { mode, socks_port: 10808, http_port: 10809, bypass_lan: true, bypass_domains: Vec::new(), bypass_apps: Vec::new(), log_level: "warning".into(), tun_dns: "1.1.1.1".into(), resolved_ip: ip }
    }

    fn sample_links() -> Vec<String> {
        vec![
            format!("vless://{UUID}@example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw&sid=6ba85179e30d4fc2&flow=xtls-rprx-vision&type=tcp#r"),
            format!("vless://{UUID}@example.com:443?security=tls&type=xhttp&path=%2Fx&mode=packet-up&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D#x"),
            format!("vless://{UUID}@example.com:443?security=tls&type=grpc&serviceName=svc&mode=multi&alpn=h2#g"),
            format!("vless://{UUID}@example.com:443?security=tls&type=ws&path=%2Fws&allowInsecure=1#w"),
            "trojan://pw@example.com:443?type=httpupgrade&path=%2Fh#t".to_string(),
            "ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@1.2.3.4:443#s".to_string(),
            format!("vmess://{}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!(r#"{{"add":"example.com","port":"80","id":"{UUID}","net":"tcp","type":"http","host":"a.com,b.com","path":"/"}}"#))),
            format!("vmess://{}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!(r#"{{"add":"example.com","port":"80","id":"{UUID}","net":"kcp","type":"wechat-video","seed":"abc"}}"#))),
            "socks5://user:pass@1.2.3.4:1080#s".to_string(),
            "socks5://1.2.3.4:1080#s".to_string(),
            format!("wireguard://{WG}@162.159.192.1:2408?publickey={WG}&address=172.16.0.2/32,fd01::2/128&reserved=1,2,3&mtu=1280#w"),
            "hysteria2://pw@example.com:443?sni=real.com&obfs=salamander&obfs-password=ob&pinSHA256=1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d#h".to_string(),
            "hy2://pw@example.com:443#h".to_string(),
        ]
    }

    #[test]
    fn allow_insecure_never_emitted() {
        let s = parse_link(&sample_links()[3]).unwrap();
        assert!(s.opts.insecure);
        let cfg = build(&s, &opts(VpnMode::Proxy, None)).to_string();
        assert!(!cfg.contains("allowInsecure"));
        assert_eq!(compatibility_notes(&s).len(), 1);
    }

    #[test]
    fn tun_mode_substitutes_ip_and_keeps_sni() {
        let s = parse_link(&format!("vless://{UUID}@example.com:443?security=tls&type=ws#w")).unwrap();
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        let cfg = build(&s, &opts(VpnMode::Tun, Some(ip)));
        let out = &cfg["outbounds"][0];
        assert_eq!(out["settings"]["vnext"][0]["address"], "93.184.216.34");
        assert_eq!(out["streamSettings"]["tlsSettings"]["serverName"], "example.com");
        assert_eq!(out["streamSettings"]["wsSettings"]["host"], "example.com");
        assert_eq!(cfg["inbounds"][0]["protocol"], "tun");
        let adapter_name = cfg["inbounds"][0]["settings"]["name"].as_str().unwrap();
        assert!(adapter_name.starts_with(&format!("{TUN_NAME}-")));
        assert!(adapter_name.len() <= 64);
        let next_config = build(&s, &opts(VpnMode::Tun, Some(ip)));
        assert_ne!(adapter_name, next_config["inbounds"][0]["settings"]["name"].as_str().unwrap());
        assert_eq!(cfg["routing"]["rules"][0]["outboundTag"], "dns-out");
        assert!(cfg["dns"].is_object());
    }

    #[test]
    fn proxy_mode_listens_only_on_loopback() {
        let s = parse_link(&sample_links()[0]).unwrap();
        let cfg = build(&s, &opts(VpnMode::Proxy, None));
        for inb in cfg["inbounds"].as_array().unwrap() {
            assert_eq!(inb["listen"], "127.0.0.1");
        }
        assert_eq!(cfg["outbounds"][0]["tag"], "proxy");
    }

    /// Интеграционная проверка реальным ядром: `XRAY_TEST_BIN=/path/to/xray cargo test`.
    #[test]
    fn configs_pass_real_xray_test() {
        let Ok(bin) = std::env::var("XRAY_TEST_BIN") else { return };
        let dir = std::env::temp_dir().join(format!("vc-xray-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (i, link) in sample_links().iter().enumerate() {
            let s = parse_link(link).unwrap();
            for (mode, ip) in [(VpnMode::Proxy, None), (VpnMode::Tun, Some("1.2.3.4".parse().unwrap()))] {
                let path = dir.join(format!("c{i}-{mode:?}.json"));
                std::fs::write(&path, serde_json::to_vec_pretty(&build(&s, &opts(mode, ip))).unwrap()).unwrap();
                let out = std::process::Command::new(&bin).args(["run", "-test", "-c"]).arg(&path).output().unwrap();
                let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
                assert!(text.contains("Configuration OK"), "link {i} {mode:?}: {text}");
            }
        }
        // Конфигурация для замера задержки — все серверы разом.
        let servers: Vec<Server> = sample_links().iter().map(|l| parse_link(l).unwrap()).collect();
        let items: Vec<(&Server, u16)> = servers.iter().enumerate().map(|(i, s)| (s, 20000 + i as u16)).collect();
        let path = dir.join("probe.json");
        std::fs::write(&path, serde_json::to_vec_pretty(&build_probe(&items)).unwrap()).unwrap();
        let out = std::process::Command::new(&bin).args(["run", "-test", "-c"]).arg(&path).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
        assert!(text.contains("Configuration OK"), "probe: {text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn tun_routes_configured_domains_and_processes_directly() {
        let server = parse_link(&format!("vless://{UUID}@example.com:443?security=tls&type=ws#bypass")).unwrap();
        let mut options = opts(VpnMode::Tun, None);
        options.bypass_domains = vec!["example.org".into()];
        options.bypass_apps = vec!["C:/Apps/browser.exe".into(), "worker.exe".into()];
        let config = build(&server, &options);
        let rules = config["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["outboundTag"], "dns-out");
        assert_eq!(rules[1]["domain"][0], "domain:example.org");
        assert_eq!(rules[1]["outboundTag"], "direct");
        assert_eq!(rules[2]["process"][0], "C:/Apps/browser.exe");
        assert_eq!(rules[2]["process"][1], "worker.exe");
        assert_eq!(rules[2]["outboundTag"], "direct");
    }

}
