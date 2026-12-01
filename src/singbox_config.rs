//! Генерация JSON-конфигурации sing-box (формат сверен с sing-box 1.14.6,
//! `sing-box check`): новые DNS-серверы с полем `type`, правила-действия
//! `sniff`/`hijack-dns`, WireGuard как `endpoint`.

use crate::model::{Protocol, Server, VpnMode};
use crate::xray_config::{BuildOptions, TUN_NAME, original_domain, target_address};
use serde_json::{Map, Value, json};
use std::net::IpAddr;

/// Исходящее соединение. Второе значение — `true`, если это endpoint (WireGuard).
pub fn outbound(server: &Server, tag: &str, resolved_ip: Option<IpAddr>) -> (Value, bool) {
    let address = target_address(server, resolved_ip);
    let domain = original_domain(server, resolved_ip);
    let o = &server.opts;
    let mut m = Map::new();
    m.insert("tag".into(), json!(tag));
    let base = |m: &mut Map<String, Value>, ty: &str| {
        m.insert("type".into(), json!(ty));
        m.insert("server".into(), json!(address));
        m.insert("server_port".into(), json!(server.port));
    };
    match server.protocol {
        Protocol::Vless => {
            base(&mut m, "vless");
            m.insert("uuid".into(), json!(server.secret));
            if !server.flow.is_empty() {
                m.insert("flow".into(), json!(server.flow));
            }
            m.insert("packet_encoding".into(), json!("xudp"));
            stream(&mut m, server, domain);
        }
        Protocol::Vmess => {
            base(&mut m, "vmess");
            m.insert("uuid".into(), json!(server.secret));
            m.insert("security".into(), json!(if server.method.is_empty() { "auto" } else { server.method.as_str() }));
            m.insert("alter_id".into(), json!(0));
            m.insert("packet_encoding".into(), json!("xudp"));
            stream(&mut m, server, domain);
        }
        Protocol::Trojan => {
            base(&mut m, "trojan");
            m.insert("password".into(), json!(server.secret));
            stream(&mut m, server, domain);
        }
        Protocol::Shadowsocks => {
            base(&mut m, "shadowsocks");
            m.insert("method".into(), json!(server.method));
            m.insert("password".into(), json!(server.secret));
            if !o.plugin.is_empty() {
                m.insert("plugin".into(), json!(o.plugin));
                m.insert("plugin_opts".into(), json!(o.plugin_opts));
            }
        }
        Protocol::Socks => {
            base(&mut m, "socks");
            m.insert("version".into(), json!("5"));
            if !o.username.is_empty() || !server.secret.is_empty() {
                m.insert("username".into(), json!(o.username));
                m.insert("password".into(), json!(server.secret));
            }
        }
        Protocol::Hysteria => {
            base(&mut m, "hysteria");
            ports(&mut m, &o.server_ports);
            m.insert("up_mbps".into(), json!(o.up_mbps.max(1)));
            m.insert("down_mbps".into(), json!(o.down_mbps.max(1)));
            if !o.obfs_password.is_empty() {
                m.insert("obfs".into(), json!(o.obfs_password));
            }
            if !server.secret.is_empty() {
                m.insert("auth_str".into(), json!(server.secret));
            }
            m.insert("tls".into(), tls(server, domain, false));
        }
        Protocol::Hysteria2 => {
            base(&mut m, "hysteria2");
            ports(&mut m, &o.server_ports);
            if o.up_mbps > 0 {
                m.insert("up_mbps".into(), json!(o.up_mbps));
            }
            if o.down_mbps > 0 {
                m.insert("down_mbps".into(), json!(o.down_mbps));
            }
            if o.obfs == "salamander" {
                m.insert("obfs".into(), json!({ "type": "salamander", "password": o.obfs_password }));
            }
            m.insert("password".into(), json!(server.secret));
            m.insert("tls".into(), tls(server, domain, false));
        }
        Protocol::Tuic => {
            base(&mut m, "tuic");
            m.insert("uuid".into(), json!(server.secret));
            m.insert("password".into(), json!(o.password));
            if !o.congestion.is_empty() {
                m.insert("congestion_control".into(), json!(o.congestion));
            }
            if !o.udp_relay_mode.is_empty() {
                m.insert("udp_relay_mode".into(), json!(o.udp_relay_mode));
            }
            m.insert("tls".into(), tls(server, domain, false));
        }
        Protocol::AnyTls => {
            base(&mut m, "anytls");
            m.insert("password".into(), json!(server.secret));
            m.insert("tls".into(), tls(server, domain, true));
        }
        Protocol::Naive => {
            base(&mut m, "naive");
            m.insert("username".into(), json!(o.username));
            m.insert("password".into(), json!(server.secret));
            if o.quic {
                m.insert("quic".into(), json!(true));
            }
            m.insert("tls".into(), tls(server, domain, false));
        }
        Protocol::ShadowTls => {
            base(&mut m, "shadowtls");
            m.insert("version".into(), json!(3));
            if !server.secret.is_empty() {
                m.insert("password".into(), json!(server.secret));
            }
            m.insert("tls".into(), tls(server, domain, false));
        }
        Protocol::Ssh => {
            base(&mut m, "ssh");
            m.insert("user".into(), json!(o.username));
            if !server.secret.is_empty() {
                m.insert("password".into(), json!(server.secret));
            }
            if !o.ssh_private_key.is_empty() {
                m.insert("private_key".into(), json!(o.ssh_private_key));
            }
            if !o.ssh_private_key_path.is_empty() {
                m.insert("private_key_path".into(), json!(o.ssh_private_key_path));
            }
            if !o.ssh_private_key_passphrase.is_empty() {
                m.insert("private_key_passphrase".into(), json!(o.ssh_private_key_passphrase));
            }
            if !o.ssh_host_key.is_empty() {
                m.insert("host_key".into(), json!([o.ssh_host_key]));
            }
        }
        Protocol::Tor => {
            m.insert("type".into(), json!("tor"));
            if let Some(executable) = std::env::current_exe().ok().and_then(|path| path.parent().map(|dir| dir.join("core").join("tor").join("tor.exe"))) {
                m.insert("executable_path".into(), json!(executable.to_string_lossy()));
            }
            let data_dir = std::env::temp_dir().join("VC-VPNClient").join("tor-data");
            m.insert("data_directory".into(), json!(data_dir.to_string_lossy()));
            let mut torrc = json!({ "ClientOnly": 1, "AvoidDiskWrites": 1 });
            if !o.tor_bridge.is_empty() {
                torrc["UseBridges"] = json!(1);
                if let Some(lyrebird) = std::env::current_exe().ok().and_then(|path| path.parent().map(|dir| dir.join("core").join("tor").join("lyrebird.exe"))) {
                    let transport = if o.tor_transport == "meek" { "meek_lite" } else { "snowflake" };
                    torrc["ClientTransportPlugin"] = json!(format!("{transport} exec \"{}\"", lyrebird.to_string_lossy()));
                }
                torrc["Bridge"] = json!(o.tor_bridge);
            }
            m.insert("torrc".into(), torrc);
        }
        Protocol::Mieru | Protocol::AmneziaWg => {
            m.insert("type".into(), json!("block"));
        }
        Protocol::WireGuard => {
            let mut peer = json!({
                "address": address,
                "port": server.port,
                "public_key": o.peer_public_key,
                "allowed_ips": ["0.0.0.0/0", "::/0"]
            });
            if !o.preshared_key.is_empty() {
                peer["pre_shared_key"] = json!(o.preshared_key);
            }
            if o.reserved.len() == 3 {
                peer["reserved"] = json!(o.reserved);
            }
            m.insert("type".into(), json!("wireguard"));
            m.insert("address".into(), json!(o.local_address));
            m.insert("private_key".into(), json!(server.secret));
            if o.mtu != 0 {
                m.insert("mtu".into(), json!(o.mtu));
            }
            m.insert("peers".into(), json!([peer]));
            return (Value::Object(m), true);
        }
        // Не поддерживается sing-box (см. cores::support) — сюда не попадаем.
        Protocol::Ssr => {
            m.insert("type".into(), json!("block"));
        }
    }
    (Value::Object(m), false)
}

/// `443,20000-30000` → `["443:443", "20000:30000"]` (формат sing-box).
fn ports(m: &mut Map<String, Value>, spec: &str) {
    if spec.is_empty() {
        return;
    }
    let list: Vec<String> = spec
        .split(',')
        .map(|p| {
            let (a, b) = p.split_once('-').unwrap_or((p, p));
            format!("{}:{}", a.trim(), b.trim())
        })
        .collect();
    m.insert("server_ports".into(), json!(list));
}

fn tls(server: &Server, domain: Option<&str>, utls_allowed: bool) -> Value {
    let t = &server.transport;
    let mut m = Map::new();
    m.insert("enabled".into(), json!(true));
    let sni = if t.sni.is_empty() { domain.unwrap_or("") } else { t.sni.as_str() };
    if !sni.is_empty() {
        m.insert("server_name".into(), json!(sni));
    }
    if server.opts.insecure {
        m.insert("insecure".into(), json!(true));
    }
    if !t.alpn.is_empty() {
        m.insert("alpn".into(), json!(t.alpn));
    }
    let reality = t.security == "reality";
    if utls_allowed && (reality || !t.fingerprint.is_empty()) {
        let fp = if t.fingerprint.is_empty() { "chrome" } else { t.fingerprint.as_str() };
        m.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
    }
    if reality {
        m.insert("reality".into(), json!({ "enabled": true, "public_key": t.public_key, "short_id": t.short_id }));
    }
    Value::Object(m)
}

/// TLS и транспорт для VLESS/VMess/Trojan.
fn stream(m: &mut Map<String, Value>, server: &Server, domain: Option<&str>) {
    let t = &server.transport;
    let net = if t.network.is_empty() { "tcp" } else { t.network.as_str() };
    if matches!(t.security.as_str(), "tls" | "reality") {
        // uTLS несовместим с QUIC-транспортом.
        m.insert("tls".into(), tls(server, domain, net != "quic"));
    }
    let host = if t.host.is_empty() { domain.unwrap_or("") } else { t.host.as_str() };
    let path = if t.path.is_empty() { "/" } else { t.path.as_str() };
    let transport = match net {
        "ws" => {
            // `/path?ed=2048` — ранние данные в заголовке Sec-WebSocket-Protocol (как у Xray).
            let (clean, ed) = split_early_data(path);
            let mut w = json!({ "type": "ws", "path": clean });
            if !host.is_empty() {
                w["headers"] = json!({ "Host": host });
            }
            if let Some(ed) = ed {
                w["max_early_data"] = json!(ed);
                w["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
            }
            Some(w)
        }
        "httpupgrade" => {
            let mut w = json!({ "type": "httpupgrade", "path": path });
            if !host.is_empty() {
                w["host"] = json!(host);
            }
            Some(w)
        }
        "grpc" => Some(json!({ "type": "grpc", "service_name": t.service_name })),
        "h2" => {
            let mut w = json!({ "type": "http", "path": path });
            let hosts: Vec<&str> = host.split(',').map(str::trim).filter(|h| !h.is_empty()).collect();
            if !hosts.is_empty() {
                w["host"] = json!(hosts);
            }
            Some(w)
        }
        "quic" => Some(json!({ "type": "quic" })),
        _ => None,
    };
    if let Some(tr) = transport {
        m.insert("transport".into(), tr);
    }
}

fn split_early_data(path: &str) -> (String, Option<u32>) {
    if let Some((p, q)) = path.split_once('?') {
        let mut rest = Vec::new();
        let mut ed = None;
        for kv in q.split('&') {
            match kv.strip_prefix("ed=").and_then(|v| v.parse::<u32>().ok()) {
                Some(v) => ed = Some(v),
                None if !kv.is_empty() => rest.push(kv),
                None => {}
            }
        }
        let p = if rest.is_empty() { p.to_string() } else { format!("{p}?{}", rest.join("&")) };
        return (p, ed);
    }
    (path.to_string(), None)
}

fn log_section(level: &str) -> Value {
    match level {
        "none" => json!({ "disabled": true }),
        "warning" => json!({ "level": "warn", "timestamp": true }),
        l => json!({ "level": l, "timestamp": true }),
    }
}

pub fn build(server: &Server, opts: &BuildOptions) -> Value {
    let (proxy, is_endpoint) = outbound(server, "proxy", opts.resolved_ip);
    let mut rules = vec![json!({ "action": "sniff" })];
    let mut inbounds = Vec::new();
    let mut dns_servers = vec![json!({ "type": "local", "tag": "local" })];
    let mut cfg = Map::new();
    match opts.mode {
        VpnMode::Proxy => {
            inbounds.push(json!({ "type": "socks", "tag": "socks", "listen": "127.0.0.1", "listen_port": opts.socks_port }));
            inbounds.push(json!({ "type": "http", "tag": "http", "listen": "127.0.0.1", "listen_port": opts.http_port }));
        }
        VpnMode::Tun => {
            inbounds.push(json!({
                "type": "tun",
                "tag": "tun",
                "interface_name": TUN_NAME,
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "mtu": 1500,
                "auto_route": true,
                "strict_route": true,
                "stack": "mixed"
            }));
            rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));
            // DNS-запросы из туннеля уходят на выбранный DNS через сервер VPN.
            dns_servers.insert(0, json!({ "type": "udp", "tag": "remote", "server": opts.tun_dns, "detour": "proxy" }));
        }
    }
    if !opts.bypass_domains.is_empty() {
        rules.push(json!({
            "domain_suffix": opts.bypass_domains,
            "action": "route",
            "outbound": "direct"
        }));
    }
    if opts.mode == VpnMode::Tun && !opts.bypass_apps.is_empty() {
        let process_paths: Vec<&String> = opts.bypass_apps.iter()
            .filter(|app| app.contains('/') || app.contains('\\'))
            .collect();
        let process_names: Vec<&String> = opts.bypass_apps.iter()
            .filter(|app| !app.contains('/') && !app.contains('\\'))
            .collect();
        if !process_paths.is_empty() {
            rules.push(json!({
                "process_path": process_paths,
                "action": "route",
                "outbound": "direct"
            }));
        }
        if !process_names.is_empty() {
            rules.push(json!({
                "process_name": process_names,
                "action": "route",
                "outbound": "direct"
            }));
        }
    }
    if opts.bypass_lan {
        rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
    }
    let mut route = json!({ "rules": rules, "final": "proxy", "default_domain_resolver": "local" });
    if opts.mode == VpnMode::Tun {
        route["auto_detect_interface"] = json!(true);
    }
    let mut outbounds = vec![json!({ "type": "direct", "tag": "direct" })];
    if is_endpoint {
        cfg.insert("endpoints".into(), json!([proxy]));
    } else {
        outbounds.insert(0, proxy);
    }
    cfg.insert("log".into(), log_section(&opts.log_level));
    let mut dns = json!({ "servers": dns_servers });
    if opts.mode == VpnMode::Tun {
        dns["final"] = json!("remote");
    }
    cfg.insert("dns".into(), dns);
    cfg.insert("inbounds".into(), json!(inbounds));
    cfg.insert("outbounds".into(), json!(outbounds));
    cfg.insert("route".into(), route);
    Value::Object(cfg)
}

/// Конфигурация для замера задержки: SOCKS-вход на каждый сервер.
pub fn build_probe(items: &[(&Server, u16)]) -> Value {
    let mut inbounds = Vec::new();
    let mut outbounds = vec![json!({ "type": "direct", "tag": "direct" })];
    let mut endpoints = Vec::new();
    let mut rules = Vec::new();
    for (i, (server, port)) in items.iter().enumerate() {
        inbounds.push(json!({ "type": "socks", "tag": format!("in{i}"), "listen": "127.0.0.1", "listen_port": port }));
        let (out, is_endpoint) = outbound(server, &format!("out{i}"), None);
        if is_endpoint { endpoints.push(out) } else { outbounds.push(out) }
        rules.push(json!({ "inbound": [format!("in{i}")], "outbound": format!("out{i}") }));
    }
    let mut cfg = json!({
        "log": { "disabled": true },
        "dns": { "servers": [{ "type": "local", "tag": "local" }] },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": { "rules": rules, "final": "direct", "default_domain_resolver": "local" }
    });
    if !endpoints.is_empty() {
        cfg["endpoints"] = json!(endpoints);
    }
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uri::parse_link;

    #[test]
    fn early_data_and_ports() {
        assert_eq!(split_early_data("/ws?ed=2048"), ("/ws".to_string(), Some(2048)));
        assert_eq!(split_early_data("/ws?a=1&ed=10"), ("/ws?a=1".to_string(), Some(10)));
        assert_eq!(split_early_data("/ws"), ("/ws".to_string(), None));
        let mut m = Map::new();
        ports(&mut m, "443,20000-30000");
        assert_eq!(m["server_ports"], json!(["443:443", "20000:30000"]));
    }

    #[test]
    fn wireguard_is_endpoint() {
        let s = parse_link("wireguard://cH8Ff5lLXhl9VtHx6SPBxPCpkoe5yBdrzGJvjwwsuEY%3D@1.2.3.4:2408?publickey=cH8Ff5lLXhl9VtHx6SPBxPCpkoe5yBdrzGJvjwwsuEY%3D&address=172.16.0.2/32#w").unwrap();
        let opts = BuildOptions {
            mode: VpnMode::Proxy,
            socks_port: 1,
            http_port: 2,
            bypass_lan: true,
            bypass_domains: Vec::new(),
            bypass_apps: Vec::new(),
            log_level: "warning".into(),
            tun_dns: "1.1.1.1".into(),
            resolved_ip: None,
        };
        let cfg = build(&s, &opts);
        assert_eq!(cfg["endpoints"][0]["tag"], "proxy");
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 1);
    }
    #[test]
    fn tun_routes_domains_and_processes_directly() {
        let server = parse_link("vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?security=tls&type=ws#bypass").unwrap();
        let options = BuildOptions {
            mode: VpnMode::Tun,
            socks_port: 10808,
            http_port: 10809,
            bypass_lan: false,
            bypass_domains: vec!["example.org".into()],
            bypass_apps: vec!["C:/Apps/browser.exe".into(), "worker.exe".into()],
            log_level: "warning".into(),
            tun_dns: "1.1.1.1".into(),
            resolved_ip: None,
        };
        let config = build(&server, &options);
        let rules = config["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[1]["protocol"], "dns");
        assert_eq!(rules[1]["action"], "hijack-dns");
        assert_eq!(rules[2]["domain_suffix"][0], "example.org");
        assert_eq!(rules[2]["outbound"], "direct");
        assert_eq!(rules[3]["process_path"][0], "C:/Apps/browser.exe");
        assert_eq!(rules[3]["outbound"], "direct");
        assert_eq!(rules[4]["process_name"][0], "worker.exe");
        assert_eq!(rules[4]["outbound"], "direct");
    }

}
