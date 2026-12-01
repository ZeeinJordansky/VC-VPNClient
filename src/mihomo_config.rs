//! Генерация конфигурации mihomo (Clash.Meta), сверено с mihomo 1.19.34 (`mihomo -t`).
//!
//! mihomo читает YAML; JSON — подмножество YAML, поэтому конфигурация строится
//! через serde_json и записывается в файл `.yaml` как есть.

use crate::model::{Protocol, Server, VpnMode};
use crate::xray_config::{BuildOptions, PRIVATE_CIDRS, TUN_NAME, original_domain, target_address};
use serde_json::{Map, Value, json};
use std::net::IpAddr;

/// Описание сервера в разделе `proxies`.
pub fn proxy(server: &Server, name: &str, resolved_ip: Option<IpAddr>) -> Value {
    let address = target_address(server, resolved_ip);
    let domain = original_domain(server, resolved_ip);
    let o = &server.opts;
    let t = &server.transport;
    let sni = if t.sni.is_empty() { domain.unwrap_or("") } else { t.sni.as_str() };
    let mut m = Map::new();
    let put = |m: &mut Map<String, Value>, k: &str, v: Value| {
        m.insert(k.into(), v);
    };
    put(&mut m, "name", json!(name));
    put(&mut m, "server", json!(address));
    put(&mut m, "port", json!(server.port));
    put(&mut m, "udp", json!(true));

    // Общие TLS-поля для QUIC-протоколов и AnyTLS.
    let quic_tls = |m: &mut Map<String, Value>| {
        if !sni.is_empty() {
            m.insert("sni".into(), json!(sni));
        }
        if o.insecure {
            m.insert("skip-cert-verify".into(), json!(true));
        }
        if !t.alpn.is_empty() {
            m.insert("alpn".into(), json!(t.alpn));
        }
        if !t.pinned_cert_sha256.is_empty() {
            m.insert("fingerprint".into(), json!(t.pinned_cert_sha256));
        }
    };

    match server.protocol {
        Protocol::Vless | Protocol::Vmess | Protocol::Trojan => {
            match server.protocol {
                Protocol::Vless => {
                    put(&mut m, "type", json!("vless"));
                    put(&mut m, "uuid", json!(server.secret));
                    if !server.flow.is_empty() {
                        put(&mut m, "flow", json!(server.flow));
                    }
                    if !matches!(server.method.as_str(), "" | "none") {
                        put(&mut m, "encryption", json!(server.method));
                    }
                }
                Protocol::Vmess => {
                    put(&mut m, "type", json!("vmess"));
                    put(&mut m, "uuid", json!(server.secret));
                    put(&mut m, "alterId", json!(0));
                    put(&mut m, "cipher", json!(if server.method.is_empty() { "auto" } else { server.method.as_str() }));
                }
                _ => {
                    put(&mut m, "type", json!("trojan"));
                    put(&mut m, "password", json!(server.secret));
                }
            }
            let secure = matches!(t.security.as_str(), "tls" | "reality");
            if server.protocol != Protocol::Trojan {
                put(&mut m, "tls", json!(secure));
            }
            if secure {
                if !sni.is_empty() {
                    // У Trojan поле называется sni, у VLESS/VMess — servername.
                    let key = if server.protocol == Protocol::Trojan { "sni" } else { "servername" };
                    put(&mut m, key, json!(sni));
                }
                if o.insecure {
                    put(&mut m, "skip-cert-verify", json!(true));
                }
                if !t.alpn.is_empty() {
                    put(&mut m, "alpn", json!(t.alpn));
                }
                if !t.pinned_cert_sha256.is_empty() {
                    put(&mut m, "fingerprint", json!(t.pinned_cert_sha256));
                }
                let reality = t.security == "reality";
                if reality || !t.fingerprint.is_empty() {
                    put(&mut m, "client-fingerprint", json!(if t.fingerprint.is_empty() { "chrome" } else { t.fingerprint.as_str() }));
                }
                if reality {
                    put(&mut m, "reality-opts", json!({ "public-key": t.public_key, "short-id": t.short_id }));
                }
            }
            transport(&mut m, server, domain);
        }
        Protocol::Shadowsocks => {
            put(&mut m, "type", json!("ss"));
            put(&mut m, "cipher", json!(server.method));
            put(&mut m, "password", json!(server.secret));
            if let Some((plugin, opts)) = ss_plugin(&o.plugin, &o.plugin_opts) {
                put(&mut m, "plugin", json!(plugin));
                put(&mut m, "plugin-opts", opts);
            }
        }
        Protocol::Socks => {
            put(&mut m, "type", json!("socks5"));
            if !o.username.is_empty() || !server.secret.is_empty() {
                put(&mut m, "username", json!(o.username));
                put(&mut m, "password", json!(server.secret));
            }
        }
        Protocol::Hysteria => {
            put(&mut m, "type", json!("hysteria"));
            if !o.server_ports.is_empty() {
                put(&mut m, "ports", json!(o.server_ports));
            }
            if !server.secret.is_empty() {
                put(&mut m, "auth-str", json!(server.secret));
            }
            if !o.obfs_password.is_empty() {
                put(&mut m, "obfs", json!(o.obfs_password));
            }
            if !t.mode.is_empty() {
                put(&mut m, "protocol", json!(t.mode));
            }
            put(&mut m, "up", json!(format!("{} Mbps", o.up_mbps.max(1))));
            put(&mut m, "down", json!(format!("{} Mbps", o.down_mbps.max(1))));
            quic_tls(&mut m);
        }
        Protocol::Hysteria2 => {
            put(&mut m, "type", json!("hysteria2"));
            put(&mut m, "password", json!(server.secret));
            if !o.server_ports.is_empty() {
                put(&mut m, "ports", json!(o.server_ports));
            }
            if o.obfs == "salamander" {
                put(&mut m, "obfs", json!("salamander"));
                put(&mut m, "obfs-password", json!(o.obfs_password));
            }
            if o.up_mbps > 0 {
                put(&mut m, "up", json!(format!("{} Mbps", o.up_mbps)));
            }
            if o.down_mbps > 0 {
                put(&mut m, "down", json!(format!("{} Mbps", o.down_mbps)));
            }
            quic_tls(&mut m);
        }
        Protocol::Tuic => {
            put(&mut m, "type", json!("tuic"));
            put(&mut m, "uuid", json!(server.secret));
            put(&mut m, "password", json!(o.password));
            if !o.congestion.is_empty() {
                put(&mut m, "congestion-controller", json!(o.congestion));
            }
            if !o.udp_relay_mode.is_empty() {
                put(&mut m, "udp-relay-mode", json!(o.udp_relay_mode));
            }
            quic_tls(&mut m);
        }
        Protocol::AnyTls => {
            put(&mut m, "type", json!("anytls"));
            put(&mut m, "password", json!(server.secret));
            if !t.fingerprint.is_empty() {
                put(&mut m, "client-fingerprint", json!(t.fingerprint));
            }
            quic_tls(&mut m);
        }
        Protocol::Mieru => {
            put(&mut m, "type", json!("mieru"));
            if o.mieru_port_range.is_empty() {
                put(&mut m, "port", json!(server.port));
            } else {
                m.remove("port");
                put(&mut m, "port-range", json!(o.mieru_port_range));
            }
            put(&mut m, "transport", json!(o.mieru_transport.to_ascii_uppercase()));
            put(&mut m, "username", json!(o.username));
            put(&mut m, "password", json!(server.secret));
            put(&mut m, "multiplexing", json!(o.mieru_multiplexing));
            put(&mut m, "handshake-mode", json!(o.mieru_handshake_mode));
            if !o.mieru_traffic_pattern.is_empty() {
                put(&mut m, "traffic-pattern", json!(o.mieru_traffic_pattern));
            }
        }
        Protocol::WireGuard | Protocol::AmneziaWg => {
            put(&mut m, "type", json!("wireguard"));
            put(&mut m, "private-key", json!(server.secret));
            put(&mut m, "public-key", json!(o.peer_public_key));
            for a in &o.local_address {
                let ip = a.split('/').next().unwrap_or(a);
                let key = if ip.contains(':') { "ipv6" } else { "ip" };
                if !m.contains_key(key) {
                    put(&mut m, key, json!(ip));
                }
            }
            if !o.preshared_key.is_empty() {
                put(&mut m, "pre-shared-key", json!(o.preshared_key));
            }
            if o.reserved.len() == 3 {
                put(&mut m, "reserved", json!(o.reserved));
            }
            if o.mtu != 0 {
                put(&mut m, "mtu", json!(o.mtu));
            }
        }
        Protocol::Ssr => {
            put(&mut m, "type", json!("ssr"));
            put(&mut m, "cipher", json!(server.method));
            put(&mut m, "password", json!(server.secret));
            put(&mut m, "obfs", json!(o.obfs));
            put(&mut m, "protocol", json!(o.ssr_protocol));
            if !o.obfs_password.is_empty() {
                put(&mut m, "obfs-param", json!(o.obfs_password));
            }
            if !o.ssr_protocol_param.is_empty() {
                put(&mut m, "protocol-param", json!(o.ssr_protocol_param));
            }
        }
        // Эти типы обслуживаются sing-box или отдельным движком, не Mihomo.
        Protocol::ShadowTls | Protocol::Ssh | Protocol::Tor | Protocol::Naive => {
            put(&mut m, "type", json!("socks5"));
            put(&mut m, "server", json!("127.0.0.1"));
            put(&mut m, "port", json!(9));
        }
    }
    Value::Object(m)
}

/// SIP003-строка плагина → формат mihomo.
fn ss_plugin(plugin: &str, opts: &str) -> Option<(&'static str, Value)> {
    let kv: Vec<(&str, &str)> = opts.split(';').filter(|s| !s.is_empty()).map(|s| s.split_once('=').unwrap_or((s, ""))).collect();
    let get = |k: &str| kv.iter().find(|(key, _)| key.trim() == k).map(|(_, v)| v.trim().to_string());
    match plugin {
        "obfs-local" | "simple-obfs" => {
            let mut m = json!({ "mode": get("obfs").unwrap_or_else(|| "http".into()) });
            if let Some(h) = get("obfs-host") {
                m["host"] = json!(h);
            }
            Some(("obfs", m))
        }
        "v2ray-plugin" => {
            let mut m = json!({ "mode": get("mode").unwrap_or_else(|| "websocket".into()) });
            if get("tls").is_some() {
                m["tls"] = json!(true);
            }
            if let Some(h) = get("host") {
                m["host"] = json!(h);
            }
            if let Some(p) = get("path") {
                m["path"] = json!(p);
            }
            if get("mux").is_some_and(|v| v != "0" && v != "false") {
                m["mux"] = json!(true);
            }
            Some(("v2ray-plugin", m))
        }
        _ => None,
    }
}

fn transport(m: &mut Map<String, Value>, server: &Server, domain: Option<&str>) {
    let t = &server.transport;
    let host = if t.host.is_empty() { domain.unwrap_or("") } else { t.host.as_str() };
    let path = if t.path.is_empty() { "/" } else { t.path.as_str() };
    let net = if t.network.is_empty() { "tcp" } else { t.network.as_str() };
    let mut put = |k: &str, v: Value| {
        m.insert(k.into(), v);
    };
    match net {
        "ws" | "httpupgrade" => {
            put("network", json!("ws"));
            let mut w = json!({ "path": path });
            if !host.is_empty() {
                w["headers"] = json!({ "Host": host });
            }
            if net == "httpupgrade" {
                w["v2ray-http-upgrade"] = json!(true);
            }
            put("ws-opts", w);
        }
        "grpc" => {
            put("network", json!("grpc"));
            put("grpc-opts", json!({ "grpc-service-name": t.service_name }));
        }
        "h2" => {
            put("network", json!("h2"));
            let hosts: Vec<&str> = host.split(',').map(str::trim).filter(|h| !h.is_empty()).collect();
            let mut w = json!({ "path": path });
            if !hosts.is_empty() {
                w["host"] = json!(hosts);
            }
            put("h2-opts", w);
        }
        "xhttp" => {
            put("network", json!("xhttp"));
            let mut w = json!({ "path": path });
            if !host.is_empty() {
                w["host"] = json!(host);
            }
            if !t.mode.is_empty() {
                w["mode"] = json!(t.mode);
            }
            put("xhttp-opts", w);
        }
        "kcp" => {
            put("network", json!("mkcp"));
            let mut w = json!({});
            if !t.seed.is_empty() {
                w["seed"] = json!(t.seed);
            }
            if !t.header_type.is_empty() && t.header_type != "none" {
                w["header"] = json!(t.header_type);
            }
            put("mkcp-opts", w);
        }
        _ if t.header_type == "http" => {
            put("network", json!("http"));
            let hosts: Vec<&str> = host.split(',').map(str::trim).filter(|h| !h.is_empty()).collect();
            let mut w = json!({ "method": "GET", "path": [path] });
            if !hosts.is_empty() {
                w["headers"] = json!({ "Host": hosts });
            }
            put("http-opts", w);
        }
        _ => {}
    }
}

fn log_level(level: &str) -> &str {
    match level {
        "none" => "silent",
        "warning" => "warning",
        "debug" | "info" | "error" => level,
        _ => "warning",
    }
}

/// Общие поля: никаких загрузок geo-баз и внешнего управления.
fn base(level: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("mode".into(), json!("rule"));
    m.insert("log-level".into(), json!(log_level(level)));
    m.insert("ipv6".into(), json!(true));
    m.insert("allow-lan".into(), json!(false));
    m.insert("bind-address".into(), json!("127.0.0.1"));
    m.insert("geo-auto-update".into(), json!(false));
    m.insert("unified-delay".into(), json!(true));
    m.insert("profile".into(), json!({ "store-selected": false, "store-fake-ip": false }));
    m
}

pub fn build(server: &Server, opts: &BuildOptions) -> Value {
    let mut cfg = base(&opts.log_level);
    let mut rules: Vec<String> = Vec::new();
    for domain in &opts.bypass_domains {
        rules.push(format!("DOMAIN-SUFFIX,{domain},DIRECT"));
    }
    if opts.mode == VpnMode::Tun {
        for app in &opts.bypass_apps {
            let rule = if app.contains('/') || app.contains('\\') {
                format!("PROCESS-PATH,{app},DIRECT")
            } else {
                format!("PROCESS-NAME,{app},DIRECT")
            };
            rules.push(rule);
        }
        if !opts.bypass_apps.is_empty() {
            cfg.insert("find-process-mode".into(), json!("strict"));
        }
    }
    if opts.bypass_lan {
        for cidr in PRIVATE_CIDRS {
            let kind = if cidr.contains(':') { "IP-CIDR6" } else { "IP-CIDR" };
            rules.push(format!("{kind},{cidr},DIRECT,no-resolve"));
        }
    }
    rules.push("MATCH,proxy".into());
    match opts.mode {
        VpnMode::Proxy => {
            cfg.insert("socks-port".into(), json!(opts.socks_port));
            cfg.insert("port".into(), json!(opts.http_port));
        }
        VpnMode::Tun => {
            cfg.insert(
                "tun".into(),
                json!({
                    "enable": true,
                    "device": TUN_NAME,
                    "stack": "mixed",
                    "mtu": 1500,
                    "auto-route": true,
                    "auto-detect-interface": true,
                    "strict-route": true,
                    "dns-hijack": ["any:53"]
                }),
            );
            // DNS через сервер VPN (respect-rules), адрес самого сервера уже IP.
            cfg.insert(
                "dns".into(),
                json!({
                    "enable": true,
                    "ipv6": true,
                    "enhanced-mode": "redir-host",
                    "respect-rules": true,
                    "nameserver": [opts.tun_dns],
                    "proxy-server-nameserver": [opts.tun_dns],
                    "default-nameserver": [opts.tun_dns]
                }),
            );
        }
    }
    cfg.insert("proxies".into(), json!([proxy(server, "proxy", opts.resolved_ip)]));
    cfg.insert("rules".into(), json!(rules));
    Value::Object(cfg)
}

/// Конфигурация для замера задержки: SOCKS-слушатель на каждый сервер.
pub fn build_probe(items: &[(&Server, u16)]) -> Value {
    let mut cfg = base("none");
    let mut proxies = Vec::new();
    let mut listeners = Vec::new();
    for (i, (server, port)) in items.iter().enumerate() {
        proxies.push(proxy(server, &format!("p{i}"), None));
        listeners.push(json!({ "name": format!("in{i}"), "type": "socks", "listen": "127.0.0.1", "port": port, "udp": false, "proxy": format!("p{i}") }));
    }
    cfg.insert("proxies".into(), json!(proxies));
    cfg.insert("listeners".into(), json!(listeners));
    cfg.insert("rules".into(), json!(["MATCH,DIRECT"]));
    Value::Object(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uri::parse_link;

    #[test]
    fn ss_plugins() {
        let (p, o) = ss_plugin("obfs-local", "obfs=tls;obfs-host=bing.com").unwrap();
        assert_eq!(p, "obfs");
        assert_eq!(o, json!({ "mode": "tls", "host": "bing.com" }));
        let (p, o) = ss_plugin("v2ray-plugin", "tls;host=a.com;path=/x").unwrap();
        assert_eq!(p, "v2ray-plugin");
        assert_eq!(o, json!({ "mode": "websocket", "tls": true, "host": "a.com", "path": "/x" }));
        assert!(ss_plugin("", "").is_none());
    }
    #[test]
    fn tun_bypass_rules_precede_lan_and_default_routes() {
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
        let rules = config["rules"].as_array().unwrap();
        assert_eq!(rules[0], "DOMAIN-SUFFIX,example.org,DIRECT");
        assert_eq!(rules[1], "PROCESS-PATH,C:/Apps/browser.exe,DIRECT");
        assert_eq!(rules[2], "PROCESS-NAME,worker.exe,DIRECT");
        assert_eq!(rules[3], "MATCH,proxy");
    }

}
