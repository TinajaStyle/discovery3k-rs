use crate::model::{ResultRow, Settings};
use anyhow::{Context, Result};
use quick_xml::{Reader, XmlVersion, events::BytesStart, events::Event};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::{io::AsyncReadExt, net::TcpStream, process::Command, time::timeout};

static HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn http_client() -> &'static reqwest::Client {
    HTTP_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_millis(1120))
            .build()
            .expect("HTTP client configuration is valid")
    })
}

fn xml_attr(element: &BytesStart<'_>, key: &str) -> Result<Option<String>> {
    for attr in element.attributes().with_checks(true) {
        let attr = attr.context("invalid Nmap XML attribute")?;
        if attr.key.as_ref() == key {
            return Ok(Some(
                attr.normalized_value(XmlVersion::Implicit1_0)?.into_owned(),
            ));
        }
    }
    Ok(None)
}

fn parse_nmap(
    ip: String,
    requested_ports: &[u16],
    protocol: &str,
    top_ports: bool,
    xml: &str,
) -> Result<Vec<ResultRow>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut current_port: Option<(String, u16)> = None;
    let mut states = HashMap::<u16, (String, u8)>::new();

    loop {
        match reader.read_event()? {
            Event::Start(element) if element.name().as_ref() == "port" => {
                let port_protocol = xml_attr(&element, "protocol")?.unwrap_or_default();
                let port =
                    xml_attr(&element, "portid")?.and_then(|value| value.parse::<u16>().ok());
                current_port = port.map(|port| (port_protocol, port));
            }
            Event::Start(element) | Event::Empty(element) if element.name().as_ref() == "state" => {
                if let Some((port_protocol, port)) = &current_port
                    && port_protocol == protocol
                {
                    let status = xml_attr(&element, "state")?.unwrap_or_else(|| "unknown".into());
                    let ttl = xml_attr(&element, "reason_ttl")?
                        .and_then(|value| value.parse::<u8>().ok())
                        .unwrap_or(0);
                    states.insert(*port, (status, ttl));
                }
            }
            Event::End(element) if element.name().as_ref() == "port" => {
                current_port = None;
            }
            Event::Eof => break,
            _ => {}
        }
    }

    let scanned_ports: Vec<(u16, String, u8)> = if top_ports {
        states
            .into_iter()
            .map(|(port, (status, ttl))| (port, status, ttl))
            .collect()
    } else {
        requested_ports
            .iter()
            .filter_map(|port| {
                states
                    .remove(port)
                    .map(|(status, ttl)| (*port, status, ttl))
            })
            .collect()
    };
    Ok(scanned_ports
        .into_iter()
        .map(|(port, status, ttl)| ResultRow {
            ip: ip.clone(),
            port,
            protocol: protocol.into(),
            kind: "nmap".into(),
            status,
            ttl,
            code: 0,
            headers: String::new(),
            server: String::new(),
            banner: String::new(),
        })
        .collect())
}
pub async fn probe(ip: String, s: Settings) -> Vec<ResultRow> {
    if s.vpn {
        let target = match ip.parse::<Ipv4Addr>() {
            Ok(target) => target,
            Err(_) => return vec![],
        };
        let reachable = timeout(
            Duration::from_millis(1200),
            ping::tokio::ping(IpAddr::V4(target), Duration::from_secs(1)),
        )
        .await
        .is_ok_and(|result| result.is_ok());
        if !reachable {
            return vec![];
        }
    }
    if s.mode == "nmap" {
        let mut cmd = Command::new("nmap");
        cmd.kill_on_drop(true);
        cmd.arg(if s.top_ports { "--top-ports" } else { "-p" })
            .arg(&s.ports_text)
            .arg(if s.protocol == "tcp" { "-sS" } else { "-sU" })
            .args(["-n", "-Pn", "-oX", "-", &ip]);
        if let Ok(Ok(out)) = timeout(Duration::from_secs(20), cmd.output()).await {
            let text = String::from_utf8_lossy(&out.stdout);
            if out.status.success() && !text.trim().is_empty() {
                return parse_nmap(ip, &s.ports, &s.protocol, s.top_ports, &text)
                    .unwrap_or_default();
            }
        }
        return vec![];
    }
    let p = s.ports[0];
    if s.mode == "http" || s.mode == "https" {
        let scheme = if s.mode == "https" { "https" } else { "http" };
        let url = format!("{scheme}://{ip}:{p}");
        if let Ok(resp) = http_client().get(url).send().await {
            let code = resp.status().as_u16();
            let vpn_timeout = code == 500
                && resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    == Some("text/plain; charset=utf-8")
                && resp
                    .headers()
                    .get("x-content-type-options")
                    .and_then(|v| v.to_str().ok())
                    == Some("nosniff");
            let headers = resp
                .headers()
                .iter()
                .map(|(k, v)| format!("{}: {}", k, v.to_str().unwrap_or("")))
                .collect::<Vec<_>>()
                .join(", ");
            let server = resp
                .headers()
                .get("server")
                .and_then(|x| x.to_str().ok())
                .unwrap_or("")
                .to_string();
            return vec![ResultRow {
                ip,
                port: p,
                protocol: "tcp".into(),
                kind: "http".into(),
                status: if vpn_timeout { "closed" } else { "open" }.into(),
                ttl: 0,
                code,
                headers,
                server,
                banner: String::new(),
            }];
        }
        return vec![];
    }
    if (s.mode == "ssh" || s.mode == "ftp")
        && let Ok(Ok(mut stream)) =
            timeout(Duration::from_secs(2), TcpStream::connect((ip.as_str(), p))).await
    {
        let mut buf = vec![0; 256];
        let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(0);
        let banner = String::from_utf8_lossy(&buf[..n]).trim().to_string();
        let is_service_banner = if s.mode == "ssh" {
            banner.starts_with("SSH-")
        } else {
            banner.starts_with("220 ") || banner.starts_with("220-")
        };
        if !is_service_banner {
            return vec![];
        }
        return vec![ResultRow {
            ip,
            port: p,
            protocol: "tcp".into(),
            kind: s.mode,
            status: "open".into(),
            ttl: 0,
            code: 0,
            headers: String::new(),
            server: String::new(),
            banner,
        }];
    }
    vec![]
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    fn settings(mode: &str, port: u16) -> Settings {
        Settings {
            filters: "country=Japan".into(),
            range_text: "0-100".into(),
            range_start: 0.0,
            range_end: 100.0,
            ports: vec![port],
            ports_text: port.to_string(),
            sorting: "sequential".into(),
            concurrence: 1,
            protocol: "tcp".into(),
            vpn: false,
            top_ports: false,
            mode: mode.into(),
            lookup_ip: None,
        }
    }

    async fn serve_once(payload: &'static [u8]) -> (String, u16) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback listener");
        let address = listener.local_addr().expect("listener address");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept scanner");
            stream
                .write_all(payload)
                .await
                .expect("write fixture response");
            stream.shutdown().await.expect("close fixture response");
        });
        (address.ip().to_string(), address.port())
    }

    #[tokio::test]
    async fn ssh_probe_records_only_ssh_greetings() {
        let (ip, port) = serve_once(b"SSH-2.0-test-server\r\n").await;
        let rows = probe(ip, settings("ssh", port)).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, "ssh");
        assert_eq!(rows[0].banner, "SSH-2.0-test-server");

        let (ip, port) = serve_once(b"220 this is FTP\r\n").await;
        assert!(probe(ip, settings("ssh", port)).await.is_empty());
    }

    #[tokio::test]
    async fn ftp_probe_records_only_ftp_greetings() {
        let (ip, port) = serve_once(b"220 mail.example FTP ready\r\n").await;
        let rows = probe(ip, settings("ftp", port)).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, "ftp");
        assert_eq!(rows[0].banner, "220 mail.example FTP ready");

        let (ip, port) = serve_once(b"220-mail.example\r\n220 ready\r\n").await;
        let rows = probe(ip, settings("ftp", port)).await;
        assert_eq!(rows.len(), 1);
        assert!(rows[0].banner.starts_with("220-mail.example"));

        let (ip, port) = serve_once(b"SSH-2.0-test-server\r\n").await;
        assert!(probe(ip, settings("ftp", port)).await.is_empty());
    }

    #[tokio::test]
    async fn http_probe_records_status_and_server_header() {
        let (ip, port) = serve_once(
            b"HTTP/1.1 201 Created\r\nServer: fixture\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let rows = probe(ip, settings("http", port)).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, "http");
        assert_eq!(rows[0].code, 201);
        assert_eq!(rows[0].server, "fixture");
        assert_eq!(rows[0].status, "open");
    }

    #[tokio::test]
    async fn http_probe_marks_the_vpn_timeout_signature_closed() {
        let (ip, port) = serve_once(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let rows = probe(ip, settings("http", port)).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].code, 500);
        assert_eq!(rows[0].status, "closed");
    }

    #[test]
    fn nmap_parser_filters_protocol_and_requested_ports() {
        let xml = r#"<?xml version="1.0"?>
<nmaprun><host><ports>
<port protocol="tcp" portid="21"><state state="open" reason_ttl="53"/></port>
<port protocol="udp" portid="53"><state state="open" reason_ttl="44"/></port>
<port protocol="tcp" portid="22"><state state="closed" reason_ttl="0"/></port>
</ports></host></nmaprun>"#;
        let rows = parse_nmap("127.0.0.1".into(), &[21], "tcp", false, xml)
            .expect("parse fixture Nmap XML");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].port, 21);
        assert_eq!(rows[0].status, "open");
        assert_eq!(rows[0].ttl, 53);
    }
}
