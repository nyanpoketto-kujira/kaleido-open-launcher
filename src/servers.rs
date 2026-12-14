use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ServerSource {
    #[default]
    Bundled,
    Manual,
    Remote,
}

impl ServerSource {
    pub fn label_id(self) -> &'static str {
        match self {
            ServerSource::Bundled => "Bawaan",
            ServerSource::Manual => "Manual",
            ServerSource::Remote => "Remote",
        }
    }

    pub fn label_en(self) -> &'static str {
        match self {
            ServerSource::Bundled => "Bundled",
            ServerSource::Manual => "Manual",
            ServerSource::Remote => "Remote",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerEntry {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub source: ServerSource,
}

impl ServerEntry {
    pub fn address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub fn is_valid(&self) -> bool {
        !self.id.trim().is_empty()
            && !self.name.trim().is_empty()
            && !self.host.trim().is_empty()
            && self.port > 0
    }
}

pub fn new_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("srv-{:x}", nanos)
}

/// Accept `host`, `host:port`, `http://host:port`, or `https://host`.
pub fn parse_address(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let mut text = raw.trim().to_string();
    for scheme in ["https://", "http://"] {
        if let Some(rest) = text.strip_prefix(scheme) {
            text = rest.to_string();
            break;
        }
    }
    if let Some(rest) = text.strip_prefix("tcp://") {
        text = rest.to_string();
    }
    text = text.trim_end_matches('/').to_string();

    if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("IPv6 address is missing ']'"))?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return Ok((host.to_string(), port));
    }

    if let Some((host, port_text)) = text.rsplit_once(':') {
        if !host.is_empty() {
            if let Ok(port) = port_text.parse::<u16>() {
                return Ok((host.to_string(), port));
            }
        }
    }

    if text.is_empty() {
        return Err(anyhow!("empty address"));
    }
    Ok((text, default_port))
}

pub fn bundled_servers() -> Vec<ServerEntry> {
    vec![
        ServerEntry {
            id: "ofps-global".into(),
            name: "Kaleido".into(),
            host: "nyanpo.my.id".into(),
            port: 30035,
            description: "Server komunitas utama / main community server.".into(),
            region: "Global".into(),
            source: ServerSource::Bundled,
        },
        ServerEntry {
            id: "ofps-local".into(),
            name: "Lokal (127.0.0.1)".into(),
            host: "127.0.0.1".into(),
            port: 21000,
            description: "Server lokal. Nyalakan lewat Pengaturan.".into(),
            region: "Local".into(),
            source: ServerSource::Bundled,
        },
    ]
}

pub fn fetch_remote(url: &str) -> Result<Vec<ServerEntry>, String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|err| format!("{err:#}"))?;
    let body = client
        .get(url)
        .send()
        .and_then(|response| response.error_for_status())
        .and_then(|response| response.text())
        .map_err(|err| format!("{err:#}"))?;

    let parsed: Vec<ServerEntry> = serde_json::from_str::<Vec<ServerEntry>>(&body)
        .map_err(anyhow::Error::from)
        .or_else(|_| {
            let wrapper: ServerListFile =
                serde_json::from_str(&body).context("wrapper parse failed")?;
            Ok(wrapper.servers)
        })
        .map_err(|err: anyhow::Error| format!("{err:#}"))?;

    let clean: Vec<ServerEntry> = parsed
        .into_iter()
        .map(|mut entry| {
            entry.source = ServerSource::Remote;
            entry.id = if entry.id.trim().is_empty() {
                new_id()
            } else {
                entry.id
            };
            entry
        })
        .filter(|entry| entry.is_valid())
        .collect();

    if clean.is_empty() {
        return Err("server list is empty".into());
    }
    Ok(clean)
}

#[derive(Debug, Deserialize)]
struct ServerListFile {
    servers: Vec<ServerEntry>,
}

pub fn ping(host: &str, port: u16) -> bool {
    ping_ms(host, port).is_some()
}

/// TCP-connect latency in milliseconds, or `None` when unreachable.
/// Same 350 ms budget as the old boolean `ping`.
pub fn ping_ms(host: &str, port: u16) -> Option<u128> {
    let addr = match format!("{host}:{port}").to_socket_addrs() {
        Ok(mut iter) => match iter.next() {
            Some(addr) => addr,
            None => return None,
        },
        Err(_) => return None,
    };
    let start = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_millis(350)).ok()?;
    Some(start.elapsed().as_millis())
}

pub fn merge(manual: &[ServerEntry], remote: &[ServerEntry]) -> Vec<ServerEntry> {
    let mut out = bundled_servers();
    for entry in remote.iter().chain(manual.iter()) {
        if let Some(existing) = out.iter_mut().find(|item| item.id == entry.id) {
            *existing = entry.clone();
        } else {
            out.push(entry.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_and_port() {
        assert_eq!(
            parse_address("example.com:1234", 11033).unwrap(),
            ("example.com".into(), 1234)
        );
        assert_eq!(
            parse_address("https://example.com/", 11033).unwrap(),
            ("example.com".into(), 11033)
        );
        assert_eq!(
            parse_address("[::1]:21000", 11033).unwrap(),
            ("::1".into(), 21000)
        );
    }

    #[test]
    fn merges_manual_and_remote_without_duplicates() {
        let mut custom = bundled_servers()[0].clone();
        custom.name = "Renamed".into();
        let merged = merge(&[custom], &[]);
        assert_eq!(merged.len(), bundled_servers().len());
        assert_eq!(merged[0].name, "Renamed");
    }

    #[test]
    fn parses_remote_json() {
        let raw = r#"[{"id":"x","name":"X","host":"1.2.3.4","port":1234}]"#;
        let list: Vec<ServerEntry> = serde_json::from_str(raw).unwrap();
        assert_eq!(list[0].address(), "1.2.3.4:1234");
    }
}
