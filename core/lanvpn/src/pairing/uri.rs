//! `lanvpn://pair?...` URIs shown as QR codes by gateways.

use std::net::IpAddr;

use super::PairingTarget;
use crate::error::{LanVpnError, Result};
use crate::keys;

const PREFIX: &str = "lanvpn://pair?";

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn pct_decode(s: &str) -> String {
    fn hex(b: u8) -> Option<u8> {
        (b as char).to_digit(16).map(|d| d as u8)
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Builds the URI encoded in a gateway's QR code.
pub fn encode(name: &str, public_key: &[u8; 32], hosts: &[String], port: u16, token: &[u8]) -> String {
    format!(
        "{PREFIX}v=1&n={}&k={}&h={}&p={port}&t={}",
        pct_encode(name),
        keys::encode_url(public_key),
        hosts.join(","),
        keys::encode_url(token)
    )
}

/// Parses a pairing URI (from a QR code or a pasted link).
pub fn parse(uri: &str) -> Result<PairingTarget> {
    let trimmed = uri.trim();
    let rest = if trimmed.get(..PREFIX.len()).is_some_and(|p| p.eq_ignore_ascii_case(PREFIX)) {
        &trimmed[PREFIX.len()..]
    } else {
        return Err(LanVpnError::invalid("not a LAN VPN pairing code"));
    };
    let mut target = PairingTarget {
        hosts: Vec::new(),
        port: crate::DEFAULT_PORT,
        gateway_public_key: None,
        token: None,
        gateway_name: None,
    };
    for part in rest.split('&') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        match k {
            "v" if v != "1" => return Err(LanVpnError::invalid("unsupported pairing code version")),
            "n" => target.gateway_name = Some(pct_decode(v)),
            "k" => target.gateway_public_key = Some(keys::encode_key(&keys::decode_key(v)?)),
            "h" => target.hosts = v.split(',').filter(|h| h.parse::<IpAddr>().is_ok()).map(str::to_string).collect(),
            "p" => target.port = v.parse().map_err(|_| LanVpnError::invalid("bad port in pairing code"))?,
            "t" => {
                keys::decode_url(v)?;
                target.token = Some(v.to_string());
            }
            _ => {}
        }
    }
    if target.hosts.is_empty() {
        return Err(LanVpnError::invalid("pairing code has no addresses"));
    }
    if target.gateway_public_key.is_none() {
        return Err(LanVpnError::invalid("pairing code has no gateway key"));
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let key = [9u8; 32];
        let uri =
            encode("Reimu's Pixel 9 / 5G", &key, &["192.168.1.5".into(), "10.0.0.7".into()], 51820, &[1, 2, 3, 4]);
        assert!(uri.starts_with("lanvpn://pair?v=1&n=Reimu%27s%20Pixel%209%20%2F%205G&"));
        let t = parse(&uri).unwrap();
        assert_eq!(t.gateway_name.as_deref(), Some("Reimu's Pixel 9 / 5G"));
        assert_eq!(t.hosts, vec!["192.168.1.5", "10.0.0.7"]);
        assert_eq!(t.port, 51820);
        assert_eq!(keys::decode_key(t.gateway_public_key.as_deref().unwrap()).unwrap(), key);
        assert_eq!(keys::decode_url(t.token.as_deref().unwrap()).unwrap(), vec![1, 2, 3, 4]);
        let upper_scheme = uri.replacen("lanvpn://pair?", "LANVPN://PAIR?", 1);
        assert_eq!(parse(&upper_scheme).unwrap(), t);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse("https://example.com").is_err());
        assert!(parse("lanvpn://pair?v=2&h=1.2.3.4&k=AAAA").is_err());
        assert!(parse("lanvpn://pair?v=1&h=not-an-ip&k=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk").is_err());
        assert_eq!(pct_decode("a%2"), "a%2");
        assert_eq!(pct_decode("%41%42c"), "ABc");
    }
}
