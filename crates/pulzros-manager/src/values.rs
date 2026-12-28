//! The checks a value from a gateway passes before a manager keeps it.
//!
//! Each takes what arrived, as JSON, and returns the value in its one
//! canonical spelling, or `None`. A document is read value by value with
//! these: a bad value is dropped or clipped, never the document, because a
//! gateway in the field may be older or newer than its manager.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

macro_rules! pattern {
    ($name:ident, $re:expr) => {
        pub static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($re).expect("pattern"));
    };
}

pattern!(EUI, r"^[0-9a-f]{16}$");
pattern!(UPLINK, r"^(wan(_[A-Za-z0-9_]{1,24})?|wwifi2?|wwan|usbwan)$");
pattern!(DEVICE, r"^[A-Za-z0-9._-]{1,15}$");
pattern!(MAC, r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$");
pattern!(CIDR, r"^(\d{1,3}(\.\d{1,3}){3})/(\d{1,2})$");
pattern!(LABEL, r"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$");
pattern!(WIREGUARD_KEY, r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$");

/// The ports a LAN scan looks for, and those of them that serve a web page.
pub const SERVICE_PORTS: [i64; 6] = [22, 23, 80, 443, 8080, 8443];
pub const WEB_PORTS: [i64; 4] = [80, 443, 8080, 8443];

/// The string inside a JSON value, if it is one.
pub fn as_str(value: &Value) -> Option<&str> {
    value.as_str()
}

/// A JSON integer (never a bool, never a float), as a wide integer.
pub fn integer(value: &Value) -> Option<i128> {
    match value {
        Value::Number(n) => n
            .as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from)),
        _ => None,
    }
}

/// A gateway's EUI-64, lowercased and trimmed, or None.
pub fn eui(value: &str) -> Option<String> {
    let v = value.trim().to_lowercase();
    EUI.is_match(&v).then_some(v)
}

pub fn uplink(value: &Value) -> Option<String> {
    value
        .as_str()
        .filter(|s| UPLINK.is_match(s))
        .map(str::to_owned)
}

/// An IPv4 address, dotted, or None.
pub fn ipv4(value: &Value) -> Option<String> {
    value
        .as_str()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .map(|a| a.to_string())
}

/// An IPv4 or IPv6 address, as the standard library spells it.
pub fn address(value: &Value) -> Option<String> {
    address_str(value.as_str()?)
}

pub fn address_str(s: &str) -> Option<String> {
    if s.is_empty() {
        return None;
    }
    s.parse::<IpAddr>().ok().map(|a| a.to_string())
}

/// An IPv4 interface address, `a.b.c.d/nn`, from `a.b.c.d/nn` or a netmask.
pub fn ipv4_interface(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, mask) = match s.split_once('/') {
        Some((ip, mask)) => (ip, Some(mask)),
        None => (s, None),
    };
    let ip: Ipv4Addr = ip.parse().ok()?;
    let prefix = match mask {
        None => 32,
        Some(m) if !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()) => {
            let p: u32 = m.parse().ok()?;
            if p > 32 {
                return None;
            }
            p as u8
        }
        Some(m) => {
            let bits = u32::from(m.parse::<Ipv4Addr>().ok()?);
            if bits.leading_ones() + bits.trailing_zeros() == 32 {
                bits.leading_ones() as u8
            } else if bits.leading_zeros() + bits.trailing_ones() == 32 {
                bits.leading_zeros() as u8
            } else {
                return None;
            }
        }
    };
    Some((ip, prefix))
}

/// Every IPv4 address an interface holds, `a.b.c.d/nn`.
pub fn cidrs(value: &Value, limit: usize) -> Vec<String> {
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    items
        .iter()
        .take(limit)
        .filter_map(|v| v.as_str())
        .filter(|s| CIDR.is_match(s))
        .filter_map(ipv4_interface)
        .map(|(ip, p)| format!("{ip}/{p}"))
        .collect()
}

/// `10.0.0.2/24` as PulzrOS takes another subnet on its LAN bridge: the
/// gateway's own address there and a prefix from /8 to /30, neither the
/// network nor the broadcast address.
pub fn subnet(value: &Value) -> Option<String> {
    let s = value.as_str()?;
    if !s.contains('/') {
        return None;
    }
    let (ip, prefix) = ipv4_interface(s.trim())?;
    if !(8..=30).contains(&prefix) {
        return None;
    }
    let bits = u32::from(ip);
    let mask = u32::MAX << (32 - prefix);
    if bits == bits & mask || bits == bits | !mask {
        return None;
    }
    Some(format!("{ip}/{prefix}"))
}

pub fn hostname(value: &Value) -> Option<String> {
    let s = value.as_str()?;
    let n = s.chars().count();
    if n == 0 || n > 253 {
        return None;
    }
    s.split('.')
        .all(|label| label.chars().count() <= 63 && LABEL.is_match(label))
        .then(|| s.to_owned())
}

fn clip(s: String, limit: usize) -> Option<String> {
    let s: String = s.chars().take(limit).collect();
    (!s.is_empty()).then_some(s)
}

/// One line of a device's text: control characters removed, clipped.
pub fn line(value: &Value, limit: usize) -> Option<String> {
    let s = value.as_str()?;
    clip(
        s.chars()
            .filter(|c| !matches!(*c, '\u{0}'..='\u{1f}' | '\u{7f}'))
            .collect(),
        limit,
    )
}

/// Only letters, digits, spaces and `,.()&/+:_-`, clipped.
pub fn text(value: &Value, limit: usize) -> Option<String> {
    let s = value.as_str()?;
    clip(
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric() || " ,.()&/+:_-".contains(*c))
            .collect(),
        limit,
    )
}

/// A count in `lo..=hi`. `true` is not a count, nor is `3.0`.
pub fn count(value: &Value, lo: i128, hi: i128) -> Option<i64> {
    let n = integer(value)?;
    (lo..=hi).contains(&n).then_some(n as i64)
}

/// [`count`] with the default range, `0..=2**31`.
pub fn count0(value: &Value) -> Option<i64> {
    count(value, 0, 1 << 31)
}

/// Any number in `lo..=hi`, as a float.
pub fn number(value: &Value, lo: f64, hi: f64) -> Option<f64> {
    let x = match value {
        Value::Number(n) => n.as_f64()?,
        _ => return None,
    };
    (lo <= x && x <= hi).then_some(x)
}

pub fn flag(value: &Value) -> Option<bool> {
    value.as_bool()
}

/// `a8:61:0a:33:00:01` from any common spelling of a MAC-48: colons,
/// dashes, dots or none, either case.
pub fn mac(value: &Value) -> Option<String> {
    let text = match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    mac_str(&text)
}

pub fn mac_str(text: &str) -> Option<String> {
    let digits: String = text
        .chars()
        .filter(char::is_ascii_hexdigit)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if digits.len() != 12 {
        return None;
    }
    let pairs: Vec<&str> = (0..12).step_by(2).map(|i| &digits[i..i + 2]).collect();
    Some(pairs.join(":"))
}

/// The management ports in a scan's answer, sorted, or None when there was
/// no answer: unknown is not the same as nothing open.
pub fn services(value: &Value) -> Option<Vec<i64>> {
    let items = value.as_array()?;
    let mut out: Vec<i64> = items
        .iter()
        .filter_map(integer)
        .filter_map(|p| i64::try_from(p).ok())
        .filter(|p| SERVICE_PORTS.contains(p))
        .collect();
    out.sort_unstable();
    out.dedup();
    Some(out)
}

/// A WireGuard public key as a gateway reports one: 32 bytes of base64.
pub fn wireguard_key(value: &Value) -> Option<String> {
    value
        .as_str()
        .filter(|s| WIREGUARD_KEY.is_match(s))
        .map(str::to_owned)
}

/// A value from a list of words.
pub fn one_of(value: &Value, allowed: &[&str]) -> Option<String> {
    value
        .as_str()
        .filter(|s| allowed.contains(s))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn macs_in_any_spelling() {
        assert_eq!(
            mac(&json!("A8-61-0A-33-00-01")).as_deref(),
            Some("a8:61:0a:33:00:01")
        );
        assert_eq!(
            mac(&json!("a861.0a33.0001")).as_deref(),
            Some("a8:61:0a:33:00:01")
        );
        assert_eq!(mac(&json!("a8:61:0a:33:00")), None);
        assert_eq!(mac(&json!(null)), None);
    }

    #[test]
    fn subnets_as_pulzros_takes_them() {
        assert_eq!(
            subnet(&json!("10.0.0.2/24")).as_deref(),
            Some("10.0.0.2/24")
        );
        assert_eq!(
            subnet(&json!(" 10.0.0.2/255.255.255.0 ")).as_deref(),
            Some("10.0.0.2/24")
        );
        assert_eq!(subnet(&json!("10.0.0.0/24")), None);
        assert_eq!(subnet(&json!("10.0.0.255/24")), None);
        assert_eq!(subnet(&json!("10.0.0.2/31")), None);
        assert_eq!(subnet(&json!("10.0.0.2")), None);
    }

    #[test]
    fn counts_are_integers() {
        assert_eq!(count0(&json!(5)), Some(5));
        assert_eq!(count0(&json!(true)), None);
        assert_eq!(count0(&json!(5.0)), None);
        assert_eq!(count0(&json!(-1)), None);
        assert_eq!(
            services(&json!([443, 80, 80, 9999, true])),
            Some(vec![80, 443])
        );
    }
}
