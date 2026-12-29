//! A gateway's LAN: its `lan` document (leases, links, scans, tunnels), the
//! devices it heard announce themselves, and who made each client's MAC.
//!
//! A gateway with ports for devices serves them DHCP and routes them out.
//! Its `lan` answer lists every client it has leased an address to, by MAC,
//! with what a scan of it found open. Each value is checked the way every
//! document's are: a bad one is dropped, never the document.

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::values::{self, address, count, count0, mac, services, subnet, wireguard_key};

/// The client policies a gateway reports.
pub const LAN_POLICIES: [&str; 2] = ["parkeze", "internet"];
pub const MAX_CLIENTS: usize = 256;
/// A tunnel is up while its last handshake is this recent: a session's
/// 180 s and WireGuard's 90 s of renewing it, for firmware that does not
/// say `up`.
pub const HANDSHAKE_FRESH: f64 = 270.0;
/// How many announces a gateway's answer is read for.
pub const MAX_ANNOUNCES: usize = 8;

static LAN_PORT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]{1,16}$").unwrap());
static EPOCH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]{1,64}$").unwrap());
static TUNNEL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9]{0,9}$").unwrap());
static ENDPOINT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$").unwrap());
static PACKAGE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^sha256:[0-9a-f]{64}$").unwrap());

/// Seconds since 1970 as Python's `datetime.fromtimestamp(t, UTC).isoformat()`
/// writes them: `2026-12-28T10:00:00+00:00`, microseconds only when there
/// are some. None for a time no calendar holds.
pub fn iso_time(t: f64) -> Option<String> {
    if !t.is_finite() {
        return None;
    }
    let mut secs = t.trunc();
    let mut micros = ((t - secs) * 1e6).round_ties_even();
    if micros >= 1e6 {
        secs += 1.0;
        micros -= 1e6;
    } else if micros < 0.0 {
        secs -= 1.0;
        micros += 1e6;
    }
    let dt = time::OffsetDateTime::from_unix_timestamp(secs as i64).ok()?;
    if dt.year() > 9999 {
        return None;
    }
    let base = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    );
    let micros = micros as u32;
    Some(if micros == 0 {
        format!("{base}+00:00")
    } else {
        format!("{base}.{micros:06}+00:00")
    })
}

/// A time a gateway reported: a positive number of seconds.
fn when(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::Number(n) => n.as_f64().filter(|x| *x > 0.0).and_then(iso_time),
        _ => None,
    }
}

fn lan_port(value: Option<&Value>) -> Option<String> {
    value?
        .as_str()
        .filter(|s| LAN_PORT.is_match(s))
        .map(str::to_owned)
}

fn get<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.get(k)
}

fn list(value: Option<&Value>) -> &[Value] {
    value
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn opt_count(value: Option<&Value>, lo: i128, hi: i128) -> Option<i64> {
    value.and_then(|v| count(v, lo, hi))
}

fn opt_count0(value: Option<&Value>) -> Option<i64> {
    value.and_then(count0)
}

fn opt_address(value: Option<&Value>) -> Option<String> {
    value.and_then(address)
}

fn is_true(value: Option<&Value>) -> bool {
    value == Some(&Value::Bool(true))
}

/// A client's running byte totals per uplink, within the usage epoch.
pub type Traffic = BTreeMap<String, BTreeMap<String, i64>>;

fn traffic(value: Option<&Value>) -> Traffic {
    let mut out = Traffic::new();
    let Some(map) = value.and_then(Value::as_object) else {
        return out;
    };
    for (name, counts) in map {
        let Some(counts) = counts.as_object() else {
            continue;
        };
        if name.chars().count() > 16 {
            continue;
        }
        let kept: BTreeMap<String, i64> = ["txBytes", "rxBytes"]
            .iter()
            .filter_map(|k| {
                let n = values::integer(counts.get(*k)?)?;
                i64::try_from(n).ok().map(|n| ((*k).to_owned(), n))
            })
            .collect();
        out.insert(name.clone(), kept);
    }
    out
}

/// A LAN port's link: up, Mb/s, duplex, and carrier changes since boot.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Link {
    pub name: String,
    pub up: bool,
    pub speed: Option<i64>,
    pub duplex: Option<String>,
    pub carrier_changes: Option<i64>,
}

fn links(value: Option<&Value>) -> Vec<Link> {
    list(value)
        .iter()
        .take(16)
        .filter_map(|link| {
            let name = lan_port(get(link, "name"))?;
            let up = is_true(get(link, "up"));
            Some(Link {
                name,
                up,
                speed: if up {
                    opt_count0(get(link, "speed"))
                } else {
                    None
                },
                duplex: get(link, "duplex")
                    .and_then(Value::as_str)
                    .filter(|d| up && (*d == "full" || *d == "half"))
                    .map(str::to_owned),
                carrier_changes: opt_count0(get(link, "carrierChanges")),
            })
        })
        .collect()
}

/// A WireGuard tunnel the gateway dials out to a customer's own server.
/// Public keys only: the gateway never sends a private one.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DialedTunnel {
    pub name: String,
    pub address: Option<String>,
    pub endpoint: Option<String>,
    pub server_key: Option<String>,
    pub public_key: Option<String>,
    pub internet: bool,
    pub reach: String,
    pub devices: Vec<String>,
    pub latest_handshake: Option<i64>,
    pub up: bool,
    pub rx_bytes: Option<i64>,
    pub tx_bytes: Option<i64>,
}

/// The tunnels in a `lan` document, as of `at`, the report's time.
pub fn tunnels(value: Option<&Value>, at: f64) -> Vec<DialedTunnel> {
    list(value)
        .iter()
        .take(4)
        .filter_map(|t| {
            let name = get(t, "name")?
                .as_str()
                .filter(|n| TUNNEL.is_match(n))?
                .to_owned();
            let handshake = opt_count0(get(t, "latestHandshake"));
            let up = match get(t, "up") {
                Some(Value::Bool(b)) => *b,
                _ => handshake.is_some_and(|h| at - (h as f64) < HANDSHAKE_FRESH),
            };
            let reach = get(t, "reach")
                .and_then(Value::as_str)
                .filter(|r| ["none", "lan", "devices"].contains(r))
                .unwrap_or("none")
                .to_owned();
            Some(DialedTunnel {
                name,
                address: get(t, "address").and_then(subnet),
                endpoint: get(t, "endpoint")
                    .and_then(Value::as_str)
                    .filter(|e| ENDPOINT.is_match(e))
                    .map(str::to_owned),
                server_key: get(t, "serverKey").and_then(wireguard_key),
                public_key: get(t, "publicKey").and_then(wireguard_key),
                internet: is_true(get(t, "internet")),
                reach,
                devices: list(get(t, "devices"))
                    .iter()
                    .take(32)
                    .filter_map(address)
                    .collect(),
                latest_handshake: handshake,
                up,
                rx_bytes: opt_count0(get(t, "rxBytes")),
                tx_bytes: opt_count0(get(t, "txBytes")),
            })
        })
        .collect()
}

/// A port exposed to a client; one pointing at a client stays listed while
/// it is off.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Exposed {
    pub proto: Option<String>,
    pub port: Option<i64>,
    pub ip: Option<String>,
    pub dport: Option<i64>,
    /// Turned off without being forgotten; absent before PulzrOS 0.7.22,
    /// which is on.
    pub enabled: bool,
}

/// A temporary forward to a client, from the gateway's forward range.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Forward {
    pub port: Option<i64>,
    pub ip: Option<String>,
    pub dport: Option<i64>,
    pub expires_in: Option<i64>,
}

/// What a `lan` document says of the LAN itself.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanSummary {
    pub configured: bool,
    pub address: Option<String>,
    pub ports: Vec<String>,
    pub prefix: Option<i64>,
    pub links: Vec<Link>,
    /// The gateway's own address on each other subnet of the bridge.
    pub addresses: Vec<String>,
    pub exposed: Vec<Exposed>,
    pub forwards: Vec<Forward>,
    pub scanned_at: Option<String>,
    /// Each client's traffic is a running total within this.
    pub usage_epoch: Option<String>,
    pub tunnels: Vec<DialedTunnel>,
}

/// One client the gateway leased an address to, or learned by its ARP.
/// Field names are a manager's columns, as they always were.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LanClient {
    pub mac: String,
    pub ip: Option<String>,
    pub hostname: Option<String>,
    pub reserved: Option<String>,
    pub policy: Option<String>,
    pub online: bool,
    /// The port the bridge last learned it on.
    pub port: Option<String>,
    /// Its address came from its own ARP, not a lease: a static device.
    pub learned: bool,
    /// For a learned client: whether any subnet of the LAN reaches it yet.
    pub on_lan: Option<bool>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub lease_expires: Option<String>,
    pub traffic: Traffic,
    pub services: Option<Vec<i64>>,
    /// Hidden from the client list by a person (lan-ignore).
    pub ignored_at: Option<String>,
}

/// `(summary, clients)` from a `lan` document, or `(None, [])` when the
/// gateway has no LAN. `at` is when it was reported, for a tunnel's
/// handshake age. Times are ISO 8601 in UTC.
pub fn lan(report: &Value, at: f64) -> (Option<LanSummary>, Vec<LanClient>) {
    if !report.is_object() || !truthy(get(report, "configured")) {
        return (None, Vec::new());
    }
    let r = report;
    let prefix = opt_count0(get(r, "prefix")).filter(|p| (8..=32).contains(p));
    let summary = LanSummary {
        configured: true,
        address: opt_address(get(r, "address")),
        ports: list(get(r, "ports"))
            .iter()
            .filter_map(Value::as_str)
            .filter(|p| p.chars().count() <= 16)
            .take(16)
            .map(str::to_owned)
            .collect(),
        prefix,
        links: links(get(r, "links")),
        addresses: list(get(r, "addresses"))
            .iter()
            .filter_map(subnet)
            .take(8)
            .collect(),
        exposed: list(get(r, "exposed"))
            .iter()
            .filter(|e| e.is_object())
            .take(32)
            .map(|e| Exposed {
                proto: get(e, "proto")
                    .and_then(Value::as_str)
                    .filter(|p| *p == "tcp" || *p == "udp")
                    .map(str::to_owned),
                port: opt_count0(get(e, "port")),
                ip: opt_address(get(e, "ip")),
                dport: opt_count0(get(e, "dport")),
                enabled: get(e, "enabled") != Some(&Value::Bool(false)),
            })
            .collect(),
        forwards: list(get(r, "forwards"))
            .iter()
            .filter(|f| f.is_object())
            .take(16)
            .map(|f| Forward {
                port: opt_count(get(f, "port"), 40000, 40015),
                ip: opt_address(get(f, "ip")),
                dport: opt_count(get(f, "dport"), 1, 65535),
                expires_in: opt_count0(get(f, "expiresIn")),
            })
            .collect(),
        scanned_at: when(get(r, "scannedAt")),
        usage_epoch: get(r, "usageEpoch")
            .and_then(Value::as_str)
            .filter(|e| EPOCH.is_match(e))
            .map(str::to_owned),
        tunnels: tunnels(get(r, "tunnels"), at),
    };
    let clients = list(get(r, "clients"))
        .iter()
        .take(MAX_CLIENTS)
        .filter(|c| c.is_object())
        .filter_map(|c| {
            let client_mac = get(c, "mac").and_then(mac)?;
            let learned = is_true(get(c, "learned"));
            Some(LanClient {
                mac: client_mac,
                ip: opt_address(get(c, "ip")),
                hostname: get(c, "hostname")
                    .and_then(Value::as_str)
                    .filter(|h| !h.is_empty())
                    .map(|h| h.chars().take(64).collect()),
                reserved: opt_address(get(c, "reserved")),
                policy: get(c, "policy").and_then(|p| values::one_of(p, &LAN_POLICIES)),
                online: is_true(get(c, "online")),
                port: lan_port(get(c, "port")),
                learned,
                on_lan: get(c, "onLan").and_then(Value::as_bool).filter(|_| learned),
                first_seen: when(get(c, "firstSeen")),
                last_seen: when(get(c, "lastSeen")),
                lease_expires: when(get(c, "leaseExpires")),
                traffic: traffic(get(c, "traffic")),
                services: get(c, "services").and_then(services),
                ignored_at: when(get(c, "ignoredAt")),
            })
        })
        .collect();
    (Some(summary), clients)
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// An SDK device that is not enrolled, heard on the LAN by the gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Announce {
    pub mac: String,
    /// The package it says it runs, `sha256:<hex>`.
    pub package: Option<String>,
    pub firmware: Option<String>,
}

/// The announces in a `lan` answer the gateway believed and has not
/// answered yet.
pub fn announces(report: &Value) -> Vec<Announce> {
    list(get(report, "announces"))
        .iter()
        .filter(|a| a.is_object() && !truthy(get(a, "answered")))
        .filter_map(|a| {
            let raw = match get(a, "mac") {
                Some(Value::String(s)) => s.to_lowercase(),
                _ => return None,
            };
            if !values::MAC.is_match(&raw) {
                return None;
            }
            Some(Announce {
                mac: raw,
                package: get(a, "package")
                    .and_then(Value::as_str)
                    .filter(|p| PACKAGE.is_match(p))
                    .map(str::to_owned),
                firmware: get(a, "fw")
                    .and_then(Value::as_str)
                    .filter(|f| f.chars().count() <= 64)
                    .map(str::to_owned),
            })
        })
        .take(MAX_ANNOUNCES)
        .collect()
}

// ── MAC vendors ─────────────────────────────────────────────────────────────
//
// The IEEE registries, as small static files (github.com/pulzar-net/oui): a
// lookup fetches one file for the MAC's first four hex digits, and a second
// for its first seven when that base is split into 36-bit assignments, then
// takes the longest prefix that matches. A locally administered address has
// no vendor and needs no fetch. These functions decide what to fetch and
// read what came back; fetching is the caller's.

/// Where the files are served.
pub const OUI_BASE: &str = "https://oss.pulzr.net/oui/";

/// The MAC as 12 uppercase hex digits, or None.
pub fn oui_hex(mac: &str) -> Option<String> {
    let h: String = mac
        .chars()
        .filter(char::is_ascii_hexdigit)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (h.len() == 12).then_some(h)
}

/// A locally administered address (phones and laptops randomize theirs).
pub fn is_private(hex: &str) -> bool {
    u8::from_str_radix(&hex[..2], 16).is_ok_and(|b| b & 0x02 != 0)
}

/// The first file a MAC needs, relative to [`OUI_BASE`].
pub fn shard_path(hex: &str) -> String {
    format!("v1/{}.json", &hex[..4])
}

/// The second file, when the shard says this MAC's 24-bit base is split.
pub fn slice_path(hex: &str, shard: &Value) -> Option<String> {
    let split = shard.get("split")?.as_array()?;
    split
        .iter()
        .any(|s| s.as_str() == Some(&hex[..6]))
        .then(|| format!("v1/{}.json", &hex[..7]))
}

/// Who made a MAC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Vendor {
    /// A locally administered address: nobody's.
    Private { private: bool },
    Named {
        name: String,
        /// The registry prefix that matched, 6, 7 or 9 hex digits.
        prefix: String,
    },
}

/// The vendor from the files fetched for this MAC (`slice` when
/// [`slice_path`] named one).
pub fn vendor(hex: &str, shard: Option<&Value>, slice: Option<&Value>) -> Option<Vendor> {
    if is_private(hex) {
        return Some(Vendor::Private { private: true });
    }
    let shard = shard?;
    let named = |file: &Value, n: usize| {
        file.get("prefixes")?
            .get(&hex[..n])?
            .as_str()
            .map(|name| Vendor::Named {
                name: name.to_owned(),
                prefix: hex[..n].to_owned(),
            })
    };
    if let Some(v) = slice.and_then(|s| named(s, 9)) {
        return Some(v);
    }
    named(shard, 7).or_else(|| named(shard, 6))
}

/// The files to fetch for these MACs, given those already fetched (`None`
/// for a file that is not there). Call until it names none, then [`join`].
pub fn files_needed<'a>(
    macs: impl IntoIterator<Item = &'a str>,
    fetched: &HashMap<String, Option<Value>>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for m in macs {
        let Some(h) = oui_hex(m) else { continue };
        if is_private(&h) {
            continue;
        }
        let shard = shard_path(&h);
        match fetched.get(&shard) {
            None => {
                if !out.contains(&shard) {
                    out.push(shard);
                }
            }
            Some(Some(file)) => {
                if let Some(slice) = slice_path(&h, file)
                    && !fetched.contains_key(&slice)
                    && !out.contains(&slice)
                {
                    out.push(slice);
                }
            }
            Some(None) => {}
        }
    }
    out
}

/// Each MAC's vendor, from the files fetched.
pub fn join<'a>(
    macs: impl IntoIterator<Item = &'a str>,
    fetched: &HashMap<String, Option<Value>>,
) -> BTreeMap<String, Option<Vendor>> {
    macs.into_iter()
        .map(|m| {
            let v = oui_hex(m).and_then(|h| {
                let shard = fetched.get(&shard_path(&h)).and_then(Option::as_ref);
                let slice = shard
                    .and_then(|s| slice_path(&h, s))
                    .and_then(|p| fetched.get(&p))
                    .and_then(Option::as_ref);
                vendor(&h, shard, slice)
            });
            (m.to_owned(), v)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn iso_times_as_python_writes_them() {
        assert_eq!(
            iso_time(1797500000.0).as_deref(),
            Some("2026-12-17T09:33:20+00:00")
        );
        assert_eq!(
            iso_time(1797500000.5).as_deref(),
            Some("2026-12-17T09:33:20.500000+00:00")
        );
        assert_eq!(iso_time(1e18), None);
    }

    #[test]
    fn a_lan() {
        let (summary, clients) = lan(
            &json!({"configured": true, "address": "192.168.8.1", "prefix": 24,
                    "clients": [{"mac": "A8-61-0A-33-00-01", "ip": "192.168.8.20", "online": true,
                                 "firstSeen": 1797500000, "services": [80, 9999]},
                                {"mac": "nope"}]}),
            1797500100.0,
        );
        let summary = summary.unwrap();
        assert_eq!(summary.prefix, Some(24));
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].mac, "a8:61:0a:33:00:01");
        assert_eq!(clients[0].services, Some(vec![80]));
        assert_eq!(lan(&json!({"configured": false}), 0.0).0, None);
    }

    #[test]
    fn vendors() {
        let shard =
            json!({"prefixes": {"3C5A37": "Samsung", "3C5A371": "Narrower"}, "split": ["3C5A38"]});
        let slice = json!({"prefixes": {"3C5A38123": "Tiny Co"}});
        let mut fetched = HashMap::new();
        assert_eq!(
            files_needed(["3c:5a:37:12:34:56", "3e:00:00:00:00:01"], &fetched),
            vec!["v1/3C5A.json"]
        );
        fetched.insert("v1/3C5A.json".to_owned(), Some(shard));
        assert_eq!(
            files_needed(["3c:5a:38:12:34:56"], &fetched),
            vec!["v1/3C5A381.json"]
        );
        fetched.insert("v1/3C5A381.json".to_owned(), Some(slice));
        let got = join(
            [
                "3c:5a:37:12:34:56",
                "3c:5a:38:12:34:56",
                "3e:00:00:00:00:01",
            ],
            &fetched,
        );
        assert_eq!(
            got["3c:5a:37:12:34:56"],
            Some(Vendor::Named {
                name: "Narrower".into(),
                prefix: "3C5A371".into()
            })
        );
        assert_eq!(
            got["3c:5a:38:12:34:56"],
            Some(Vendor::Named {
                name: "Tiny Co".into(),
                prefix: "3C5A38123".into()
            })
        );
        assert_eq!(
            got["3e:00:00:00:00:01"],
            Some(Vendor::Private { private: true })
        );
    }
}
