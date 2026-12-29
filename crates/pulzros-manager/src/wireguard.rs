//! The WireGuard management tunnel: addresses, enrolment, and the files a
//! hub's sidecar reads and writes.
//!
//! Hub and spoke. Each gateway has one peer, its hub, and the hub has one
//! peer per gateway (and per person's device). A gateway generates its own
//! key pair, enrols the public half with its manager, and dials out.
//!
//! The manager's database is the source of truth, never the hub: its
//! interface lives in a pod that is recreated on every deploy. So the
//! manager pushes a hub its whole peer set, the hub writes back what it
//! applied, and a manager that finds the versions disagree pushes again.
//!
//! ```text
//! peers.json    {"version": "...", "peers": [{"publicKey", "address", "reach"?}]}
//! status.json   {"version": "<applied>", "publicKey": "...", "peers": {"<key>": {...}}}
//! ```
//!
//! Which subnet, which hub and which endpoint are a deployment's choices;
//! this module takes them as arguments.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::pyjson::{self, Separators};

/// WireGuard re-handshakes at least every two minutes while traffic flows,
/// and gateways keep alive every 25 seconds. Three minutes without one is a
/// tunnel that is down, not a quiet one.
pub const ONLINE_SECONDS: f64 = 180.0;
/// The most peers a status request may name, and the longest `reach`.
pub const MAX_STATUS_KEYS: usize = 2000;
pub const MAX_REACH: usize = 4096;

static PUBLIC_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9+/]{43}=$").unwrap());

/// A WireGuard public key as it is enrolled: 44 characters of base64.
pub fn valid_public_key(key: &str) -> bool {
    PUBLIC_KEY.is_match(key)
}

/// The usable host addresses of a subnet, in order, as Python's
/// `ipaddress` `hosts()` gives them.
pub fn hosts(subnet: IpNet) -> Box<dyn Iterator<Item = IpAddr>> {
    match subnet {
        IpNet::V4(n) => {
            let first = u32::from(n.network());
            let last = u32::from(n.broadcast());
            let (lo, hi) = if n.prefix_len() >= 31 {
                (first, last)
            } else {
                (first + 1, last - 1)
            };
            Box::new((lo..=hi).map(|a| IpAddr::V4(Ipv4Addr::from(a))))
        }
        IpNet::V6(n) => {
            let first = u128::from(n.network());
            let last = u128::from(n.broadcast());
            let lo = if n.prefix_len() >= 127 {
                first
            } else {
                first + 1
            };
            Box::new((lo..=last).map(|a| IpAddr::V6(Ipv6Addr::from(a))))
        }
    }
}

/// The hub's own address: the subnet's first host.
pub fn hub_address(subnet: IpNet) -> Option<IpAddr> {
    hosts(subnet).next()
}

/// An address with or without its prefix, `100.96.0.2/32` or `100.96.0.2`.
pub fn bare_address(text: &str) -> Option<IpAddr> {
    text.split('/').next()?.trim().parse().ok()
}

/// The lowest gateway address in `subnet` not in `used`, or None when full.
///
/// Lowest first, so addresses stay small and readable in an operator's
/// head, and a released one is reused rather than the range creeping
/// upward forever. An entry of `used` that is not an address is an error:
/// a manager that cannot read its own records must not hand one out twice.
pub fn next_free<S: AsRef<str>>(
    used: &[S],
    subnet: IpNet,
    hub: IpAddr,
) -> Result<Option<IpAddr>, String> {
    let mut taken = HashSet::with_capacity(used.len());
    for u in used {
        let u = u.as_ref();
        taken.insert(bare_address(u).ok_or_else(|| format!("{u:?} is not an address"))?);
    }
    Ok(hosts(subnet).find(|h| *h != hub && !taken.contains(h)))
}

/// What a gateway sends to enrol: its key, beside its claim proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollRequest {
    pub claim_id: String,
    pub secret: String,
    pub public_key: String,
}

/// What a gateway needs to bring its tunnel up. Nothing in it is secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tunnel {
    /// The gateway's tunnel address, `a.b.c.d/32`.
    pub address: String,
    /// `host:port` of the hub.
    pub endpoint: String,
    pub hub_public_key: String,
    pub hub_address: String,
}

/// The tunnel answer for a gateway at `address` on a hub.
pub fn tunnel(address: IpAddr, endpoint: &str, hub_public_key: &str, hub: IpAddr) -> Tunnel {
    let bits = if address.is_ipv4() { 32 } else { 128 };
    Tunnel {
        address: format!("{address}/{bits}"),
        endpoint: endpoint.to_owned(),
        hub_public_key: hub_public_key.to_owned(),
        hub_address: hub.to_string(),
    }
}

/// One peer of a hub: a gateway, or (with `reach`) a person's device that
/// may open connections to those gateway addresses and nothing else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Peer {
    pub public_key: String,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reach: Option<Vec<String>>,
}

/// `peers.json`: everything one hub should hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerSet {
    pub version: String,
    pub peers: Vec<Peer>,
}

/// A short, order-independent fingerprint of a peer set.
///
/// A gateway is (key, address), so a hub with no devices keeps the
/// fingerprint it always had; a device adds what it may reach. The bytes
/// hashed are Python's `json.dumps` of the sorted list, as every manager
/// already running computed them.
pub fn version(peers: &[Peer]) -> String {
    let mut rows: Vec<Value> = peers
        .iter()
        .map(|p| {
            let mut row = vec![json!(p.public_key), json!(p.address)];
            if let Some(reach) = &p.reach {
                row.push(json!(reach));
            }
            Value::Array(row)
        })
        .collect();
    rows.sort_by(compare);
    let text = pyjson::dumps(&Value::Array(rows), Separators::Default);
    hex::encode(Sha256::digest(text.as_bytes()))[..16].to_owned()
}

/// Python's ordering of lists of strings and lists.
fn compare(a: &Value, b: &Value) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (Value::String(x), Value::String(y)) => x.cmp(y),
        (Value::Array(x), Value::Array(y)) => {
            for (i, j) in x.iter().zip(y) {
                let o = compare(i, j);
                if o != Ordering::Equal {
                    return o;
                }
            }
            x.len().cmp(&y.len())
        }
        (Value::String(_), _) => Ordering::Less,
        _ => Ordering::Greater,
    }
}

/// Whether a manager may hand `address` to a peer: a literal IP inside an
/// allowed range, outside every excluded one, and neither a range's network
/// nor broadcast address nor the hub's own.
pub fn check_reachable(
    host: &str,
    allowed: &[IpNet],
    excluded: &[IpNet],
    own: &[IpAddr],
) -> Result<IpAddr, String> {
    if host.is_empty() {
        return Err("Gateway has no management address".into());
    }
    let address: IpAddr = host
        .parse()
        .map_err(|_| format!("Management address must be a literal IP: {host}"))?;
    if !allowed.iter().any(|n| n.contains(&address)) {
        return Err(format!("{address} is outside the gateway VPN"));
    }
    if excluded.iter().any(|n| n.contains(&address)) {
        return Err(format!("{address} is inside the cluster"));
    }
    let edge = allowed.iter().any(|n| {
        let wide = match n {
            IpNet::V4(v) => v.prefix_len() < 31,
            IpNet::V6(v) => v.prefix_len() < 127,
        };
        n.contains(&address) && wide && (address == n.network() || address == n.broadcast())
    });
    if own.contains(&address) || edge {
        return Err(format!("{address} is not a gateway address"));
    }
    Ok(address)
}

/// The ranges a hub's peers may hold.
#[derive(Clone, Debug, Default)]
pub struct Reach {
    pub allowed: Vec<IpNet>,
    pub excluded: Vec<IpNet>,
    pub own: Vec<IpAddr>,
}

/// A `PUT /wireguard/peers` body made safe to write as `peers.json`.
///
/// Every address must be inside the ranges `reach` allows, so a bad row
/// cannot turn the hub into a way of claiming some other address. A device
/// that names a gateway's key or address is left out rather than refusing
/// the set (the hub gives an allowed IP to whichever peer names it last, and
/// the gateways' set must always apply), and a device reaches gateways only.
/// Returns the set and how many peers were left out.
pub fn peer_set(body: &Value, reach: &Reach) -> Result<(PeerSet, usize), String> {
    let version = match body.get("version") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(b)) => {
            if *b {
                "True".into()
            } else {
                String::new()
            }
        }
        Some(other) => other.to_string(),
    };
    let Some(peers) = body
        .get("peers")
        .and_then(Value::as_array)
        .filter(|_| !version.is_empty())
    else {
        return Err("A version and a peer list are required.".into());
    };
    let mut gateways: Vec<Peer> = Vec::new();
    let mut devices: Vec<Peer> = Vec::new();
    for peer in peers {
        let key = peer.get("publicKey").and_then(Value::as_str).unwrap_or("");
        if !valid_public_key(key) {
            let shown: String = key.chars().take(12).collect();
            return Err(format!("Not a WireGuard public key: {shown}"));
        }
        let host = match peer.get("address") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Null) | None => String::new(),
            Some(other) => other.to_string(),
        };
        let address =
            check_reachable(&host, &reach.allowed, &reach.excluded, &reach.own)?.to_string();
        match peer.get("reach") {
            None | Some(Value::Null) => gateways.push(Peer {
                public_key: key.into(),
                address,
                reach: None,
            }),
            Some(Value::Array(list)) if list.len() <= MAX_REACH => {
                let mut to: Vec<IpAddr> = Vec::new();
                for a in list {
                    let s = a
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| a.to_string());
                    let ip = check_reachable(&s, &reach.allowed, &reach.excluded, &reach.own)?;
                    if !to.contains(&ip) {
                        to.push(ip);
                    }
                }
                to.sort();
                let to = to.iter().map(IpAddr::to_string).collect();
                devices.push(Peer {
                    public_key: key.into(),
                    address,
                    reach: Some(to),
                });
            }
            Some(_) => return Err("reach is a list of gateway addresses.".into()),
        }
    }
    let gateway_addresses: HashSet<String> = gateways.iter().map(|p| p.address.clone()).collect();
    let mut keys: HashSet<String> = gateways.iter().map(|p| p.public_key.clone()).collect();
    let mut addresses = gateway_addresses.clone();
    let mut out = gateways;
    let mut left_out = 0;
    for mut device in devices {
        if keys.contains(&device.public_key) || addresses.contains(&device.address) {
            left_out += 1;
            continue;
        }
        if let Some(r) = device.reach.as_mut() {
            r.retain(|a| gateway_addresses.contains(a));
        }
        keys.insert(device.public_key.clone());
        addresses.insert(device.address.clone());
        out.push(device);
    }
    Ok((
        PeerSet {
            version,
            peers: out,
        },
        left_out,
    ))
}

/// The `[Peer]` sections of a `wg syncconf` file for a peer set.
pub fn peer_config(set: &PeerSet) -> String {
    set.peers
        .iter()
        .map(|p| {
            format!(
                "\n[Peer]\nPublicKey = {}\nAllowedIPs = {}/32\n",
                p.public_key, p.address
            )
        })
        .collect()
}

/// One peer as the hub's interface sees it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerStatus {
    pub endpoint: Option<String>,
    pub latest_handshake: u64,
    pub rx: u64,
    pub tx: u64,
}

/// `status.json`: the peer set the hub applied, and each peer's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HubStatus {
    pub version: String,
    #[serde(default)]
    pub public_key: Option<String>,
    pub peers: BTreeMap<String, PeerStatus>,
}

/// `status.json` from `wg show <iface> dump`: the interface line, then one
/// line per peer (key, psk, endpoint, allowed-ips, latest-handshake, rx,
/// tx, keepalive), tab-separated.
pub fn parse_dump(dump: &str, version: &str, public_key: &str) -> HubStatus {
    let mut peers = BTreeMap::new();
    for line in dump.lines().skip(1).filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 7 {
            continue;
        }
        let number = |s: &str| s.parse::<u64>().unwrap_or(0);
        peers.insert(
            f[0].to_owned(),
            PeerStatus {
                endpoint: (f[2] != "(none)").then(|| f[2].to_owned()),
                latest_handshake: number(f[4]),
                rx: number(f[5]),
                tx: number(f[6]),
            },
        );
    }
    HubStatus {
        version: version.to_owned(),
        public_key: Some(public_key.to_owned()),
        peers,
    }
}

/// A hub's status, narrowed to the peers a caller names. A shared hub holds
/// every organization's gateways, and a page must never be one filter bug
/// away from showing another organization's endpoints and byte counts.
pub fn status_for(status: &HubStatus, keys: &Value) -> Result<HubStatus, String> {
    let refused =
        || format!("A list of up to {MAX_STATUS_KEYS} WireGuard public keys is required.");
    let list = keys
        .as_array()
        .filter(|l| l.len() <= MAX_STATUS_KEYS)
        .ok_or_else(refused)?;
    let mut wanted = HashSet::new();
    for k in list {
        match k.as_str() {
            Some(s) if valid_public_key(s) => {
                wanted.insert(s);
            }
            _ => return Err(refused()),
        }
    }
    Ok(HubStatus {
        version: status.version.clone(),
        public_key: status.public_key.clone(),
        peers: status
            .peers
            .iter()
            .filter(|(k, _)| wanted.contains(k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    })
}

/// Whether a peer whose last handshake was at `handshake` is up at `now`.
pub fn online(handshake: u64, now: f64) -> bool {
    handshake > 0 && now - (handshake as f64) < ONLINE_SECONDS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn allocation_is_lowest_first() {
        let subnet = net("100.96.0.0/29");
        let hub = hub_address(subnet).unwrap();
        assert_eq!(hub.to_string(), "100.96.0.1");
        let none: [&str; 0] = [];
        assert_eq!(
            next_free(&none, subnet, hub).unwrap().unwrap().to_string(),
            "100.96.0.2"
        );
        assert_eq!(
            next_free(&["100.96.0.2/32", "100.96.0.3"], subnet, hub)
                .unwrap()
                .unwrap()
                .to_string(),
            "100.96.0.4"
        );
        assert_eq!(
            next_free(&["100.96.0.3/32"], subnet, hub)
                .unwrap()
                .unwrap()
                .to_string(),
            "100.96.0.2"
        );
        let full: Vec<String> = (2..7).map(|n| format!("100.96.0.{n}")).collect();
        assert_eq!(next_free(&full, subnet, hub).unwrap(), None);
    }

    #[test]
    fn version_ignores_order() {
        let a = vec![
            Peer {
                public_key: "k1".into(),
                address: "100.96.0.2".into(),
                reach: None,
            },
            Peer {
                public_key: "k2".into(),
                address: "100.96.0.3".into(),
                reach: None,
            },
        ];
        let mut b = a.clone();
        b.reverse();
        assert_eq!(version(&a), version(&b));
        assert_ne!(version(&a), version(&a[..1]));
    }

    #[test]
    fn the_reach_guard() {
        let allowed = [net("10.0.0.0/8"), net("100.96.0.0/16")];
        let excluded = [net("10.42.0.0/16"), net("10.43.0.0/16")];
        assert!(check_reachable("10.4.0.9", &allowed, &excluded, &[]).is_ok());
        for bad in [
            "",
            "gateway.local",
            "8.8.8.8",
            "10.42.0.5",
            "10.0.0.0",
            "100.96.255.255",
        ] {
            assert!(
                check_reachable(bad, &allowed, &excluded, &[]).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn dump_to_status() {
        let dump = "priv\tpub\t51820\toff\nK1=\t(none)\t1.2.3.4:5\t100.96.0.2/32\t1700000000\t10\t20\t25\nK2=\t(none)\t(none)\t100.96.0.3/32\t0\t0\t0\toff\n";
        let s = parse_dump(dump, "v1", "HUB=");
        assert_eq!(s.peers["K1="].endpoint.as_deref(), Some("1.2.3.4:5"));
        assert_eq!(s.peers["K2="].endpoint, None);
        assert_eq!(s.peers["K1="].tx, 20);
    }
}
