//! A gateway's report, read the way a manager can trust it.
//!
//! Everything here takes what a gateway sent and returns only what is well
//! formed: each value checked against what PulzrOS sends (spec/schemas/
//! facts.yaml), clipped, or dropped. A bad value costs that value, never the
//! report: a gateway that sends one odd reading is still reporting, and a
//! manager that refused the whole report would lose every other fact in it.
//!
//! Nothing here decides anything about trust except [`derive_backhaul`],
//! which is the one conclusion a manager draws rather than takes. A gateway
//! may state facts about itself; it never states who owns it, what it is
//! called, or where a person is sent to reach it, and nothing in a report
//! can say any of those.

use std::collections::{BTreeSet, HashSet};
use std::net::Ipv4Addr;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value, json};
use unicode_general_category::get_general_category;

use crate::values;

macro_rules! pattern {
    ($vis:vis $name:ident, $re:expr) => {
        $vis static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($re).expect("pattern"));
    };
}

// ── the report as a whole ───────────────────────────────────────────────────

/// Facts kept as they come, after a type check: a word, a flag, a port.
pub const WORDS: &[&str] = &[
    "board",
    "serial",
    "osVersion",
    "modemModel",
    "tunnelState",
    "tunnelVia",
    "wifiUplink",
    "concentrator",
    "region",
];
/// The longest `sshHostKey` kept. A longer one is null, not clipped: a
/// clipped key is a wrong key. Room for RSA at 16384 bits.
pub const MAX_HOST_KEY: usize = 4096;

pub const FLAGS: &[&str] = &["modemPresent", "wiredUsable", "sshCa"];
pub const PORTS: &[&str] = &["consolePort", "sshPort", "tunnelConsolePort"];

pub const MODEM_KINDS: &[&str] = &["qmi", "mbim", "at", "hilink", "tether"];
/// A USB Ethernet modem: no SIM the gateway can read, so none is waited for.
pub const SIMLESS_MODEM_KINDS: &[&str] = &["hilink", "tether"];
pub const MAX_CSR: usize = 4096;

pattern!(ICCID, r"^[0-9]{18,22}$");
pattern!(SETUP_AP_KEY, r"^[A-Za-z0-9]{8,63}$");
pattern!(FINGERPRINT, r"^[0-9a-f]{64}$");
pattern!(CSR, r"^[A-Za-z0-9+/=]+$");

/// Every fact this module knows, each checked; unknown keys dropped.
///
/// A key is in the answer only if it was in the report, so a manager can
/// tell "not said" (older firmware) from "said, and empty". A value that is
/// present but unusable comes back as null.
pub fn clean(facts: &Value) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(f) = facts.as_object() else {
        return out;
    };
    for key in WORDS {
        put(&mut out, f, key, |v| {
            json!(v.as_str().filter(|s| !s.is_empty()).map(|s| clip(s, 256)))
        });
    }
    put(&mut out, f, "sshHostKey", |v| {
        json!(
            v.as_str()
                .filter(|s| !s.is_empty() && s.chars().count() <= MAX_HOST_KEY)
        )
    });
    for key in FLAGS {
        put(&mut out, f, key, |v| json!(v.as_bool()));
    }
    for key in PORTS {
        put(&mut out, f, key, |v| json!(port(v)));
    }
    put(&mut out, f, "consoleScheme", |v| {
        json!(values::one_of(v, &["http", "https"]))
    });
    put(&mut out, f, "modemKind", |v| json!(modem_kind(v)));
    put(&mut out, f, "simIccid", |v| json!(iccid(v)));
    put(&mut out, f, "activeUplink", |v| json!(values::uplink(v)));
    // `in (1, True)`: 1, 1.0 and true.
    put(&mut out, f, "apply", |v| {
        json!(*v == Value::Bool(true) || v.as_f64() == Some(1.0))
    });
    put(
        &mut out,
        f,
        "wifi",
        |v| json!({"ssid": values::line(field(v, "ssid"), 32)}),
    );
    put(&mut out, f, "system", system);
    put(&mut out, f, "simSlots", sim_slots);
    put(&mut out, f, "speedtest", speedtest_latest);
    put(&mut out, f, "rakPower", rak_power);
    put(&mut out, f, "reboots", reboots);
    put(&mut out, f, "power", power);
    put(&mut out, f, "stats", stats);
    put(&mut out, f, "addons", addons);
    put(&mut out, f, "thread", thread);
    put(&mut out, f, "radios", radios);
    put(&mut out, f, "lock", lock);
    put(&mut out, f, "listening", |v| json!(values::services(v)));
    put(&mut out, f, "wiredRouters", wired_routers);
    put(&mut out, f, "setupAp", setup_ap);
    put(&mut out, f, "consoleCertificate", console_certificate);
    put(&mut out, f, "consoleCsr", |v| {
        json!(
            v.as_str()
                .filter(|s| s.chars().count() <= MAX_CSR && CSR.is_match(s))
        )
    });
    out
}

/// How the gateway reaches the internet, decided by the manager.
///
/// The gateway reports what it sees (a modem, a usable wired path, which
/// uplink the tunnel is on); this turns that into the one word a manager
/// acts on. Not taken from the gateway as a finished answer: backhaul is what
/// a person reads to decide whether an operation costs data, and a gateway
/// that named its own could make a metered link look free.
///
/// Ethernet is sticky. `wiredUsable` is a live reading, so a wired site whose
/// switch reboots reports false for a minute; flipping to cellular then would
/// make every wired-with-SIM-backup site flap. Once wired, only a person moves
/// it off. Wi-Fi is sticky the same way and outranks a SIM, because a site
/// that joined somebody's Wi-Fi did it to stop paying for data. Cellular is
/// concluded only for a gateway with a modem that has never had a wired path.
/// `mesh` is set by a person and kept.
pub fn derive_backhaul(facts: &Map<String, Value>, current: Option<&str>) -> Option<String> {
    let is_true = |key: &str| facts.get(key) == Some(&Value::Bool(true));
    if current == Some("ethernet") || is_true("wiredUsable") {
        return Some("ethernet".to_owned());
    }
    if current == Some("mesh") {
        return Some("mesh".to_owned());
    }
    if facts.get("tunnelVia").and_then(Value::as_str) == Some("wifi") {
        return Some("wifi".to_owned());
    }
    if let Some(c @ ("cellular" | "wifi")) = current {
        return Some(c.to_owned());
    }
    is_true("modemPresent").then(|| "cellular".to_owned())
}

// ── single facts ────────────────────────────────────────────────────────────

pub fn port(value: &Value) -> Option<i64> {
    values::count(value, 1, 65535)
}

pub fn iccid(value: &Value) -> Option<String> {
    matched(value, &ICCID)
}

pub fn modem_kind(value: &Value) -> Option<String> {
    values::one_of(value, MODEM_KINDS)
}

pub const SYSTEM_KEYS: &[&str] = &[
    "parkeze_version",
    "parkeze_build",
    "openwrt",
    "board",
    "uptime",
    "wan_ip",
    "cellular_ip",
    "tunnel_ip",
    "concentrator",
    // on, off, or absent: whether the gateway scans for beacons.
    "bluetooth",
    // The image's feature words: what it was built to be. A router is an
    // image without lorawan.
    "features",
    // Its Wi-Fi radios' bands, 2g,5g,6g.
    "wifi_bands",
    // What its add-ons can do for a codec, comma separated.
    "capabilities",
];
pub const FEATURE_WORDS: &[&str] = &[
    "lorawan",
    "gnss",
    "bluetooth",
    "cellular",
    "wifi",
    "lan",
    "dns",
    "failover",
    "speedtest",
    "apply",
    "modbus",
    "zigbee",
    "zwave",
    "matter",
    "thread",
    "lock",
];

/// pulzr-gateway-facts: the allowlisted keys, each a string of at most 64.
/// A number is written out; so is a flag, as Python spells it (`True`).
pub fn system(value: &Value) -> Value {
    let mut out = Map::new();
    let Some(m) = value.as_object() else {
        return Value::Object(out);
    };
    for key in SYSTEM_KEYS {
        let text = match m.get(*key) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Bool(true)) => "True".to_owned(),
            Some(Value::Bool(false)) => "False".to_owned(),
            Some(v) => match values::integer(v) {
                Some(n) => n.to_string(),
                None => continue,
            },
            None => continue,
        };
        if !text.is_empty() {
            out.insert((*key).to_owned(), Value::String(clip(&text, 64)));
        }
    }
    Value::Object(out)
}

/// The feature words a gateway's image was built with, or None when it did
/// not say or said it in a form that cannot be read. Comma separated; the
/// first builds sent them with their spaces stripped ("cellularwifilan"),
/// which would read as one unknown word, so any unknown word makes the whole
/// list unreadable rather than quietly smaller.
pub fn features(system: &Value) -> Option<Vec<String>> {
    let text = system.get("features")?.as_str()?;
    // Python's `\s`: Unicode white space and the four separators \x1c-\x1f.
    let words: Vec<String> = text
        .split(|c: char| c == ',' || c.is_whitespace() || ('\x1c'..='\x1f').contains(&c))
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect();
    (!words.is_empty() && words.iter().all(|w| FEATURE_WORDS.contains(&w.as_str())))
        .then_some(words)
}

/// A modem's SIM holders, or null for a modem with one or none: a choice of
/// slot is offered only where there is one.
pub fn sim_slots(value: &Value) -> Value {
    let Some(items) = value.as_array().filter(|a| (2..=4).contains(&a.len())) else {
        return Value::Null;
    };
    let mut out = Vec::new();
    for s in items {
        let Some(slot) = values::count(field(s, "slot"), 1, 9) else {
            return Value::Null;
        };
        out.push(json!({
            "slot": slot,
            "present": is_true(field(s, "present")),
            "iccid": iccid(field(s, "iccid")),
            "active": is_true(field(s, "active")),
        }));
    }
    Value::Array(out)
}

pub fn wired_routers(value: &Value) -> Value {
    let mut out = Vec::new();
    for r in value.as_array().into_iter().flatten().take(8) {
        if !r.is_object() {
            continue;
        }
        let mac = field(r, "mac")
            .as_str()
            .map(str::to_lowercase)
            .filter(|m| values::MAC.is_match(m));
        let address = values::ipv4(field(r, "address"));
        if mac.is_some() || address.is_some() {
            out.push(json!({
                "iface": values::uplink(field(r, "iface")),
                "address": address,
                "mac": mac,
            }));
        }
    }
    Value::Array(out)
}

/// The setup access point's network and passphrase; false when the gateway
/// cannot raise one; null when it could not be read this time, which must
/// not drop a passphrase already held.
pub fn setup_ap(value: &Value) -> Value {
    if *value == Value::Bool(false) {
        return Value::Bool(false);
    }
    let ssid = field(value, "ssid")
        .as_str()
        .filter(|s| (1..=32).contains(&s.chars().count()));
    let key = matched(field(value, "key"), &SETUP_AP_KEY);
    match (ssid, key) {
        (Some(ssid), Some(key)) => json!({"ssid": ssid, "key": key}),
        _ => Value::Null,
    }
}

/// The fingerprint of the certificate the console serves, or null for its
/// own self-signed one.
pub fn console_certificate(value: &Value) -> Value {
    match field(value, "fingerprint")
        .as_str()
        .map(str::to_lowercase)
        .filter(|f| FINGERPRINT.is_match(f))
    {
        Some(fingerprint) => json!({"fingerprint": fingerprint}),
        None => Value::Null,
    }
}

// ── speed tests ─────────────────────────────────────────────────────────────

pub const SPEEDTEST_KEEP: usize = 120;
const UPLINK_KINDS: &[&str] = &["ethernet", "wifi", "cellular", "usb-cellular"];

pattern!(AT, r"^\d\d:\d\d$");

/// Letters, digits, spaces and `,.()&/+_-`, clipped.
fn speed_text(value: &Value, limit: usize) -> Option<String> {
    let kept: String = value
        .as_str()?
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || " ,.()&/+_-".contains(*c))
        .take(limit)
        .collect();
    nonempty(kept)
}

/// One test, or null for something that is not one.
pub fn speedtest_result(r: &Value) -> Value {
    let test = field(r, "test");
    if !matches!(test.as_str(), Some("direct" | "tunnel")) {
        return Value::Null;
    }
    // 0 is no time either.
    let Some(at) = values::count(field(r, "at"), 1, 1 << 40) else {
        return Value::Null;
    };
    json!({
        "at": at,
        "test": test,
        "iface": values::uplink(field(r, "iface")),
        "kind": values::one_of(field(r, "kind"), UPLINK_KINDS),
        "metered": is_true(field(r, "metered")),
        "device": matched(field(r, "device"), &values::DEVICE),
        "via": values::one_of(field(r, "via"), &["wired", "wifi"]),
        "server": speed_text(field(r, "server"), 80),
        "secure": is_true(field(r, "secure")),
        "downloadMbps": num(field(r, "downloadMbps"), 100000.0),
        "uploadMbps": num(field(r, "uploadMbps"), 100000.0),
        "pingMs": num(field(r, "pingMs"), 60000.0),
        "jitterMs": num(field(r, "jitterMs"), 60000.0),
        "error": speed_text(field(r, "error"), 120),
    })
}

/// The report's `speedtest`: the last test of each kind on each uplink.
pub fn speedtest_latest(value: &Value) -> Value {
    match value.as_array() {
        Some(items) => results(items.iter().take(16)),
        None => Value::Null,
    }
}

fn results<'a>(items: impl Iterator<Item = &'a Value>) -> Value {
    Value::Array(
        items
            .map(speedtest_result)
            .filter(|c| !c.is_null())
            .collect(),
    )
}

fn estimates(value: &Value) -> Value {
    let Some(items) = value.as_array() else {
        return Value::Null;
    };
    let mut out = Vec::new();
    for e in items.iter().take(4) {
        let Some(iface) = values::uplink(field(e, "iface")) else {
            continue;
        };
        out.push(json!({
            "iface": iface,
            "seconds": int_in(field(e, "seconds"), 0, 60),
            "estimateMB": int_in(field(e, "estimateMB"), 0, 100000),
            "from": values::one_of(field(e, "from"), &["last test", "assumed"]),
        }));
    }
    Value::Array(out)
}

/// The `speedtest` operation's answer: the schedule, whether one is running,
/// and the history.
pub fn speedtest_status(value: &Value) -> Value {
    let Some(history) = field(value, "history").as_array() else {
        return Value::Null;
    };
    let sched = field(value, "schedule");
    let running = field(value, "running");
    let keep = history.len().saturating_sub(SPEEDTEST_KEEP);
    json!({
        "schedule": {
            "every": values::one_of(field(sched, "every"), &["off", "daily", "weekly"]),
            "at": matched(field(sched, "at"), &AT),
        },
        "running": running.is_object(),
        // The uplink a test of one alone runs on; null for a full run.
        "runningIface": values::uplink(field(running, "iface")),
        // What a test of each metered uplink would cost, from firmware that
        // tests one uplink alone.
        "metered": estimates(field(value, "metered")),
        "history": results(history[keep..].iter()),
    })
}

// ── RAK power board ─────────────────────────────────────────────────────────

pub const POWER_PORT_STATES: &[&str] = &["open", "closed", "absent", "error"];
pub const WATCHDOG_STATES: &[&str] = &["starting", "fed", "failing", "absent"];
pub const BATTERY_STATES: &[&str] = &["starting", "ok", "absent", "unanswered", "error"];

/// A RAK power board's port, watchdog and battery, or null when the gateway
/// sent none.
pub fn rak_power(value: &Value) -> Value {
    if !value.is_object() {
        return Value::Null;
    }
    let mut out = Map::new();
    out.insert(
        "running".to_owned(),
        Value::Bool(is_true(field(value, "running"))),
    );
    out.insert(
        "updatedAgo".to_owned(),
        int_in(field(value, "updatedAgo"), 0, 1 << 31),
    );
    let p = field(value, "port");
    if p.is_object() {
        out.insert(
            "port".to_owned(),
            drop_none(json!({
                "state": values::one_of(field(p, "state"), POWER_PORT_STATES),
                "device": text(field(p, "device"), 32),
                "error": text(field(p, "error"), 120),
            })),
        );
    }
    let wd = field(value, "watchdog");
    if wd.is_object() {
        out.insert(
            "watchdog".to_owned(),
            drop_none(json!({
                "state": values::one_of(field(wd, "state"), WATCHDOG_STATES),
                "fedAgo": int_in(field(wd, "fedAgo"), 0, 1 << 31),
                "failures": int_in(field(wd, "failures"), 0, 1 << 31),
                "error": text(field(wd, "error"), 120),
            })),
        );
    }
    let bat = field(value, "battery");
    if bat.is_object() {
        out.insert(
            "battery".to_owned(),
            drop_none(json!({
                "state": values::one_of(field(bat, "state"), BATTERY_STATES),
                "readAgo": int_in(field(bat, "readAgo"), 0, 1 << 31),
                "voltage": number(field(bat, "voltage")),
                "healthPercent": number(field(bat, "healthPercent")),
                "remainingPercent": number(field(bat, "remainingPercent")),
                "remaining": number(field(bat, "remaining")),
                "fullCharge": number(field(bat, "fullCharge")),
                "error": text(field(bat, "error"), 120),
            })),
        );
    }
    drop_none(Value::Object(out))
}

// ── stats ───────────────────────────────────────────────────────────────────

pub const STAT_GAUGES: &[(&str, f64, f64)] = &[
    ("cpuPercent", 0.0, 100.0),
    ("memoryUsedPercent", 0.0, 100.0),
    ("temperatureC", -60.0, 200.0),
    ("storageUsedPercent", 0.0, 100.0),
    ("bufferDepth", 0.0, 1e9),
];
pub const TRAFFIC_UPLINKS: &[&str] = &["wired", "wifi", "cellular"];

/// The gauges and counters for a manager's metrics, each in range.
pub fn stats(value: &Value) -> Value {
    let mut out = Map::new();
    if !value.is_object() {
        return Value::Object(out);
    }
    for &(key, lo, hi) in STAT_GAUGES {
        if let Some(x) = bounded(field(value, key), lo, hi) {
            out.insert(key.to_owned(), Value::from(x));
        }
    }
    let signal = field(value, "signalDbm");
    if signal.is_object() {
        let dbm = drop_none(json!({
            "wifi": bounded(field(signal, "wifi"), -150.0, 0.0),
            "cellular": bounded(field(signal, "cellular"), -150.0, 0.0),
        }));
        if !is_empty(&dbm) {
            out.insert("signalDbm".to_owned(), dbm);
        }
    }
    let traffic = field(value, "traffic");
    if traffic.is_object() {
        let mut counted = Map::new();
        for uplink in TRAFFIC_UPLINKS {
            let counts = field(traffic, uplink);
            if counts.is_object() {
                let c = drop_none(json!({
                    "rxBytes": bounded(field(counts, "rxBytes"), 0.0, 1e18),
                    "txBytes": bounded(field(counts, "txBytes"), 0.0, 1e18),
                }));
                if !is_empty(&c) {
                    counted.insert((*uplink).to_owned(), c);
                }
            }
        }
        if !counted.is_empty() {
            out.insert("traffic".to_owned(), Value::Object(counted));
        }
    }
    Value::Object(out)
}

// ── add-ons ─────────────────────────────────────────────────────────────────

pub const ADDON_STATES: &[&str] = &[
    "installed",
    "downloading",
    "installing",
    "removing",
    "reverted",
    "failed",
    "pending-restore",
    "unavailable",
];
pattern!(pub ADDON_NAME, r"^[a-z0-9][a-z0-9-]{0,40}$");
pattern!(WORD, r"^[a-z0-9-]{1,24}$");

/// The words in a list, sorted, each once.
fn words(value: &Value, limit: usize) -> Vec<String> {
    let set: BTreeSet<String> = value
        .as_array()
        .into_iter()
        .flatten()
        .take(limit)
        .filter_map(|w| matched(w, &WORD))
        .collect();
    set.into_iter().collect()
}

/// The add-ons wanted, refused and installed, or null when the gateway said
/// it cannot tell.
pub fn addons(value: &Value) -> Value {
    if !value.is_object() {
        return Value::Null;
    }
    let mut items = Map::new();
    if let Some(raw) = field(value, "items").as_object() {
        for (name, item) in raw.iter().take(16) {
            if !ADDON_NAME.is_match(name) || !item.is_object() {
                continue;
            }
            // An int or a string; Python's int test passes a bool too.
            let since = field(item, "since");
            let since = match since {
                Value::String(_) | Value::Bool(_) => since.clone(),
                _ if values::integer(since).is_some() => since.clone(),
                _ => Value::Null,
            };
            items.insert(
                name.clone(),
                json!({
                    "state": values::one_of(field(item, "state"), ADDON_STATES)
                        .unwrap_or_else(|| "unavailable".to_owned()),
                    "version": field(item, "version").as_str(),
                    "builtIn": is_true(field(item, "builtIn")),
                    "health": values::one_of(field(item, "health"), &["ok", "idle", "failing"]),
                    "since": since,
                    "error": field(item, "error").as_str().map(|s| clip(s, 300)),
                }),
            );
        }
    }
    let wanted: Vec<&str> = field(value, "wanted")
        .as_array()
        .into_iter()
        .flatten()
        .take(16)
        .filter_map(Value::as_str)
        .filter(|n| ADDON_NAME.is_match(n))
        .collect();
    let free = field(value, "free");
    let free = match values::integer(free) {
        Some(n) if n >= 0 => free.clone(),
        _ => Value::Null,
    };
    json!({
        "wanted": wanted,
        "deny": words(field(value, "deny"), 16),
        "items": items,
        "free": free,
    })
}

// ── Thread ──────────────────────────────────────────────────────────────────

pub const THREAD_ROLES: &[&str] = &["disabled", "detached", "child", "router", "leader"];
pattern!(HEX16, r"^[0-9a-f]{16}$");
pattern!(RLOC, r"^[0-9a-f]{4}$");

/// pulzr-thread's brief status, its snake_case keys in camelCase.
pub fn thread(value: &Value) -> Value {
    if !value.is_object() {
        return Value::Null;
    }
    let ds = field(value, "dataset");
    let hex16 = |v: &Value| matched(v, &HEX16);
    let count = |v: &Value| {
        if values::integer(v).is_some() {
            v.clone()
        } else {
            Value::Null
        }
    };
    json!({
        "enabled": is_true(field(value, "enabled")),
        "radio": matched(field(value, "radio"), &RADIO_ID),
        "agent": values::one_of(field(value, "agent"), &["running", "stopped"]),
        "role": values::one_of(field(value, "role"), THREAD_ROLES),
        "extAddress": hex16(field(value, "ext_address")),
        "rloc16": matched(field(value, "rloc16"), &RLOC),
        "datasetId": hex16(field(ds, "dataset_id")),
        "extPanId": hex16(field(ds, "ext_pan_id")),
        "channel": count(field(ds, "channel")),
        "routers": count(field(value, "routers")),
        "borderRouters": count(field(value, "border_routers")),
        "children": count(field(value, "children")),
        "rcp": field(value, "rcp").as_str().map(|s| clip(s, 64)),
    })
}

// ── radios, modems and USB devices ──────────────────────────────────────────

pattern!(pub RADIO_ID, r"^(usb|uart|lan)-[a-z0-9._-]{1,96}$");
pattern!(ADAPTER, r"^[a-z0-9][a-z0-9-]{1,62}$");
pattern!(HEX4, r"^[0-9a-f]{4}$");
pattern!(DRIVER, r"^[a-z0-9_-]{1,32}$");
pattern!(SERIAL, r"^[a-z0-9._-]{1,40}$");
pub const BUSES: &[&str] = &["usb", "uart", "lan"];
/// lorawan: a USB concentrator pulzr-probe names (a RAK5146's STM32). It was
/// dropped here, and the console listed the concentrator again beside its
/// LoRaWAN row as a radio it could not name.
pub const PROTOCOLS: &[&str] = &["zigbee", "zwave", "thread", "ble", "lorawan"];
pub const NCPS: &[&str] = &[
    "ezsp",
    "znp",
    "deconz",
    "zwave-serial",
    "spinel",
    "hci",
    "sx130x",
];
pub const RADIO_STATES: &[&str] = &[
    "free",
    "unidentified",
    "in-use",
    "missing",
    "unsupported",
    "failed",
];
pub const PROBES: &[&str] = &["ok", "no-answer", "unavailable", "not-allowed", "error"];
pub const USES: &[&str] = &["modbus"];
pub const MAX_RADIOS: usize = 32;
pub const MODEM_HARDWARE: &[&str] = &["mbim", "vendor", "acm", "mode-switch", "ethernet", "iphone"];
pub const MAX_MODEMS: usize = 8;
pub const MAX_USB: usize = 16;

/// What Python's `str.isprintable` keeps: no control, format, surrogate,
/// private-use or unassigned character, and no separator but the space.
fn is_printable(c: char) -> bool {
    use unicode_general_category::GeneralCategory as G;
    c == ' '
        || !matches!(
            get_general_category(c),
            G::Control
                | G::Format
                | G::Surrogate
                | G::PrivateUse
                | G::Unassigned
                | G::SpaceSeparator
                | G::LineSeparator
                | G::ParagraphSeparator
        )
}

/// Printable text only, trimmed, clipped.
fn printable(value: &Value, limit: usize) -> Option<String> {
    let kept: String = value
        .as_str()?
        .chars()
        .filter(|c| is_printable(*c))
        .collect();
    nonempty(clip(kept.trim_matches(' '), limit))
}

/// The report's `radios`: detected radios, modems and other USB devices, or
/// null when it says nothing usable.
pub fn radios(value: &Value) -> Value {
    let detected = radio_list(value);
    if detected.is_null() {
        return Value::Null;
    }
    let networks: Option<Vec<&Value>> = field(value, "networks").as_array().map(|items| {
        items
            .iter()
            .take(8)
            .filter(|n| field(n, "radio").is_string())
            .collect()
    });
    json!({
        "detected": detected,
        "modems": modems(value),
        "usb": usb_devices(value),
        "networks": networks,
    })
}

/// `radios.detected`, every field a person is shown checked or clipped: a
/// gateway does not get to put arbitrary text in front of an admin.
pub fn radio_list(value: &Value) -> Value {
    let Some(items) = field(value, "detected").as_array() else {
        return Value::Null;
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for r in items.iter().take(MAX_RADIOS) {
        let Some(rid) = matched(field(r, "id"), &RADIO_ID) else {
            continue;
        };
        if seen.contains(&rid) {
            continue;
        }
        let bus = values::one_of(field(r, "bus"), BUSES);
        let state = values::one_of(field(r, "state"), RADIO_STATES);
        let (Some(bus), Some(state)) = (bus, state) else {
            continue;
        };
        seen.insert(rid.clone());
        let usb = field(r, "usb");
        let usb = if usb.is_object() {
            let kept = drop_none(json!({
                "vid": matched(field(usb, "vid"), &HEX4),
                "pid": matched(field(usb, "pid"), &HEX4),
                "manufacturer": printable(field(usb, "manufacturer"), 128),
                "product": printable(field(usb, "product"), 128),
                "serial": printable(field(usb, "serial"), 128),
            }));
            if is_empty(&kept) { Value::Null } else { kept }
        } else {
            Value::Null
        };
        let mut protocols: Vec<&str> = Vec::new();
        let listed = field(r, "protocols").as_array().into_iter().flatten();
        for p in listed.filter_map(Value::as_str) {
            if PROTOCOLS.contains(&p) && !protocols.contains(&p) {
                protocols.push(p);
            }
        }
        out.push(json!({
            "id": rid,
            "bus": bus,
            "state": state,
            "port": printable(field(r, "port"), 64),
            "path": printable(field(r, "path"), 64),
            "adapter": matched(field(r, "adapter"), &ADAPTER),
            "label": printable(field(r, "label"), 120).unwrap_or_else(|| "Radio".to_owned()),
            "protocol": values::one_of(field(r, "protocol"), PROTOCOLS),
            "protocols": protocols,
            "ncp": values::one_of(field(r, "ncp"), NCPS),
            "firmware": printable(field(r, "firmware"), 64),
            "ezsp": int_in(field(r, "ezsp"), 0, 255),
            "chip": printable(field(r, "chip"), 64),
            "address": printable(field(r, "address"), 64),
            "usb": usb,
            "probe": values::one_of(field(r, "probe"), PROBES),
            "use": values::one_of(field(r, "use"), USES),
        }));
    }
    Value::Array(out)
}

/// `radios.modems`, or null from firmware that predates it.
pub fn modems(value: &Value) -> Value {
    let Some(items) = field(value, "modems").as_array() else {
        return Value::Null;
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for m in items.iter().take(MAX_MODEMS) {
        let Some(mid) = matched(field(m, "id"), &RADIO_ID) else {
            continue;
        };
        if seen.contains(&mid) {
            continue;
        }
        let Some(kind) = values::one_of(field(m, "kind"), MODEM_HARDWARE) else {
            continue;
        };
        seen.insert(mid.clone());
        let usb = field(m, "usb");
        out.push(json!({
            "id": mid,
            "kind": kind,
            "label": printable(field(m, "label"), 120).unwrap_or_else(|| "USB modem".to_owned()),
            "port": printable(field(m, "port"), 64),
            "driver": matched(field(m, "driver"), &DRIVER),
            "vid": matched(field(usb, "vid"), &HEX4),
            "pid": matched(field(usb, "pid"), &HEX4),
        }));
    }
    Value::Array(out)
}

/// The networks Python's `ipaddress` calls private (as of 3.13), but for
/// 192.0.0.9 and 192.0.0.10.
const PRIVATE: [(Ipv4Addr, u32); 14] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 0, 170), 31),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
    (Ipv4Addr::new(255, 255, 255, 255), 32),
];

fn is_private(address: Ipv4Addr) -> bool {
    if address == Ipv4Addr::new(192, 0, 0, 9) || address == Ipv4Addr::new(192, 0, 0, 10) {
        return false;
    }
    let bits = u32::from(address);
    PRIVATE.iter().any(|&(net, prefix)| {
        let mask = u32::MAX << (32 - prefix);
        (bits & mask) == u32::from(net)
    })
}

/// A USB network device's next hop: a private IPv4 address, or None.
fn private_router(value: &Value) -> Option<String> {
    let address: Ipv4Addr = value.as_str()?.parse().ok()?;
    (is_private(address) && !address.is_loopback()).then(|| address.to_string())
}

/// A USB id as Python's `str()` of it reads: four hex digits, from a string
/// or from an integer such as 1234.
fn hex4_text(value: &Value) -> Option<String> {
    let text = match value {
        Value::String(s) => s.clone(),
        _ => values::integer(value)?.to_string(),
    };
    HEX4.is_match(&text).then_some(text)
}

/// `radios.usb`, or null from firmware that predates it.
pub fn usb_devices(value: &Value) -> Value {
    let Some(items) = field(value, "usb").as_array() else {
        return Value::Null;
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for m in items.iter().take(MAX_USB) {
        let Some(id) = matched(field(m, "id"), &RADIO_ID) else {
            continue;
        };
        if seen.contains(&id) {
            continue;
        }
        let usb = field(m, "usb");
        let (Some(vid), Some(pid)) = (hex4_text(field(usb, "vid")), hex4_text(field(usb, "pid")))
        else {
            continue;
        };
        seen.insert(id.clone());
        let label =
            printable(field(m, "label"), 120).unwrap_or_else(|| format!("USB device {vid}:{pid}"));
        out.push(json!({
            "id": id,
            "vid": vid,
            "pid": pid,
            "label": label,
            "port": printable(field(m, "port"), 64),
            "serial": matched(field(usb, "serial"), &SERIAL),
            "driver": matched(field(m, "driver"), &DRIVER),
            "router": private_router(field(m, "router")),
        }));
    }
    Value::Array(out)
}

// ── the lock ────────────────────────────────────────────────────────────────

pub const SIM_STATES: &[&str] = &["unpinned", "absent", "ok", "mismatch"];

/// Letters, digits, spaces and `._:@()/+-`, clipped; empty for anything else.
fn lock_label(value: &Value, size: usize) -> String {
    value
        .as_str()
        .map(|s| {
            s.chars()
                .filter(|c| c.is_ascii_alphanumeric() || " ._:@()/+-".contains(*c))
                .take(size)
                .collect()
        })
        .unwrap_or_default()
}

/// pulzr-lock facts: counts of what is locked, the SIM pin, and the last
/// twenty things it kept off. Null from a gateway without the lock.
pub fn lock(value: &Value) -> Value {
    if !value.is_object() {
        return Value::Null;
    }
    let usb = field(value, "usb");
    let sim = field(value, "sim");
    let ethernet = field(value, "ethernet");
    let count = |v: &Value| values::count(v, 0, 999).unwrap_or(0);
    let mut blocked = Vec::new();
    if let Some(items) = field(value, "blocked").as_array() {
        for b in &items[items.len().saturating_sub(20)..] {
            let Some(kind) = values::one_of(field(b, "kind"), &["usb", "ethernet", "sim"]) else {
                continue;
            };
            let at = field(b, "at");
            if !values::integer(at).is_some_and(|n| n > 0) {
                continue;
            }
            blocked.push(json!({
                "at": at,
                "kind": kind,
                "port": lock_label(field(b, "port"), 32),
                "id": lock_label(field(b, "id"), 64),
                "label": nonempty(lock_label(field(b, "label"), 64)),
            }));
        }
    }
    json!({
        "usb": {
            "locked": count(field(usb, "locked")),
            "off": count(field(usb, "off")),
            "allow": count(field(usb, "allow")),
        },
        "ethernet": {"locked": count(field(ethernet, "locked"))},
        "sim": {
            "pinned": is_true(field(sim, "pinned")),
            "state": values::one_of(field(sim, "state"), SIM_STATES)
                .unwrap_or_else(|| "unpinned".to_owned()),
        },
        "blocked": blocked,
    })
}

// ── reboots and power ───────────────────────────────────────────────────────

/// Why it went down (pulzr-reboot): recorded before it did (asked, install,
/// health, recovery; power when the power-fail input fired), or worked out
/// at the next boot (watchdog; unknown when nothing was recorded and the
/// watchdog did not fire). PulzrOS before 0.7.36 filed that last as power.
pub const REBOOT_CAUSES: &[&str] = &[
    "asked", "install", "health", "recovery", "power", "watchdog", "unknown",
];
pub const MAX_REBOOTS: usize = 10;
/// A clock time before this is a gateway whose clock was not set yet.
const SET_CLOCK: i128 = 1_600_000_000;

fn unix(value: &Value) -> Value {
    match values::integer(value) {
        Some(n) if n > SET_CLOCK => value.clone(),
        _ => Value::Null,
    }
}

/// The gateway's reboots, newest first, each boot once and at most ten;
/// null for anything that is not a list.
pub fn reboots(value: &Value) -> Value {
    let Some(items) = value.as_array() else {
        return Value::Null;
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for r in items {
        let Some(boot) = text(field(r, "boot"), 64) else {
            continue;
        };
        let Some(cause) = values::one_of(field(r, "cause"), REBOOT_CAUSES) else {
            continue;
        };
        if !seen.insert(boot.clone()) {
            continue;
        }
        out.push(json!({
            "boot": boot,
            "cause": cause,
            "detail": values::line(field(r, "detail"), 200),
            "by": values::line(field(r, "by"), 80),
            "uptime": int_in(field(r, "uptime"), 0, 1 << 31),
            "at": unix(field(r, "at")),
        }));
        if out.len() == MAX_REBOOTS {
            break;
        }
    }
    Value::Array(out)
}

/// What the gateway runs on (pulzr-power): mains; lost, the input gone and
/// only its stored charge holding it up; battery.
pub const POWER_INPUTS: &[&str] = &["mains", "lost", "battery"];
pub const POWER_OUTCOMES: &[&str] = &["restored", "rebooted"];

/// The battery holding a gateway up, as its board reads it.
pub fn battery(value: &Value) -> Value {
    if !value.is_object() {
        return Value::Null;
    }
    drop_none(json!({
        "state": values::one_of(field(value, "state"), BATTERY_STATES),
        "readAgo": int_in(field(value, "readAgo"), 0, 1 << 31),
        "voltage": number(field(value, "voltage")),
        "remainingPercent": number(field(value, "remainingPercent")),
    }))
}

/// The input power now and the losses before it, newest first; null on a
/// gateway without a power-fail input. A loss it lived through is restored,
/// with how long the input was out; one its charge did not outlast is
/// rebooted, and its boot is the reboot's in `reboots`.
pub fn power(value: &Value) -> Value {
    let Some(input) = values::one_of(field(value, "input"), POWER_INPUTS) else {
        return Value::Null;
    };
    let mut history = Vec::new();
    for e in field(value, "history").as_array().into_iter().flatten() {
        let Some(outcome) = values::one_of(field(e, "outcome"), POWER_OUTCOMES) else {
            continue;
        };
        let Some(boot) = text(field(e, "boot"), 64) else {
            continue;
        };
        let out_seconds = if outcome == "restored" {
            int_in(field(e, "outSeconds"), 0, 1 << 31)
        } else {
            Value::Null
        };
        history.push(json!({
            "at": unix(field(e, "at")),
            "boot": boot,
            "uptime": int_in(field(e, "uptime"), 0, 1 << 31),
            "outcome": outcome,
            "outSeconds": out_seconds,
        }));
        if history.len() == MAX_REBOOTS {
            break;
        }
    }
    let lost_ago = if input == "mains" {
        Value::Null
    } else {
        int_in(field(value, "lostAgo"), 0, 1 << 31)
    };
    json!({
        "input": input,
        "lostAgo": lost_ago,
        "battery": battery(field(value, "battery")),
        "history": history,
    })
}

// ── by name ─────────────────────────────────────────────────────────────────

/// A function of this module by its name, given its arguments as the
/// conformance vectors write them: `{"value": ...}`, or `{"facts": {...},
/// "current": ...}` for `derive_backhaul`. None for a name it does not have.
pub fn by_name(name: &str, args: &Value) -> Option<Value> {
    let v = field(args, "value");
    Some(match name {
        "clean" => Value::Object(clean(v)),
        "derive_backhaul" => {
            let none = Map::new();
            let facts = field(args, "facts").as_object().unwrap_or(&none);
            json!(derive_backhaul(facts, field(args, "current").as_str()))
        }
        "port" => json!(port(v)),
        "iccid" => json!(iccid(v)),
        "modem_kind" => json!(modem_kind(v)),
        "system" => system(v),
        "features" => json!(features(v)),
        "sim_slots" => sim_slots(v),
        "wired_routers" => wired_routers(v),
        "setup_ap" => setup_ap(v),
        "console_certificate" => console_certificate(v),
        "speedtest_result" => speedtest_result(v),
        "speedtest_latest" => speedtest_latest(v),
        "speedtest_status" => speedtest_status(v),
        "rak_power" => rak_power(v),
        "stats" => stats(v),
        "addons" => addons(v),
        "thread" => thread(v),
        "radios" => radios(v),
        "radio_list" => radio_list(v),
        "modems" => modems(v),
        "usb_devices" => usb_devices(v),
        "lock" => lock(v),
        "reboots" => reboots(v),
        "battery" => battery(v),
        "power" => power(v),
        _ => return None,
    })
}

// ── helpers ─────────────────────────────────────────────────────────────────

static NULL: Value = Value::Null;

/// `value.get(key)` of a dict, null for anything else: what Python's
/// `x.get(k) if isinstance(x, dict) else {}` reads.
fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    value.get(key).unwrap_or(&NULL)
}

/// Sets `out[key]` from `facts[key]`, only when the report has the key.
fn put(
    out: &mut Map<String, Value>,
    facts: &Map<String, Value>,
    key: &str,
    read: impl Fn(&Value) -> Value,
) {
    if let Some(v) = facts.get(key) {
        out.insert(key.to_owned(), read(v));
    }
}

fn is_true(value: &Value) -> bool {
    *value == Value::Bool(true)
}

fn is_empty(value: &Value) -> bool {
    value.as_object().is_some_and(Map::is_empty)
}

/// The first `limit` characters (not bytes).
fn clip(s: &str, limit: usize) -> String {
    s.chars().take(limit).collect()
}

fn nonempty(s: String) -> Option<String> {
    (!s.is_empty()).then_some(s)
}

fn matched(value: &Value, re: &Regex) -> Option<String> {
    value.as_str().filter(|s| re.is_match(s)).map(str::to_owned)
}

/// A non-empty string, clipped.
fn text(value: &Value, limit: usize) -> Option<String> {
    value
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| clip(s, limit))
}

/// An integer in `lo..=hi`, as it came; never a bool, never a float.
fn int_in(value: &Value, lo: i128, hi: i128) -> Value {
    match values::integer(value) {
        Some(n) if (lo..=hi).contains(&n) => value.clone(),
        _ => Value::Null,
    }
}

/// Any number, as it came: an integer stays one.
fn number(value: &Value) -> Value {
    if value.is_number() {
        value.clone()
    } else {
        Value::Null
    }
}

/// Any number in `lo..=hi`, as a float. An integer is compared exactly, as
/// Python compares an int with a float; the bounds are whole numbers.
fn bounded(value: &Value, lo: f64, hi: f64) -> Option<f64> {
    if let Some(n) = values::integer(value) {
        return (lo as i128..=hi as i128).contains(&n).then_some(n as f64);
    }
    let x = value.as_f64()?;
    (lo..=hi).contains(&x).then_some(x)
}

/// A reading in `0..=hi`, to two decimals.
fn num(value: &Value, hi: f64) -> Option<f64> {
    bounded(value, 0.0, hi).map(round2)
}

/// Python's `round(x, 2)`: the exact binary value rounded to two decimals,
/// a tie to even. A tie is an odd number of eighths.
fn round2(x: f64) -> f64 {
    let eighths = x * 8.0;
    if eighths.fract() == 0.0 && eighths.rem_euclid(2.0) == 1.0 {
        let lower = (x * 100.0).floor();
        let even = if lower.rem_euclid(2.0) == 0.0 {
            lower
        } else {
            lower + 1.0
        };
        return even / 100.0;
    }
    format!("{x:.2}").parse().unwrap_or(x)
}

/// An object without its null values.
fn drop_none(mut value: Value) -> Value {
    if let Value::Object(m) = &mut value {
        m.retain(|_, v| !v.is_null());
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_decimals_as_python_rounds() {
        for (x, want) in [
            (0.125, 0.12),
            (0.375, 0.38),
            (2.675, 2.67),
            (1.005, 1.0),
            (99999.995, 99999.99),
            (8.125, 8.12),
            (5.0, 5.0),
        ] {
            assert_eq!(round2(x), want, "{x}");
        }
    }

    #[test]
    fn printable_as_python_reads_it() {
        assert_eq!(
            printable(&json!(" A\u{200b}B\u{a0}C\u{2028}D\u{85}E\u{1}F "), 64).as_deref(),
            Some("ABCDEF")
        );
        assert_eq!(printable(&json!("\u{200b} \u{a0}"), 64), None);
    }
}
