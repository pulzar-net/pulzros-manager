//! JSON text exactly as Python's `json.dumps` writes it.
//!
//! Some bytes are signed or hashed: a sign-in token is the base64 of
//! `json.dumps(payload, separators=(',', ':'), sort_keys=True)`, and a hub's
//! peer-set version is the sha256 of `json.dumps(...)` with the default
//! separators. A gateway, and every manager already running, computed those
//! bytes in Python, so this writes the same ones: keys sorted, everything
//! outside printable ASCII escaped as `\uXXXX`, and floats as Python's
//! `repr` spells them (`1e+16`, `1e-05`, `100.0`).

use serde_json::Value;

/// Which separators: `(',', ':')` or Python's default `(', ', ': ')`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Separators {
    Compact,
    Default,
}

/// JSON as Python's `json.loads` reads it, which takes what serde_json does
/// not: `NaN`, `Infinity` and `-Infinity`, numbers past f64 (`1e309`), and
/// `\uD800` escapes that pair with nothing. Each such value becomes null (a
/// lone surrogate U+FFFD), so one odd value costs that value and never the
/// document; the reading that follows drops or keeps it as it would any null.
pub fn loads(text: &[u8]) -> Option<Value> {
    let text = String::from_utf8_lossy(text);
    serde_json::from_str(&text)
        .ok()
        .or_else(|| serde_json::from_str(&tolerated(&text)).ok())
}

/// `text` with what Python accepts and serde_json refuses rewritten.
fn tolerated(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'"' {
            let mut end = string_end(b, i);
            while !text.is_char_boundary(end) {
                end += 1;
            }
            out.push_str(&surrogates_paired(&text[i..end]));
            i = end;
        } else if text[i..].starts_with("NaN") {
            out.push_str("null");
            i += 3;
        } else if text[i..].starts_with("Infinity") {
            out.push_str("null");
            i += 8;
        } else if text[i..].starts_with("-Infinity") {
            out.push_str("null");
            i += 9;
        } else if c == b'-' || c.is_ascii_digit() {
            let mut j = i + 1;
            while j < b.len() && matches!(b[j], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                j += 1;
            }
            let number = &text[i..j];
            if number.parse::<f64>().is_ok_and(f64::is_infinite) {
                out.push_str("null");
            } else {
                out.push_str(number);
            }
            i = j;
        } else {
            let n = text[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&text[i..i + n]);
            i += n;
        }
    }
    out
}

/// Where the string starting at `b[start]` (a quote) ends, past its closing
/// quote; the end of the text if it never closes.
fn string_end(b: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    b.len()
}

/// A JSON string's text with every `\uD800`-`\uDFFF` escape that is not one
/// half of a pair replaced by `\uFFFD`.
fn surrogates_paired(s: &str) -> String {
    let b = s.as_bytes();
    let unit = |at: usize| -> Option<u16> {
        if b.get(at) != Some(&b'\\') || b.get(at + 1) != Some(&b'u') {
            return None;
        }
        u16::from_str_radix(s.get(at + 2..at + 6)?, 16).ok()
    };
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            if let Some(u) = unit(i) {
                let high = (0xD800..0xDC00).contains(&u);
                let low = (0xDC00..0xE000).contains(&u);
                if high && unit(i + 6).is_some_and(|v| (0xDC00..0xE000).contains(&v)) {
                    out.push_str(&s[i..i + 12]);
                    i += 12;
                } else if high || low {
                    out.push_str("\\uFFFD");
                    i += 6;
                } else {
                    out.push_str(&s[i..i + 6]);
                    i += 6;
                }
            } else {
                // The backslash and whatever it escapes, which may be any character.
                let end = i + 1 + s[i + 1..].chars().next().map_or(0, char::len_utf8);
                out.push_str(&s[i..end]);
                i = end;
            }
        } else {
            let n = s[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&s[i..i + n]);
            i += n;
        }
    }
    out
}

/// `json.dumps(value, sort_keys=True, separators=...)`.
pub fn dumps(value: &Value, separators: Separators) -> String {
    let mut out = String::new();
    write(&mut out, value, separators);
    out
}

fn write(out: &mut String, value: &Value, separators: Separators) {
    let (item, key) = match separators {
        Separators::Compact => (",", ":"),
        Separators::Default => (", ", ": "),
    };
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                out.push_str(&float_repr(n.as_f64().unwrap_or(f64::NAN)));
            }
        }
        Value::String(s) => string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(item);
                }
                write(out, v, separators);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // Sorted here whatever order the map keeps: serde_json's
            // preserve_order feature may be on in a crate that links this.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push_str(item);
                }
                string(out, k);
                out.push_str(key);
                write(out, &map[k.as_str()], separators);
            }
            out.push('}');
        }
    }
}

fn string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

/// A float as Python's `repr` writes it.
pub fn float_repr(x: f64) -> String {
    if x.is_nan() {
        return "NaN".into();
    }
    if x.is_infinite() {
        return if x > 0.0 {
            "Infinity".into()
        } else {
            "-Infinity".into()
        };
    }
    if x == 0.0 {
        return if x.is_sign_negative() {
            "-0.0".into()
        } else {
            "0.0".into()
        };
    }
    // Rust's `{:e}` is the shortest form that reads back as the same float,
    // as Python's repr is: "1.5e16", "1e-5". Only the layout differs.
    let sci = format!("{:e}", x.abs());
    let (mantissa, exponent) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let sign = if x < 0.0 { "-" } else { "" };
    if (-4..16).contains(&exponent) {
        let point = exponent + 1;
        let text = if point <= 0 {
            format!("0.{}{}", "0".repeat((-point) as usize), digits)
        } else if point as usize >= digits.len() {
            format!("{}{}.0", digits, "0".repeat(point as usize - digits.len()))
        } else {
            format!(
                "{}.{}",
                &digits[..point as usize],
                &digits[point as usize..]
            )
        };
        format!("{sign}{text}")
    } else {
        let mantissa = if digits.len() > 1 {
            format!("{}.{}", &digits[..1], &digits[1..])
        } else {
            digits
        };
        let esign = if exponent < 0 { '-' } else { '+' };
        format!("{sign}{mantissa}e{esign}{:02}", exponent.abs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn loads_what_python_reads() {
        let v = loads(br#"{"a": NaN, "b": Infinity, "c": -Infinity, "d": 1e309, "e": -1e400, "f": 1.5, "g": [NaN, 2]}"#)
            .unwrap();
        assert_eq!(
            v,
            json!({"a": null, "b": null, "c": null, "d": null, "e": null, "f": 1.5, "g": [null, 2]})
        );
        // In a string, the same words are only text.
        assert_eq!(
            loads(br#"{"s": "NaN Infinity 1e309"}"#).unwrap(),
            json!({"s": "NaN Infinity 1e309"})
        );
        let lone =
            loads(br#"{"name": "a\ud800b", "pair": "\ud83d\ude00", "low": "\udc00"}"#).unwrap();
        assert_eq!(
            lone,
            json!({"name": "a\u{fffd}b", "pair": "\u{1f600}", "low": "\u{fffd}"})
        );
        assert_eq!(loads(b"{not json"), None);
        // Never a panic, whatever follows a backslash.
        assert_eq!(loads("[\"\\é\", NaN]".as_bytes()), None);
        assert_eq!(loads("\"\\".as_bytes()), None);
        assert_eq!(loads(b"[1, 2]").unwrap(), json!([1, 2]));
    }

    #[test]
    fn floats_as_python_writes_them() {
        for (x, want) in [
            (1.0, "1.0"),
            (100.0, "100.0"),
            (0.1, "0.1"),
            (1e16, "1e+16"),
            (1.5e16, "1.5e+16"),
            (1e15, "1000000000000000.0"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (-2.5, "-2.5"),
            (123456.789, "123456.789"),
            (1e-300, "1e-300"),
        ] {
            assert_eq!(float_repr(x), want, "{x}");
        }
    }

    #[test]
    fn compact_and_sorted() {
        let v = json!({"typ": "sso", "exp": 4600, "device": "9483c4fffe18a2b0", "sub": "pat@example.net"});
        assert_eq!(
            dumps(&v, Separators::Compact),
            r#"{"device":"9483c4fffe18a2b0","exp":4600,"sub":"pat@example.net","typ":"sso"}"#
        );
        assert_eq!(
            dumps(
                &json!([["k1", "a"], ["k2", "b", ["c"]]]),
                Separators::Default
            ),
            r#"[["k1", "a"], ["k2", "b", ["c"]]]"#
        );
    }

    #[test]
    fn ascii_only() {
        assert_eq!(
            dumps(&json!("é\u{1F600}\u{7f}\"\n"), Separators::Compact),
            r#""\u00e9\ud83d\ude00\u007f\"\n""#
        );
    }
}
