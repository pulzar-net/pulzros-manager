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
