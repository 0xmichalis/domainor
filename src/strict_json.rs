use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::input::Result;

const MAX_DEPTH: u8 = 32;

#[derive(Clone, Copy)]
struct Node(u8);

impl<'de> DeserializeSeed<'de> for Node {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Value, D::Error> {
        if self.0 > MAX_DEPTH {
            return Err(de::Error::custom("JSON depth limit"));
        }
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bounded JSON with unique object keys")
    }

    fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> std::result::Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("unsafe JSON number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> std::result::Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> std::result::Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(Node(self.0 + 1))? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> std::result::Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = entries.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON key"));
            }
            values.insert(key, entries.next_value_seed(Node(self.0 + 1))?);
        }
        Ok(Value::Object(values))
    }
}

pub fn parse(bytes: &[u8]) -> Result<Value> {
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let value = Node(0)
        .deserialize(&mut decoder)
        .map_err(|_| "invalid_json")?;
    decoder.end().map_err(|_| "invalid_json")?;
    Ok(value)
}

// The JSON decoder has already checked syntax. Inspect numeric lexemes before
// canonicalization so rounded integers and fractions cannot hide in exponent notation.
pub fn validate_numbers(input: &[u8]) -> Result<()> {
    let mut remaining = input;
    while let Some((&first, tail)) = remaining.split_first() {
        remaining = tail;
        match first {
            b'"' => {
                while let Some((&byte, tail)) = remaining.split_first() {
                    remaining = tail;
                    if byte == b'"' {
                        break;
                    }
                    if byte == b'\\' {
                        remaining = remaining.get(1..).ok_or("invalid_json")?;
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let tail_len = tail
                    .iter()
                    .take_while(|byte| {
                        matches!(byte, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                    })
                    .count();
                let start = input.len() - tail.len() - 1;
                let token = &input[start..start + tail_len + 1];
                validate_number(std::str::from_utf8(token).map_err(|_| "invalid_json")?)?;
                remaining = &tail[tail_len..];
            }
            _ => {}
        }
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
struct Decimal {
    negative: bool,
    significant: String,
    scale: i32,
}

fn decimal(token: &str) -> Result<Decimal> {
    if token.len() > 128 {
        return Err("unsafe_json_number");
    }
    let (significand, exponent) = token.split_once(['e', 'E']).unwrap_or((token, "0"));
    let scale = exponent.parse::<i32>().map_err(|_| "unsafe_json_number")?;
    if !(-400..=400).contains(&scale) {
        return Err("unsafe_json_number");
    }
    let negative = significand.starts_with('-');
    let significand = significand.trim_prefix('-');
    let (integer, fraction) = significand.split_once('.').unwrap_or((significand, ""));
    let digits = [integer, fraction].concat();
    let significant = digits
        .trim_start_matches('0')
        .trim_end_matches('0')
        .to_owned();
    if significant.is_empty() {
        return Ok(Decimal {
            negative: false,
            significant,
            scale: 0,
        });
    }
    let zeroes = digits.len() - digits.trim_end_matches('0').len();
    // Both lengths are bounded by the numeric token limit.
    let scale = scale - fraction.len() as i32 + zeroes as i32;
    Ok(Decimal {
        negative,
        significant,
        scale,
    })
}

fn validate_number(token: &str) -> Result<()> {
    const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
    let input = decimal(token)?;
    let value = token.parse::<f64>().map_err(|_| "unsafe_json_number")?;
    if !value.is_finite()
        || (input.scale >= 0 && value.abs() > MAX_SAFE_INTEGER)
        || decimal(&format!("{value:e}"))? != input
    {
        return Err("unsafe_json_number");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_boundaries() {
        let at_limit = format!("{}0{}", "[".repeat(32), "]".repeat(32));
        let over_limit = format!("[{at_limit}]");
        assert!(parse(at_limit.as_bytes()).is_ok());
        assert!(parse(over_limit.as_bytes()).is_err());
        assert!(parse(br#"{"a":1,"\u0061":2}"#).is_err());
        for valid in [
            b"9007199254740991".as_slice(),
            b"90071992547409910e-1",
            b"0.1",
            b"1.25e-5",
            b"5e-324",
            b"-0.0",
            br#"["escaped \" 9007199254740992"]"#,
        ] {
            assert!(validate_numbers(valid).is_ok());
        }
        for unsafe_number in [
            "9007199254740992",
            "-9007199254740992e0",
            "9.007199254740992e15",
            "0.1234567890123456789",
            "1e-400",
            "1e300",
        ] {
            assert_eq!(
                validate_numbers(unsafe_number.as_bytes()),
                Err("unsafe_json_number")
            );
        }
    }
}
