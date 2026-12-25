//! Plain text (LwM2M Core 1.1, section 7.4.1 and appendix C).

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use base64::{
    Engine as _, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};

use super::value::{Value, ValueType, parse_object_link};

/// Written with padding, read with or without.
pub(super) const BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Writes a value, if text can hold it.
pub(super) fn encode(value: &Value) -> Option<Vec<u8>> {
    let text = match value {
        Value::String(text) | Value::CoreLink(text) => text.clone(),
        Value::Integer(integer) | Value::Time(integer) => integer.to_string(),
        Value::Unsigned(integer) => integer.to_string(),
        // Printed without an exponent, as the specification's example is.
        Value::Float(float) if float.is_finite() => float.to_string(),
        Value::Float(_) | Value::Empty => return None,
        Value::Boolean(boolean) => u8::from(*boolean).to_string(),
        Value::Opaque(bytes) => BASE64.encode(bytes),
        Value::ObjectLink(object, instance) => format!("{object}:{instance}"),
    };
    Some(text.into_bytes())
}

/// Reads a value of the type, or takes the bytes as they are when it is not known.
pub(super) fn decode(payload: &[u8], expected: Option<ValueType>) -> Option<Value> {
    let Some(expected) = expected else {
        return Some(Value::Opaque(payload.to_vec()));
    };
    let text = core::str::from_utf8(payload).ok()?;
    Some(match expected {
        ValueType::String => Value::String(String::from(text)),
        ValueType::CoreLink => Value::CoreLink(String::from(text)),
        ValueType::Integer => Value::Integer(text.parse().ok()?),
        ValueType::Time => Value::Time(text.parse().ok()?),
        ValueType::Unsigned => Value::Unsigned(text.parse().ok()?),
        ValueType::Float => {
            // Rust also reads `inf` and `nan`, and rounds what is too large to infinity.
            Value::Float(text.parse().ok().filter(|float: &f64| float.is_finite())?)
        }
        ValueType::Boolean => Value::Boolean(match text {
            "0" => false,
            "1" => true,
            _ => return None,
        }),
        ValueType::Opaque => Value::Opaque(BASE64.decode(text).ok()?),
        ValueType::ObjectLink => {
            let (object, instance) = parse_object_link(text)?;
            Value::ObjectLink(object, instance)
        }
    })
}
