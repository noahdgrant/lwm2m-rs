//! SenML JSON (RFC 8428, section 5).

use alloc::{borrow::Cow, format, string::String, vec::Vec};
use core::fmt;

use base64::{
    Engine as _, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use serde_core::{
    Serialize, Serializer,
    de::{
        Deserialize, DeserializeSeed, Deserializer, Error as _, IgnoredAny, MapAccess, SeqAccess,
        Visitor,
    },
    ser::{Error as _, SerializeMap},
};

use super::{
    DecodeError, EncodeError,
    senml::{Entry, Record, check_unknown, set},
    value::{Number, Scalar, Value, parse_object_link},
};

/// Written without padding, read with or without.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

pub(super) fn write(entries: &[Entry]) -> Result<Vec<u8>, EncodeError> {
    // A float that is not finite is all that can fail.
    serde_json::to_vec(entries).map_err(|_| EncodeError::Value)
}

impl Serialize for Entry<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if let Some(name) = &self.base_name {
            map.serialize_entry("bn", name)?;
        }
        if let Some(name) = &self.name {
            map.serialize_entry("n", name)?;
        }
        match self.value {
            None => {}
            Some(Value::String(text) | Value::CoreLink(text)) => map.serialize_entry("vs", text)?,
            Some(Value::Integer(integer) | Value::Time(integer)) => {
                map.serialize_entry("v", integer)?;
            }
            Some(Value::Unsigned(integer)) => map.serialize_entry("v", integer)?,
            // serde_json would write a null.
            Some(Value::Float(float)) if !float.is_finite() => {
                return Err(S::Error::custom("not a finite number"));
            }
            Some(Value::Float(float)) => map.serialize_entry("v", float)?,
            Some(Value::Boolean(boolean)) => map.serialize_entry("vb", boolean)?,
            Some(Value::Opaque(bytes)) => map.serialize_entry("vd", &BASE64.encode(bytes))?,
            Some(Value::ObjectLink(object, instance)) => {
                map.serialize_entry("vlo", &format!("{object}:{instance}"))?;
            }
        }
        if let Some(time) = &self.time {
            map.serialize_entry("t", time)?;
        }
        map.end()
    }
}

/// Gives `sink` each record as it is read, so that what is in memory at once is one.
pub(super) fn read(
    payload: &[u8],
    sink: impl FnMut(Record<'static>) -> Result<(), DecodeError>,
) -> Result<(), DecodeError> {
    // serde_json's errors cannot carry ours.
    let mut error = None;
    let mut deserializer = serde_json::Deserializer::from_slice(payload);
    let pack = Pack {
        sink,
        error: &mut error,
    };
    let result = (&mut deserializer)
        .deserialize_seq(pack)
        .and_then(|()| deserializer.end());
    match (error, result) {
        (Some(error), _) => Err(error),
        (None, Err(_)) => Err(DecodeError::Malformed),
        (None, Ok(())) => Ok(()),
    }
}

struct Pack<'a, F> {
    sink: F,
    error: &'a mut Option<DecodeError>,
}

impl<'de, F: FnMut(Record<'static>) -> Result<(), DecodeError>> Visitor<'de> for Pack<'_, F> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a SenML pack")
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut records: A) -> Result<(), A::Error> {
        while let Some(record) = records.next_element_seed(RecordSeed(self.error))? {
            (self.sink)(record).map_err(|error| fail(self.error, error))?;
        }
        Ok(())
    }
}

/// Keeps our error, and gives one to serde that ends the reading.
fn fail<E: serde_core::de::Error>(slot: &mut Option<DecodeError>, error: DecodeError) -> E {
    *slot = Some(error);
    E::custom("")
}

struct RecordSeed<'a>(&'a mut Option<DecodeError>);

impl<'de> DeserializeSeed<'de> for RecordSeed<'_> {
    type Value = Record<'static>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for RecordSeed<'_> {
    type Value = Record<'static>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a SenML record")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut record = Record::default();
        while let Some(label) = map.next_key::<String>()? {
            let done = match label.as_str() {
                "bn" => set(&mut record.base_name, Cow::Owned(map.next_value()?)),
                "bt" => set(&mut record.base_time, map.next_value()?),
                "bv" => set(&mut record.base_value, map.next_value()?),
                "bver" => set(&mut record.base_version, map.next_value()?),
                "n" => set(&mut record.name, Cow::Owned(map.next_value()?)),
                "t" => set(&mut record.time, map.next_value()?),
                "v" => set(&mut record.value, Scalar::Number(map.next_value()?)),
                "vs" => set(&mut record.value, Scalar::Text(map.next_value()?)),
                "vb" => set(&mut record.value, Scalar::Boolean(map.next_value()?)),
                "vd" => {
                    let bytes = BASE64.decode(map.next_value::<String>()?);
                    let bytes = bytes.map_err(|_| A::Error::custom("not base64"))?;
                    set(&mut record.value, Scalar::Bytes(bytes))
                }
                "vlo" => {
                    let link = parse_object_link(&map.next_value::<String>()?);
                    let (object, instance) =
                        link.ok_or_else(|| A::Error::custom("not an object link"))?;
                    set(&mut record.value, Scalar::ObjectLink(object, instance))
                }
                unknown => {
                    map.next_value::<IgnoredAny>()?;
                    check_unknown(unknown)
                }
            };
            done.map_err(|error| fail(self.0, error))?;
        }
        Ok(record)
    }
}

impl<'de> Deserialize<'de> for Number {
    /// Goes through serde_json's own number, which another crate's choice of its features may
    /// change the shape of.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let number = serde_json::Number::deserialize(deserializer)?;
        let integer = number.as_i64().map(i128::from);
        integer
            .or_else(|| number.as_u64().map(i128::from))
            .map(Self::Integer)
            .or_else(|| number.as_f64().map(Self::Float))
            .ok_or_else(|| D::Error::custom("a number too large"))
    }
}
