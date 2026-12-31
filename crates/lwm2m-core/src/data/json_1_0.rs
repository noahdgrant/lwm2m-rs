//! The JSON of LwM2M 1.0, which is from an early draft of SenML (LwM2M 1.0.2, section 6.4.4).

use alloc::{borrow::Cow, format, string::String, vec::Vec};
use core::fmt;

use base64::Engine as _;
use serde_core::{
    Serialize, Serializer,
    de::{DeserializeSeed, Deserializer, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor},
    ser::SerializeMap,
};

use super::{
    DecodeError, EncodeError,
    json::fail,
    senml::{Entry, Record, set},
    text::BASE64,
    value::{Scalar, Value, parse_object_link},
};

/// Writes values, whose floats must be finite. The resource array has one or more, so none are no
/// payload at all, as the answer to a Read may have it (LwM2M 1.0.2, sections 6.4.4 and 8.2.5).
pub(super) fn write(mut entries: Vec<Entry>) -> Result<Vec<u8>, EncodeError> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let base_name = entries.first_mut().and_then(|entry| entry.base_name.take());
    // It only fails for keys that are not strings, and there are none.
    serde_json::to_vec(&Root { base_name, entries }).map_err(|_| EncodeError::Format)
}

struct Root<'a> {
    base_name: Option<String>,
    entries: Vec<Entry<'a>>,
}

impl Serialize for Root<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if let Some(name) = &self.base_name {
            map.serialize_entry("bn", name)?;
        }
        let entries: Vec<_> = self.entries.iter().map(Element).collect();
        map.serialize_entry("e", &entries)?;
        map.end()
    }
}

/// An entry of the resource array.
struct Element<'a>(&'a Entry<'a>);

impl Serialize for Element<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if let Some(name) = &self.0.name {
            map.serialize_entry("n", name)?;
        }
        match self.0.value {
            None | Some(Value::Empty) => {}
            Some(Value::String(text) | Value::CoreLink(text)) => map.serialize_entry("sv", text)?,
            Some(Value::Integer(integer) | Value::Time(integer)) => {
                map.serialize_entry("v", integer)?;
            }
            Some(Value::Unsigned(integer)) => map.serialize_entry("v", integer)?,
            Some(Value::Float(float)) => map.serialize_entry("v", float)?,
            Some(Value::Boolean(boolean)) => map.serialize_entry("bv", boolean)?,
            Some(Value::Opaque(bytes)) => map.serialize_entry("sv", &BASE64.encode(bytes))?,
            Some(Value::ObjectLink(object, instance)) => {
                map.serialize_entry("ov", &format!("{object}:{instance}"))?;
            }
        }
        if let Some(time) = &self.0.time {
            map.serialize_entry("t", time)?;
        }
        map.end()
    }
}

/// Gives `sink` each entry as it is read, the first with the base name and the base time.
///
/// These may come after the entries, as they do in an example of the specification. So the payload
/// is read twice, and no more than one entry is in memory at once.
pub(super) fn read(
    payload: &[u8],
    sink: impl FnMut(Record<'static>) -> Result<(), DecodeError>,
) -> Result<(), DecodeError> {
    let mut deserializer = serde_json::Deserializer::from_slice(payload);
    let base = (&mut deserializer).deserialize_map(Base);
    let base = base.and_then(|base| deserializer.end().map(|()| base));
    let base = base.map_err(|_| DecodeError::Malformed)?;

    // serde_json's errors cannot carry ours.
    let mut error = None;
    let entries = Entries {
        base,
        sink,
        error: &mut error,
    };
    let result = serde_json::Deserializer::from_slice(payload).deserialize_map(entries);
    match (error, result) {
        (Some(error), _) => Err(error),
        (None, Err(_)) => Err(DecodeError::Malformed),
        (None, Ok(())) => Ok(()),
    }
}

/// Sets a field that may be there once.
fn once<T, E: serde_core::de::Error>(field: &mut Option<T>, value: T) -> Result<(), E> {
    set(field, value).map_err(|_| E::custom("a field that is there twice"))
}

/// Reads the base fields, and checks that there is one resource array.
struct Base;

impl<'de> Visitor<'de> for Base {
    type Value = Record<'static>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an object with a resource array")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut base = Record::default();
        let mut entries = None;
        while let Some(label) = map.next_key::<String>()? {
            match label.as_str() {
                "bn" => once(&mut base.base_name, Cow::Owned(map.next_value()?))?,
                "bt" => once(&mut base.base_time, map.next_value()?)?,
                "e" => once(&mut entries, map.next_value::<IgnoredAny>()?)?,
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        entries.ok_or_else(|| A::Error::custom("no resource array"))?;
        Ok(base)
    }
}

/// Reads the resource array, first as a field and then as the array.
struct Entries<'a, F> {
    base: Record<'static>,
    sink: F,
    error: &'a mut Option<DecodeError>,
}

impl<'de, F: FnMut(Record<'static>) -> Result<(), DecodeError>> Visitor<'de> for Entries<'_, F> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a resource array")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut entries = Some(self);
        while let Some(label) = map.next_key::<String>()? {
            match entries.take_if(|_| label == "e") {
                Some(entries) => map.next_value_seed(entries)?,
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut entries: A) -> Result<(), A::Error> {
        while let Some(mut entry) = entries.next_element_seed(ElementSeed)? {
            entry.base_name = self.base.base_name.take();
            entry.base_time = self.base.base_time.take();
            (self.sink)(entry).map_err(|error| fail(self.error, error))?;
        }
        Ok(())
    }
}

impl<'de, F: FnMut(Record<'static>) -> Result<(), DecodeError>> DeserializeSeed<'de>
    for Entries<'_, F>
{
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

struct ElementSeed;

impl<'de> DeserializeSeed<'de> for ElementSeed {
    type Value = Record<'static>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ElementSeed {
    type Value = Record<'static>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an entry of a resource array")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entry = Record::default();
        while let Some(label) = map.next_key::<String>()? {
            match label.as_str() {
                "n" => once(&mut entry.name, Cow::Owned(map.next_value()?))?,
                "t" => once(&mut entry.time, map.next_value()?)?,
                "v" => once(&mut entry.value, Scalar::Number(map.next_value()?))?,
                "bv" => once(&mut entry.value, Scalar::Boolean(map.next_value()?))?,
                "sv" => once(&mut entry.value, Scalar::Text(map.next_value()?))?,
                "ov" => {
                    let link = parse_object_link(&map.next_value::<String>()?);
                    let (object, instance) =
                        link.ok_or_else(|| A::Error::custom("not an object link"))?;
                    once(&mut entry.value, Scalar::ObjectLink(object, instance))?;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(entry)
    }
}
