//! The data types (LwM2M Core 1.1, appendix C).

use alloc::{string::String, vec::Vec};

/// The value of a resource, or of one instance of it.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Value {
    /// Text.
    String(String),
    /// A signed integer.
    Integer(i64),
    /// An unsigned integer.
    Unsigned(u64),
    /// A floating-point number.
    Float(f64),
    /// True or false.
    Boolean(bool),
    /// Bytes with no meaning to LwM2M.
    Opaque(Vec<u8>),
    /// A time, in seconds since the Unix epoch.
    Time(i64),
    /// The object and the instance linked to. Both are 65535 when it links to nothing.
    ObjectLink(u16, u16),
    /// Links to resources, in CoRE Link Format (RFC 6690). A text that is no list of links is not
    /// written in any format.
    ///
    /// A client of this project refuses to have one written that has a link to an object instance
    /// that is not there. It recognises such a link when it is plainly the path, as `</9/9>`, and
    /// not with a host, a query or percent-encoding
    /// ([`linked_instances`](crate::links::linked_instances)).
    CoreLink(String),
    /// Nothing: an object instance that has no resources, or a multiple-instance resource that
    /// has no instances. It is of no type, and never the value of a single resource.
    ///
    /// In a Write that replaces, it leaves the resource with no instances. In one that updates it
    /// changes nothing. It may stand beside values of the same instance or resource, before or
    /// after them, and then says nothing.
    Empty,
}

/// The type of a [`Value`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValueType {
    /// [`Value::String`]
    String,
    /// [`Value::Integer`]
    Integer,
    /// [`Value::Unsigned`]
    Unsigned,
    /// [`Value::Float`]
    Float,
    /// [`Value::Boolean`]
    Boolean,
    /// [`Value::Opaque`]
    Opaque,
    /// [`Value::Time`]
    Time,
    /// [`Value::ObjectLink`]
    ObjectLink,
    /// [`Value::CoreLink`]
    CoreLink,
}

impl Value {
    /// The value's type, unless it is [`Empty`](Self::Empty).
    pub fn value_type(&self) -> Option<ValueType> {
        Some(match self {
            Self::String(_) => ValueType::String,
            Self::Integer(_) => ValueType::Integer,
            Self::Unsigned(_) => ValueType::Unsigned,
            Self::Float(_) => ValueType::Float,
            Self::Boolean(_) => ValueType::Boolean,
            Self::Opaque(_) => ValueType::Opaque,
            Self::Time(_) => ValueType::Time,
            Self::ObjectLink(..) => ValueType::ObjectLink,
            Self::CoreLink(_) => ValueType::CoreLink,
            Self::Empty => return None,
        })
    }
}

impl From<String> for Value {
    /// [`Value::String`]
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<&str> for Value {
    /// [`Value::String`]
    fn from(value: &str) -> Self {
        Self::String(value.into())
    }
}

impl From<i32> for Value {
    /// [`Value::Integer`]
    fn from(value: i32) -> Self {
        Self::Integer(value.into())
    }
}

impl From<u32> for Value {
    /// [`Value::Integer`], which holds every `u32`.
    fn from(value: u32) -> Self {
        Self::Integer(value.into())
    }
}

impl From<f32> for Value {
    /// [`Value::Float`], of exactly the same number: `0.1f32` is 0.10000000149011612.
    fn from(value: f32) -> Self {
        Self::Float(value.into())
    }
}

impl From<i64> for Value {
    /// [`Value::Integer`]
    fn from(value: i64) -> Self {
        Self::Integer(value)
    }
}

impl From<u64> for Value {
    /// [`Value::Unsigned`]
    fn from(value: u64) -> Self {
        Self::Unsigned(value)
    }
}

impl From<f64> for Value {
    /// [`Value::Float`]
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}

impl From<bool> for Value {
    /// [`Value::Boolean`]
    fn from(value: bool) -> Self {
        Self::Boolean(value)
    }
}

impl From<Vec<u8>> for Value {
    /// [`Value::Opaque`]
    fn from(value: Vec<u8>) -> Self {
        Self::Opaque(value)
    }
}

/// A number as JSON or CBOR has it. An `i128` holds every `i64` and `u64` exactly.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Number {
    Integer(i128),
    Float(f64),
}

impl Number {
    pub(super) fn as_f64(self) -> f64 {
        match self {
            Self::Integer(integer) => integer as f64,
            Self::Float(float) => float,
        }
    }

    /// The number, if it is whole.
    pub(super) fn as_integer(self) -> Option<i128> {
        match self {
            Self::Integer(integer) => Some(integer),
            Self::Float(float) => {
                let integer = float as i128;
                // JSON integers too low for an `i64` come as floats, rounded to the lowest.
                let whole = integer as f64 == float && integer != i128::from(i64::MIN);
                whole.then_some(integer)
            }
        }
    }
}

/// A value as JSON or CBOR has it, whose type may be another in LwM2M.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Scalar {
    Number(Number),
    Text(String),
    Boolean(bool),
    Bytes(Vec<u8>),
    ObjectLink(u16, u16),
}

impl Scalar {
    /// The value as the type `expected`, or as the type nearest to the format's own.
    pub(super) fn into_value(self, expected: Option<ValueType>) -> Option<Value> {
        use ValueType as Type;
        Some(match (self, expected) {
            (Self::Number(Number::Float(float)), None) => Value::Float(float),
            (Self::Number(number), None) => {
                let integer = number.as_integer()?;
                match i64::try_from(integer) {
                    Ok(integer) => Value::Integer(integer),
                    Err(_) => Value::Unsigned(integer.try_into().ok()?),
                }
            }
            (Self::Number(number), Some(Type::Float)) => Value::Float(number.as_f64()),
            (Self::Number(number), Some(Type::Integer)) => {
                Value::Integer(number.as_integer()?.try_into().ok()?)
            }
            (Self::Number(number), Some(Type::Unsigned)) => {
                Value::Unsigned(number.as_integer()?.try_into().ok()?)
            }
            (Self::Number(number), Some(Type::Time)) => {
                Value::Time(number.as_integer()?.try_into().ok()?)
            }
            (Self::Text(text), None | Some(Type::String)) => Value::String(text),
            (Self::Text(text), Some(Type::CoreLink)) => Value::CoreLink(text),
            // Leshan has object links as strings, not as the `vlo` of the specification.
            (Self::Text(text), Some(Type::ObjectLink)) => {
                let (object, instance) = parse_object_link(&text)?;
                Value::ObjectLink(object, instance)
            }
            // What the specification has for SenML CBOR, though its example has a number.
            (Self::Text(text), Some(Type::Time)) => Value::Time(parse_date_time(&text)?),
            (Self::Boolean(boolean), None | Some(Type::Boolean)) => Value::Boolean(boolean),
            (Self::Bytes(bytes), None | Some(Type::Opaque)) => Value::Opaque(bytes),
            (Self::ObjectLink(object, instance), None | Some(Type::ObjectLink)) => {
                Value::ObjectLink(object, instance)
            }
            _ => return None,
        })
    }
}

/// Reads two IDs with a colon between, such as `3:0`.
pub(super) fn parse_object_link(text: &str) -> Option<(u16, u16)> {
    // How an example of the specification has the link to nothing (table 7.4.5.-4).
    if text == "FFFF:FFFF" {
        return Some((u16::MAX, u16::MAX));
    }
    let (object, instance) = text.split_once(':')?;
    Some((digits(object)?, digits(instance)?))
}

/// Reads an unsigned number of digits only.
fn digits<T: core::str::FromStr>(text: &str) -> Option<T> {
    text.bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| text.parse().ok())
        .flatten()
}

/// Reads a date and time such as `2013-05-02T10:40:15Z` as seconds since the Unix epoch
/// (RFC 3339, which RFC 8949, section 3.4.1 takes). A fraction of a second is dropped.
fn parse_date_time(text: &str) -> Option<i64> {
    let (date, time) = text.split_once(['T', 't'])?;
    let [year, month, day] = fields(date, '-', [4, 2, 2])?;
    let (time, offset) = match time.strip_suffix(['Z', 'z']) {
        Some(time) => (time, 0),
        None => {
            let (time, offset) = time.split_at_checked(time.rfind(['+', '-'])?)?;
            let sign = if offset.starts_with('-') { -1 } else { 1 };
            let [hours, minutes] = fields(offset.get(1..)?, ':', [2, 2])?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            (time, sign * (hours * 3600 + minutes * 60))
        }
    };
    let time = match time.split_once('.') {
        Some((time, fraction)) => {
            let valid = !fraction.is_empty() && fraction.bytes().all(|byte| byte.is_ascii_digit());
            valid.then_some(time)?
        }
        None => time,
    };
    let [hour, minute, second] = fields(time, ':', [2, 2, 2])?;

    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        1..=12 => 31,
        _ => return None,
    };
    if !(1..=days_in_month).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Years are counted from March, so that the day a leap year adds is the last.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let leap_days = year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400);
    let days = year * 365 + leap_days + (month * 153 + 2) / 5 + day - 1;
    /// The days from 0000-03-01 to 1970-01-01.
    const EPOCH: i64 = 719_468;
    Some((days - EPOCH) * 86400 + hour * 3600 + minute * 60 + second - offset)
}

/// Reads exactly `N` numbers with a separator between, of as many digits as `widths` says.
fn fields<const N: usize>(text: &str, separator: char, widths: [usize; N]) -> Option<[i64; N]> {
    let mut parts = text.split(separator);
    let mut numbers = [0; N];
    for (number, width) in numbers.iter_mut().zip(widths) {
        let part = parts.next().filter(|part| part.len() == width)?;
        *number = digits(part)?;
    }
    parts.next().is_none().then_some(numbers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_read_as_seconds_since_the_epoch() {
        for (text, seconds) in [
            ("1970-01-01T00:00:00Z", 0),
            // The examples of RFC 8949, appendix A, and of LwM2M Core 1.1, appendix C.
            ("2013-03-21T20:04:00Z", 1_363_896_240),
            ("2016-10-11T11:50:13Z", 1_476_186_613),
            // Those of RFC 3339, section 5.8.
            ("1985-04-12T23:20:50.52Z", 482_196_050),
            ("1996-12-19T16:39:57-08:00", 851_042_397),
            ("1990-12-31T23:59:60Z", 662_688_000),
            ("1937-01-01T12:00:27+00:20", -1_041_337_173),
            ("2000-02-29T00:00:00z", 951_782_400),
            ("0000-01-01T00:00:00Z", -62_167_219_200),
        ] {
            assert_eq!(parse_date_time(text), Some(seconds), "{text}");
        }
    }

    #[test]
    fn what_is_not_a_date_and_time_is_refused() {
        for text in [
            "",
            "T",
            "2013-03-21",
            "2013-03-21T20:04:00",
            "2013-03-21T20:04Z",
            "2013-13-21T20:04:00Z",
            "2013-02-29T20:04:00Z",
            "2013-00-21T20:04:00Z",
            "2013-03-21T24:04:00Z",
            "2013-03-21T20:04:00.Z",
            "2013-03-21T20:04:00+0100",
            "2013-03-21T20:04:00+99:00",
            "+013-03-21T20:04:00Z",
            "2013-03-21T20:04:00\u{e9}Z",
        ] {
            assert_eq!(parse_date_time(text), None, "{text:?}");
        }
    }

    #[test]
    fn object_links_are_two_ids() {
        assert_eq!(parse_object_link("10:03"), Some((10, 3)));
        assert_eq!(parse_object_link("65535:65535"), Some((65535, 65535)));
        assert_eq!(parse_object_link("FFFF:FFFF"), Some((65535, 65535)));
        for text in ["", ":", "3", "3:", "3:0:0", "+3:0", "65536:0", "a:0"] {
            assert_eq!(parse_object_link(text), None, "{text:?}");
        }
    }
}
