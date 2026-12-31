//! CBOR (RFC 8949): one value, or SenML (RFC 8428, section 6).

use alloc::{borrow::Cow, format, string::String, vec::Vec};

use super::{
    DecodeError,
    senml::{Entry, Record, check_unknown, set},
    value::{Number, Scalar, Value, parse_object_link},
};

// The major types (RFC 8949, section 3.1).
const UNSIGNED: u8 = 0;
const NEGATIVE: u8 = 1;
const BYTES: u8 = 2;
const TEXT: u8 = 3;
const ARRAY: u8 = 4;
const MAP: u8 = 5;
const TAG: u8 = 6;
const SIMPLE: u8 = 7;

// Tags (RFC 8949, section 3.4).
const EPOCH_TIME: u64 = 1;
const BIGNUM: u64 = 2;
const NEGATIVE_BIGNUM: u64 = 3;
const DECIMAL_FRACTION: u64 = 4;

/// Writes a payload of one value, if there is one.
pub(super) fn encode(value: &Value) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match value {
        Value::Empty => return None,
        Value::Time(_) => head(&mut out, TAG, EPOCH_TIME),
        _ => {}
    }
    put_value(&mut out, value);
    Some(out)
}

/// Writes a SenML pack.
pub(super) fn write(entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::new();
    head(&mut out, ARRAY, entries.len() as u64);
    for entry in entries {
        let fields = [
            entry.base_name.is_some(),
            entry.name.is_some(),
            entry.value.is_some(),
            entry.time.is_some(),
        ];
        let count = fields.into_iter().filter(|present| *present).count();
        head(&mut out, MAP, count as u64);
        if let Some(name) = &entry.base_name {
            put_integer(&mut out, -2);
            put_text(&mut out, name);
        }
        if let Some(name) = &entry.name {
            put_integer(&mut out, 0);
            put_text(&mut out, name);
        }
        if let Some(value) = entry.value {
            match value {
                Value::Integer(_) | Value::Unsigned(_) | Value::Float(_) | Value::Time(_) => {
                    put_integer(&mut out, 2);
                }
                Value::String(_) | Value::CoreLink(_) => put_integer(&mut out, 3),
                Value::Boolean(_) => put_integer(&mut out, 4),
                Value::Opaque(_) => put_integer(&mut out, 8),
                // LwM2M's own field has no number (LwM2M Core 1.1, section 7.4.6).
                Value::ObjectLink(..) => put_text(&mut out, "vlo"),
                Value::Empty => {}
            }
            put_value(&mut out, value);
        }
        if let Some(time) = entry.time {
            put_integer(&mut out, 6);
            let whole = Number::Float(time).as_integer();
            match whole.and_then(|whole| i64::try_from(whole).ok()) {
                Some(whole) => put_integer(&mut out, whole),
                None => put_float(&mut out, time),
            }
        }
    }
    out
}

/// Writes the start of an item, with its argument in as few bytes as it fits.
fn head(out: &mut Vec<u8>, major: u8, argument: u64) {
    let major = major << 5;
    if let Ok(argument) = u8::try_from(argument) {
        if argument < 24 {
            out.push(major | argument);
        } else {
            out.extend([major | 24, argument]);
        }
    } else if let Ok(argument) = u16::try_from(argument) {
        out.push(major | 25);
        out.extend(argument.to_be_bytes());
    } else if let Ok(argument) = u32::try_from(argument) {
        out.push(major | 26);
        out.extend(argument.to_be_bytes());
    } else {
        out.push(major | 27);
        out.extend(argument.to_be_bytes());
    }
}

fn put_integer(out: &mut Vec<u8>, integer: i64) {
    match u64::try_from(integer) {
        Ok(integer) => head(out, UNSIGNED, integer),
        // The argument is -1 - n, which is what inverting the bits gives.
        Err(_) => head(out, NEGATIVE, !integer as u64),
    }
}

fn put_text(out: &mut Vec<u8>, text: &str) {
    head(out, TEXT, text.len() as u64);
    out.extend(text.as_bytes());
}

fn put_float(out: &mut Vec<u8>, float: f64) {
    let short = float as f32;
    if f64::from(short) == float {
        out.push(SIMPLE << 5 | 26);
        out.extend(short.to_be_bytes());
    } else {
        out.push(SIMPLE << 5 | 27);
        out.extend(float.to_be_bytes());
    }
}

fn put_value(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::String(text) | Value::CoreLink(text) => put_text(out, text),
        Value::Integer(integer) | Value::Time(integer) => put_integer(out, *integer),
        Value::Unsigned(integer) => head(out, UNSIGNED, *integer),
        Value::Float(float) => put_float(out, *float),
        Value::Boolean(boolean) => out.push(SIMPLE << 5 | 20 | u8::from(*boolean)),
        Value::Opaque(bytes) => {
            head(out, BYTES, bytes.len() as u64);
            out.extend(bytes);
        }
        Value::ObjectLink(object, instance) => put_text(out, &format!("{object}:{instance}")),
        Value::Empty => {}
    }
}

/// Reads a payload of one value.
pub(super) fn decode(payload: &[u8]) -> Result<Scalar, DecodeError> {
    let mut reader = Reader(payload);
    let value = reader.scalar()?;
    reader.end()?;
    Ok(value)
}

/// Reads a SenML pack, and gives `sink` each record as it is read.
pub(super) fn read<'a>(
    payload: &'a [u8],
    mut sink: impl FnMut(Record<'a>) -> Result<(), DecodeError>,
) -> Result<(), DecodeError> {
    let mut reader = Reader(payload);
    let mut records = reader.open(ARRAY)?;
    while records.next(&mut reader)? {
        sink(reader.record()?)?;
    }
    reader.end()
}

/// What is left to read.
struct Reader<'a>(&'a [u8]);

/// The start of an item. The argument is missing when the length is indefinite.
struct Head {
    major: u8,
    info: u8,
    argument: Option<u64>,
}

/// How many items of an array or a map are left, if it says.
struct Items(Option<u64>);

impl Items {
    /// Whether there is another. Reads the end of a list of indefinite length.
    fn next(&mut self, reader: &mut Reader) -> Result<bool, DecodeError> {
        match &mut self.0 {
            Some(0) => Ok(false),
            Some(left) => {
                *left -= 1;
                Ok(true)
            }
            None => match reader.0.split_first().ok_or(DecodeError::Malformed)? {
                (0xff, rest) => {
                    reader.0 = rest;
                    Ok(false)
                }
                _ => Ok(true),
            },
        }
    }
}

impl<'a> Reader<'a> {
    fn end(&self) -> Result<(), DecodeError> {
        self.0
            .is_empty()
            .then_some(())
            .ok_or(DecodeError::Malformed)
    }

    fn take(&mut self, length: u64) -> Result<&'a [u8], DecodeError> {
        let (taken, rest) = usize::try_from(length)
            .ok()
            .and_then(|length| self.0.split_at_checked(length))
            .ok_or(DecodeError::Malformed)?;
        self.0 = rest;
        Ok(taken)
    }

    fn head(&mut self) -> Result<Head, DecodeError> {
        let (&first, rest) = self.0.split_first().ok_or(DecodeError::Malformed)?;
        self.0 = rest;
        let (major, info) = (first >> 5, first & 0x1f);
        let argument = match info {
            0..=23 => Some(u64::from(info)),
            24..=27 => {
                let bytes = self.take(1 << (info - 24))?;
                let shift = |sum: u64, byte: &u8| sum << 8 | u64::from(*byte);
                Some(bytes.iter().fold(0, shift))
            }
            31 => None,
            _ => return Err(DecodeError::Malformed),
        };
        Ok(Head {
            major,
            info,
            argument,
        })
    }

    /// Reads the start of an array or a map.
    fn open(&mut self, major: u8) -> Result<Items, DecodeError> {
        let head = self.head()?;
        if head.major != major {
            return Err(DecodeError::Malformed);
        }
        Ok(Items(head.argument))
    }

    fn integer(&mut self) -> Result<i128, DecodeError> {
        let head = self.head()?;
        match (head.major, head.argument) {
            (UNSIGNED, Some(argument)) => Ok(i128::from(argument)),
            (NEGATIVE, Some(argument)) => Ok(-1 - i128::from(argument)),
            _ => Err(DecodeError::Malformed),
        }
    }

    fn text(&mut self) -> Result<&'a str, DecodeError> {
        let head = self.head()?;
        match (head.major, head.argument) {
            (TEXT, Some(length)) => self.text_of(length),
            _ => Err(DecodeError::Malformed),
        }
    }

    fn text_of(&mut self, length: u64) -> Result<&'a str, DecodeError> {
        core::str::from_utf8(self.take(length)?).map_err(|_| DecodeError::Malformed)
    }

    fn number(&mut self) -> Result<Number, DecodeError> {
        match self.scalar()? {
            Scalar::Number(number) => Ok(number),
            _ => Err(DecodeError::Malformed),
        }
    }

    /// Reads a value that is not an array or a map. Tags that do not make another kind of value
    /// of it, such as those for times, are passed over.
    fn scalar(&mut self) -> Result<Scalar, DecodeError> {
        loop {
            let head = self.head()?;
            let argument = head.argument.ok_or(DecodeError::Malformed)?;
            return Ok(match head.major {
                TAG if argument == DECIMAL_FRACTION => Scalar::Number(self.decimal_fraction()?),
                TAG if matches!(argument, BIGNUM | NEGATIVE_BIGNUM) => {
                    return Err(DecodeError::Malformed);
                }
                TAG => continue,
                UNSIGNED => Scalar::Number(Number::Integer(i128::from(argument))),
                NEGATIVE => Scalar::Number(Number::Integer(-1 - i128::from(argument))),
                BYTES => Scalar::Bytes(self.take(argument)?.to_vec()),
                TEXT => Scalar::Text(String::from(self.text_of(argument)?)),
                SIMPLE => match head.info {
                    20 => Scalar::Boolean(false),
                    21 => Scalar::Boolean(true),
                    25 => Scalar::Number(Number::Float(half(argument as u16))),
                    26 => Scalar::Number(Number::Float(f32::from_bits(argument as u32).into())),
                    27 => Scalar::Number(Number::Float(f64::from_bits(argument))),
                    _ => return Err(DecodeError::Malformed),
                },
                _ => return Err(DecodeError::Malformed),
            });
        }
    }

    /// Reads an exponent of 10 and a mantissa (RFC 8949, section 3.4.4). Leshan has times so.
    fn decimal_fraction(&mut self) -> Result<Number, DecodeError> {
        let mut items = self.open(ARRAY)?;
        if !items.next(self)? {
            return Err(DecodeError::Malformed);
        }
        let exponent = self.integer()?;
        if !items.next(self)? {
            return Err(DecodeError::Malformed);
        }
        let mantissa = self.mantissa()?;
        if items.next(self)? {
            return Err(DecodeError::Malformed);
        }
        if exponent == 0 {
            return Ok(Number::Integer(mantissa));
        }
        // Reading it as text rounds it right.
        let float = format!("{mantissa}e{exponent}").parse::<f64>().ok();
        let float = float.filter(|float| float.is_finite());
        float.map(Number::Float).ok_or(DecodeError::Malformed)
    }

    /// Reads an integer, or a bignum, which is one in bytes (RFC 8949, section 3.4.3).
    fn mantissa(&mut self) -> Result<i128, DecodeError> {
        let start = self.0;
        let head = self.head()?;
        let is_negative = match (head.major, head.argument) {
            (TAG, Some(BIGNUM)) => false,
            (TAG, Some(NEGATIVE_BIGNUM)) => true,
            _ => {
                self.0 = start;
                return self.integer();
            }
        };
        let head = self.head()?;
        let bytes = match (head.major, head.argument) {
            (BYTES, Some(length)) => self.take(length)?,
            _ => return Err(DecodeError::Malformed),
        };
        let number = bytes.iter().try_fold(0_i128, |number, byte| {
            number.checked_mul(256)?.checked_add(i128::from(*byte))
        });
        let number = number.ok_or(DecodeError::Malformed)?;
        Ok(if is_negative { -1 - number } else { number })
    }

    fn record(&mut self) -> Result<Record<'a>, DecodeError> {
        let mut record = Record::default();
        let mut fields = self.open(MAP)?;
        while fields.next(self)? {
            let head = self.head()?;
            let label = match (head.major, head.argument) {
                (UNSIGNED, Some(argument)) => i128::from(argument),
                (NEGATIVE, Some(argument)) => -1 - i128::from(argument),
                (TEXT, Some(length)) => {
                    match self.text_of(length)? {
                        "vlo" => {
                            let (object, instance) =
                                parse_object_link(self.text()?).ok_or(DecodeError::Malformed)?;
                            set(&mut record.value, Scalar::ObjectLink(object, instance))?;
                        }
                        unknown => {
                            check_unknown(unknown)?;
                            self.skip()?;
                        }
                    }
                    continue;
                }
                _ => return Err(DecodeError::Malformed),
            };
            match label {
                -5 => set(&mut record.base_value, self.number()?)?,
                -3 => set(&mut record.base_time, self.number()?)?,
                -2 => set(&mut record.base_name, Cow::Borrowed(self.text()?))?,
                -1 => set(&mut record.base_version, self.number()?)?,
                0 => set(&mut record.name, Cow::Borrowed(self.text()?))?,
                6 => set(&mut record.time, self.number()?)?,
                2 | 3 | 4 | 8 => {
                    let value = self.scalar()?;
                    let right = matches!(
                        (label, &value),
                        // A time may be text (LwM2M Core 1.1, appendix C).
                        (2, Scalar::Number(_) | Scalar::Text(_))
                            | (3, Scalar::Text(_))
                            | (4, Scalar::Boolean(_))
                            | (8, Scalar::Bytes(_))
                    );
                    if !right {
                        return Err(DecodeError::Malformed);
                    }
                    set(&mut record.value, value)?;
                }
                _ => self.skip()?,
            }
        }
        Ok(record)
    }

    /// Passes over an item, and what is in it, however deep. It takes less memory than the item.
    fn skip(&mut self) -> Result<(), DecodeError> {
        // How many items are still to pass before the innermost list of indefinite length can end.
        // Those of the lists that say their length are all in it.
        let mut left = 1;
        // How many items go together in that list, and 0 outside of any.
        let mut together = 0;
        let mut around = Around::default();
        loop {
            while left == 0 {
                if together == 0 {
                    return Ok(());
                }
                if Items(None).next(self)? {
                    left = together;
                } else {
                    (left, together) = around.pop();
                }
            }
            left -= 1;
            let head = self.head()?;
            let pair = if head.major == MAP { 2 } else { 1 };
            match (head.major, head.argument) {
                (UNSIGNED | NEGATIVE | SIMPLE, Some(_)) => {}
                (BYTES | TEXT, Some(length)) => {
                    self.take(length)?;
                }
                (TAG, Some(_)) => left += 1,
                (ARRAY | MAP, Some(length)) => {
                    let items = length
                        .checked_mul(pair)
                        .and_then(|new| new.checked_add(left));
                    // Each has at least one byte.
                    let items = items.filter(|items| *items <= self.0.len() as u64);
                    left = items.ok_or(DecodeError::Malformed)?;
                }
                (BYTES | TEXT | ARRAY | MAP, None) => {
                    around.push(left, together);
                    (left, together) = (0, pair);
                }
                _ => return Err(DecodeError::Malformed),
            }
        }
    }
}

/// What is left to pass around each list of indefinite length that is open, and how many items go
/// together there.
///
/// A list can take one byte, so each is in as few bytes as it fits: 7 bits in each, the lowest first,
/// with the top bit on the first.
#[derive(Default)]
struct Around(Vec<u8>);

impl Around {
    fn push(&mut self, left: u64, together: u64) {
        let mut rest = left << 2 | together;
        self.0.push(rest as u8 | 0x80);
        while rest > 0x7f {
            rest >>= 7;
            self.0.push(rest as u8 & 0x7f);
        }
    }

    fn pop(&mut self) -> (u64, u64) {
        let mut all = 0;
        while let Some(byte) = self.0.pop() {
            all = all << 7 | u64::from(byte & 0x7f);
            if byte & 0x80 != 0 {
                break;
            }
        }
        (all >> 2, all & 3)
    }
}

/// A half-precision float (RFC 8949, appendix D).
fn half(bits: u16) -> f64 {
    let exponent = i32::from(bits >> 10 & 0x1f);
    let mantissa = f64::from(bits & 0x3ff);
    let power = |exponent: i32| f64::from_bits(((exponent + 1023) as u64) << 52);
    let float = match exponent {
        0 => mantissa * power(-24),
        31 if mantissa == 0.0 => f64::INFINITY,
        31 => f64::NAN,
        _ => (mantissa + 1024.0) * power(exponent - 25),
    };
    if bits >> 15 == 0 { float } else { -float }
}
