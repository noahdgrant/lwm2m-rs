//! What the two forms of SenML share (RFC 8428, and LwM2M Core 1.1, section 7.4.5).

use alloc::{borrow::Cow, format, string::String, vec::Vec};

use super::{
    DecodeError, EncodeError, Node,
    value::{Number, Scalar, Value},
};
use crate::{links::AlternatePath, path::Path};

/// The latest version there is (RFC 8428, section 4.1).
const VERSION: i128 = 10;

/// The longest path there is.
const LONGEST_PATH: &str = "/65534/65534/65534/65534";

/// A record to write.
#[derive(Default)]
pub(super) struct Entry<'a> {
    pub(super) base_name: Option<String>,
    pub(super) name: Option<String>,
    pub(super) value: Option<&'a Value>,
    pub(super) time: Option<f64>,
}

/// The records of values at or below `base`. A record is of one resource instance, so a resource
/// that has none has no record.
pub(super) fn entries<'a>(
    base: Path,
    root: Option<&AlternatePath>,
    nodes: &'a [Node],
) -> Result<Vec<Entry<'a>>, EncodeError> {
    let mut values = Vec::with_capacity(nodes.len());
    for node in nodes {
        node.check(&base)?;
        match (&node.value, node.path) {
            // Leaving it out would lose its ID, unless the request has it.
            (Value::Empty, Path::Instance(..)) if node.path != base => {
                return Err(EncodeError::Value(node.path));
            }
            (Value::Empty, _) => {}
            _ => values.push(node),
        }
    }
    // The first record says what the names of all have in common: the base, and the `/` after
    // it unless they are the base itself.
    let same = values.iter().all(|node| node.path == base);
    let mut prefix = name(root, base);
    if !same && !prefix.ends_with('/') {
        prefix.push('/');
    }
    let mut entries = Vec::with_capacity(values.len());
    for node in values {
        if (node.path == base) != same {
            return Err(EncodeError::Path(node.path));
        }
        if node.time.is_some_and(|time| !time.is_finite()) {
            return Err(EncodeError::Time(node.path));
        }
        let full = name(root, node.path);
        let rest = full.get(prefix.len()..).filter(|rest| !rest.is_empty());
        entries.push(Entry {
            base_name: None,
            name: rest.map(String::from),
            value: Some(&node.value),
            time: node.time,
        });
    }
    if let Some(first) = entries.first_mut() {
        first.base_name = Some(prefix);
    }
    Ok(entries)
}

/// The records of paths with no value.
pub(super) fn path_entries(root: Option<&AlternatePath>, paths: &[Path]) -> Vec<Entry<'static>> {
    let entry = |path: &Path| Entry {
        name: Some(name(root, *path)),
        ..Entry::default()
    };
    paths.iter().map(entry).collect()
}

fn name(root: Option<&AlternatePath>, path: Path) -> String {
    match (root, path) {
        (None, path) => format!("{path}"),
        (Some(root), Path::Root) => String::from(root.as_str()),
        (Some(root), path) => format!("{}{path}", root.as_str()),
    }
}

/// A record as it is read. The fields LwM2M does not use are left out.
#[derive(Default)]
pub(super) struct Record<'a> {
    pub(super) base_name: Option<Cow<'a, str>>,
    pub(super) base_time: Option<Number>,
    pub(super) base_value: Option<Number>,
    pub(super) base_version: Option<Number>,
    pub(super) name: Option<Cow<'a, str>>,
    pub(super) time: Option<Number>,
    pub(super) value: Option<Scalar>,
}

/// Sets a field that may be there once.
pub(super) fn set<T>(field: &mut Option<T>, value: T) -> Result<(), DecodeError> {
    match field.replace(value) {
        None => Ok(()),
        Some(_) => Err(DecodeError::Malformed),
    }
}

/// Checks a label that is not known, whose field is to be ignored (RFC 8428, section 4.4).
pub(super) fn check_unknown(label: &str) -> Result<(), DecodeError> {
    if label.ends_with('_') {
        return Err(DecodeError::Unsupported);
    }
    Ok(())
}

/// A record with the base fields applied.
pub(super) struct Resolved {
    pub(super) path: Path,
    pub(super) time: Option<f64>,
    pub(super) value: Option<Scalar>,
}

/// Applies base fields, which hold until a later record has the same (RFC 8428, section 4).
pub(super) struct Resolver<'a> {
    root: Option<&'a AlternatePath>,
    /// Whether a name may be without the alternate path.
    optional_root: bool,
    base_name: Cow<'a, str>,
    base_time: Option<Number>,
    base_value: Option<Number>,
}

impl<'a> Resolver<'a> {
    pub(super) fn new(root: Option<&'a AlternatePath>) -> Self {
        Self {
            root,
            optional_root: false,
            base_name: Cow::Borrowed(""),
            base_time: None,
            base_value: None,
        }
    }

    /// Also takes names without the alternate path. These cannot be mistaken, as it has no
    /// segment that is a number.
    pub(super) fn with_optional_root(mut self) -> Self {
        self.optional_root = true;
        self
    }

    pub(super) fn resolve(&mut self, record: Record<'a>) -> Result<Resolved, DecodeError> {
        if let Some(version) = record.base_version {
            let version = version.as_integer().ok_or(DecodeError::Malformed)?;
            if version > VERSION {
                return Err(DecodeError::Unsupported);
            }
        }
        if let Some(base_name) = record.base_name {
            self.base_name = base_name;
        }
        self.base_time = record.base_time.or(self.base_time);
        self.base_value = record.base_value.or(self.base_value);
        // CBOR has numbers that are not finite. SenML in it is equivalent to the one in JSON, which
        // has none (RFC 8428, sections 5 and 6).
        let value = match record.value {
            Some(Scalar::Number(value)) => Some(value),
            _ => None,
        };
        let numbers = [self.base_time, self.base_value, record.time, value];
        if !numbers
            .iter()
            .flatten()
            .all(|number| number.as_f64().is_finite())
        {
            return Err(DecodeError::Malformed);
        }

        let value = match (record.value, self.base_value) {
            (Some(Scalar::Number(value)), Some(base)) => Some(Scalar::Number(
                add(base, value).ok_or(DecodeError::Malformed)?,
            )),
            (value, _) => value,
        };
        let time = match (self.base_time, record.time) {
            (Some(base), Some(time)) => Some(add(base, time).ok_or(DecodeError::Malformed)?),
            (base, time) => base.or(time),
        };
        Ok(Resolved {
            path: self.path(record.name.as_deref().unwrap_or_default())?,
            time: time.map(Number::as_f64),
            value,
        })
    }

    /// The path the base name and `name` make together.
    fn path(&self, name: &str) -> Result<Path, DecodeError> {
        let root = self.root.map_or("", AlternatePath::as_str);
        // Joining them costs time for each record, however short the record is.
        if self.base_name.len().saturating_add(name.len()) > root.len() + LONGEST_PATH.len() {
            return Err(DecodeError::Path);
        }
        let mut full = format!("{}{name}", self.base_name);
        // RFC 8428 has no name start with `/`, and LwM2M has every path do so.
        if !full.is_empty() && !full.starts_with('/') {
            full.insert(0, '/');
        }
        let path = match full.strip_prefix(root) {
            Some(path) => path,
            None if self.optional_root => &full,
            None => return Err(DecodeError::Path),
        };
        if path.is_empty() && !root.is_empty() {
            return Ok(Path::Root);
        }
        path.parse().map_err(|_| DecodeError::Path)
    }
}

/// The sum, unless it is too large for a float.
fn add(a: Number, b: Number) -> Option<Number> {
    if let (Number::Integer(a), Number::Integer(b)) = (a, b) {
        return a.checked_add(b).map(Number::Integer);
    }
    let sum = a.as_f64() + b.as_f64();
    sum.is_finite().then_some(Number::Float(sum))
}
