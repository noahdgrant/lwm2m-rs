//! The notification attributes, which say when a client reports a value (LwM2M Core 1.1,
//! section 5.1.2).
//!
//! A server sets and unsets them with a Write-Attributes, whose query is an [`AttributeChanges`].
//! A client keeps the [`Attributes`] of each path they were set at, and reports a value with
//! those of its own path, and [those above it](Attributes::or) for the rest.

use alloc::{
    format,
    string::{String, ToString},
};
use core::{fmt, str::FromStr};

use coap_lite::{CoapOption, Packet};

use crate::path::Path;

/// The longest a Uri-Query option may be (RFC 7252, section 5.10).
const MAX_QUERY: usize = 255;

pub(crate) const MIN_PERIOD: &str = "pmin";
pub(crate) const MAX_PERIOD: &str = "pmax";
pub(crate) const GREATER_THAN: &str = "gt";
pub(crate) const LESS_THAN: &str = "lt";
pub(crate) const STEP: &str = "st";
pub(crate) const MIN_EVALUATION_PERIOD: &str = "epmin";
pub(crate) const MAX_EVALUATION_PERIOD: &str = "epmax";

/// The attributes set at one path, or those that apply there.
///
/// Attributes set in more than one Write-Attributes may not fit together, such as a `less_than`
/// above `greater_than`. Those are not refused, but do not count when a value is reported.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
#[non_exhaustive]
pub struct Attributes {
    /// The least time between two notifications, in seconds (`pmin`).
    pub min_period: Option<u32>,
    /// The most time between two notifications, in seconds (`pmax`). It does not count when it
    /// is 0, or not greater than `min_period`. For a client of LwM2M 1.0 one that is the same counts.
    pub max_period: Option<u32>,
    /// A high threshold: crossing it, either way, is reported (`gt`).
    pub greater_than: Option<f64>,
    /// A low threshold: crossing it, either way, is reported (`lt`).
    pub less_than: Option<f64>,
    /// The change since the last notification from which on a value is reported (`st`). It is above 0.
    pub step: Option<f64>,
    /// The least time between two looks at whether to report, in seconds (`epmin`), from LwM2M
    /// 1.1 on.
    pub min_evaluation_period: Option<u32>,
    /// The most time between two looks at whether to report, in seconds (`epmax`), from LwM2M
    /// 1.1 on.
    pub max_evaluation_period: Option<u32>,
}

/// What a Write-Attributes does to one attribute.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Change<T> {
    /// It stays as it is: the request does not name it.
    #[default]
    Keep,
    /// It is not set any more at the path of the request.
    Unset,
    /// It has this value from now on.
    Set(T),
}

/// What a Write-Attributes does.
///
/// Start from the default, which changes nothing, and set the fields that change something. They
/// are those of [`Attributes`].
#[derive(Clone, Copy, Debug, Default, PartialEq)]
#[non_exhaustive]
pub struct AttributeChanges {
    /// For [`Attributes::min_period`].
    pub min_period: Change<u32>,
    /// For [`Attributes::max_period`].
    pub max_period: Change<u32>,
    /// For [`Attributes::greater_than`].
    pub greater_than: Change<f64>,
    /// For [`Attributes::less_than`].
    pub less_than: Change<f64>,
    /// For [`Attributes::step`].
    pub step: Change<f64>,
    /// For [`Attributes::min_evaluation_period`].
    pub min_evaluation_period: Change<u32>,
    /// For [`Attributes::max_evaluation_period`].
    pub max_evaluation_period: Change<u32>,
}

/// A Write-Attributes cannot be as it is. A client answers with 4.00 (LwM2M Transport 1.1,
/// section 6.4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttributeError {
    /// The query names something that is not a notification attribute.
    Unknown,
    /// The attribute with this name is there more than once.
    Repeated(&'static str),
    /// The value of the attribute with this name is not a number it can have.
    Invalid(&'static str),
    /// `lt` + 2 `st` is not less than `gt`, or `epmin` is not less than `epmax`.
    Inconsistent,
}

impl fmt::Display for AttributeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => f.write_str("not a notification attribute"),
            Self::Repeated(name) => write!(f, "the attribute {name} is repeated"),
            Self::Invalid(name) => write!(f, "the attribute {name} is invalid"),
            Self::Inconsistent => f.write_str("the attributes do not fit together"),
        }
    }
}

impl core::error::Error for AttributeError {}

impl Attributes {
    /// These, and for each that is not set, the one of `above`.
    ///
    /// What applies to a path is its own attributes, then those of the resource, the instance
    /// and the object it is in (LwM2M Core 1.1, section 5.1.1).
    pub fn or(self, above: Self) -> Self {
        Self {
            min_period: self.min_period.or(above.min_period),
            max_period: self.max_period.or(above.max_period),
            greater_than: self.greater_than.or(above.greater_than),
            less_than: self.less_than.or(above.less_than),
            step: self.step.or(above.step),
            min_evaluation_period: self.min_evaluation_period.or(above.min_evaluation_period),
            max_evaluation_period: self.max_evaluation_period.or(above.max_evaluation_period),
        }
    }

    /// Does what a Write-Attributes asks for.
    pub fn apply(&mut self, changes: &AttributeChanges) {
        changes.min_period.apply(&mut self.min_period);
        changes.max_period.apply(&mut self.max_period);
        changes.greater_than.apply(&mut self.greater_than);
        changes.less_than.apply(&mut self.less_than);
        changes.step.apply(&mut self.step);
        changes
            .min_evaluation_period
            .apply(&mut self.min_evaluation_period);
        changes
            .max_evaluation_period
            .apply(&mut self.max_evaluation_period);
    }
}

impl<T: Copy> Change<T> {
    fn apply(self, value: &mut Option<T>) {
        match self {
            Self::Keep => {}
            Self::Unset => *value = None,
            Self::Set(new) => *value = Some(new),
        }
    }

    fn set(self) -> Option<T> {
        match self {
            Self::Set(value) => Some(value),
            Self::Keep | Self::Unset => None,
        }
    }
}

impl AttributeChanges {
    /// Whether these attributes can be set or unset at `path`. The thresholds and the step belong
    /// to one resource or resource instance, and the periods to anything but [`Path::Root`]
    /// (LwM2M Core 1.1, table 5.1.2.-2). That the path exists, and has a number to compare, is
    /// for the client to say.
    pub fn allowed_at(&self, path: &Path) -> bool {
        match path {
            Path::Root => false,
            Path::Object(_) | Path::Instance(..) => {
                self.greater_than == Change::Keep
                    && self.less_than == Change::Keep
                    && self.step == Change::Keep
            }
            Path::Resource(..) | Path::ResourceInstance(..) => true,
        }
    }

    /// Adds the query to a Write-Attributes. After an error the request is as it was.
    pub fn write(&self, request: &mut Packet) -> Result<(), AttributeError> {
        self.check()?;
        let queries = [
            query(MIN_PERIOD, self.min_period)?,
            query(MAX_PERIOD, self.max_period)?,
            query(GREATER_THAN, self.greater_than)?,
            query(LESS_THAN, self.less_than)?,
            query(STEP, self.step)?,
            query(MIN_EVALUATION_PERIOD, self.min_evaluation_period)?,
            query(MAX_EVALUATION_PERIOD, self.max_evaluation_period)?,
        ];
        for query in queries.into_iter().flatten() {
            request.add_option(CoapOption::UriQuery, query.into_bytes());
        }
        Ok(())
    }

    /// Reads the query of a Write-Attributes. Without a query nothing changes.
    ///
    /// `gt` and `lt` may be negative. The grammar of the specification has no sign, but a
    /// temperature can need one.
    pub fn read(request: &Packet) -> Result<Self, AttributeError> {
        let mut changes = Self::default();
        let queries = request.get_option(CoapOption::UriQuery);
        for query in queries.into_iter().flatten() {
            let query = core::str::from_utf8(query).map_err(|_| AttributeError::Unknown)?;
            let (name, value) = match query.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (query, None),
            };
            match name {
                MIN_PERIOD => take(&mut changes.min_period, MIN_PERIOD, value)?,
                MAX_PERIOD => take(&mut changes.max_period, MAX_PERIOD, value)?,
                GREATER_THAN => take(&mut changes.greater_than, GREATER_THAN, value)?,
                LESS_THAN => take(&mut changes.less_than, LESS_THAN, value)?,
                STEP => take(&mut changes.step, STEP, value)?,
                MIN_EVALUATION_PERIOD => take(
                    &mut changes.min_evaluation_period,
                    MIN_EVALUATION_PERIOD,
                    value,
                )?,
                MAX_EVALUATION_PERIOD => take(
                    &mut changes.max_evaluation_period,
                    MAX_EVALUATION_PERIOD,
                    value,
                )?,
                _ => return Err(AttributeError::Unknown),
            }
        }
        changes.check()?;
        Ok(changes)
    }

    /// The rules for the attributes of one Write-Attributes (LwM2M Core 1.1, section 5.1.2). A
    /// `pmax` that is not greater than `pmin` is not against them. A step has to be above 0 by the draft
    /// that the section refers to (draft-ietf-core-dynlink-07, section 4.3).
    fn check(&self) -> Result<(), AttributeError> {
        let step = self.step.set();
        if step.is_some_and(|step| step <= 0.0) {
            return Err(AttributeError::Invalid(STEP));
        }
        let evaluations = (
            self.min_evaluation_period.set(),
            self.max_evaluation_period.set(),
        );
        let ordered = match (self.less_than.set(), self.greater_than.set()) {
            (Some(low), Some(high)) => low + 2.0 * step.unwrap_or(0.0) < high,
            _ => true,
        } && match evaluations {
            (Some(min), Some(max)) => min < max,
            _ => true,
        };
        ordered.then_some(()).ok_or(AttributeError::Inconsistent)
    }
}

/// The value of an attribute, in a query or on a link.
pub(crate) trait Number: Copy + fmt::Display {
    fn read(text: &str) -> Option<Self>;

    /// Whether it can be written.
    fn is_valid(self) -> bool;
}

impl Number for u32 {
    fn read(text: &str) -> Option<Self> {
        digits(text).then(|| text.parse().ok()).flatten()
    }

    fn is_valid(self) -> bool {
        true
    }
}

impl Number for f64 {
    fn read(text: &str) -> Option<Self> {
        let number = text.strip_prefix('-').unwrap_or(text);
        // The parser also takes an exponent, a lone point and `inf`.
        let valid = match number.split_once('.') {
            Some((whole, fraction)) => digits(whole) && digits(fraction),
            None => digits(number),
        };
        let number = valid.then(|| f64::from_str(text).ok()).flatten()?;
        number.is_valid().then_some(number)
    }

    fn is_valid(self) -> bool {
        self.is_finite()
    }
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn take<T: Number>(
    change: &mut Change<T>,
    name: &'static str,
    value: Option<&str>,
) -> Result<(), AttributeError> {
    if !matches!(change, Change::Keep) {
        return Err(AttributeError::Repeated(name));
    }
    *change = match value {
        Some(value) => Change::Set(T::read(value).ok_or(AttributeError::Invalid(name))?),
        None => Change::Unset,
    };
    Ok(())
}

fn query<T: Number>(
    name: &'static str,
    change: Change<T>,
) -> Result<Option<String>, AttributeError> {
    let query = match change {
        Change::Keep => return Ok(None),
        Change::Unset => name.to_string(),
        Change::Set(value) if value.is_valid() => format!("{name}={value}"),
        Change::Set(_) => return Err(AttributeError::Invalid(name)),
    };
    if query.len() > MAX_QUERY {
        return Err(AttributeError::Invalid(name));
    }
    Ok(Some(query))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn request(query: &str) -> Packet {
        let mut request = Packet::new();
        for option in query.split('&').filter(|option| !option.is_empty()) {
            request.add_option(CoapOption::UriQuery, option.into());
        }
        request
    }

    fn read(query: &str) -> Result<AttributeChanges, AttributeError> {
        AttributeChanges::read(&request(query))
    }

    fn written(changes: &AttributeChanges) -> Result<String, AttributeError> {
        let mut request = Packet::new();
        changes.write(&mut request)?;
        let options = request.get_option(CoapOption::UriQuery);
        let options: Vec<_> = options
            .into_iter()
            .flatten()
            .map(|option| core::str::from_utf8(option).unwrap())
            .collect();
        Ok(options.join("&"))
    }

    #[test]
    fn a_query_reads_back_as_it_is_written() {
        let all = "pmin=10&pmax=60&gt=50&lt=-42.25&st=0.5&epmin=1&epmax=4294967295";
        let changes = read(all).unwrap();
        let expected = AttributeChanges {
            min_period: Change::Set(10),
            max_period: Change::Set(60),
            greater_than: Change::Set(50.0),
            less_than: Change::Set(-42.25),
            step: Change::Set(0.5),
            min_evaluation_period: Change::Set(1),
            max_evaluation_period: Change::Set(u32::MAX),
        };
        assert_eq!(changes, expected);
        assert_eq!(written(&changes).unwrap(), all);

        let none = "pmin&pmax&gt&lt&st&epmin&epmax";
        assert_eq!(written(&read(none).unwrap()).unwrap(), none);
        assert_eq!(read("").unwrap(), AttributeChanges::default());
        assert_eq!(written(&AttributeChanges::default()).unwrap(), "");
    }

    #[test]
    fn a_change_sets_unsets_or_keeps_each_attribute() {
        let mut attributes = Attributes::default();
        attributes.apply(&read("pmin=1&pmax=9&gt=5").unwrap());
        attributes.apply(&read("pmin=2&gt").unwrap());
        let expected = Attributes {
            min_period: Some(2),
            max_period: Some(9),
            ..Attributes::default()
        };
        assert_eq!(attributes, expected);

        // To unset one leaves all others as they are.
        let mut all = Attributes::default();
        all.apply(&read("pmin=1&pmax=9&gt=5&lt=2&st=1&epmin=3&epmax=4").unwrap());
        type Without = fn(&mut Attributes);
        let unset: [(&str, Without); 7] = [
            ("pmin", |it| it.min_period = None),
            ("pmax", |it| it.max_period = None),
            ("gt", |it| it.greater_than = None),
            ("lt", |it| it.less_than = None),
            ("st", |it| it.step = None),
            ("epmin", |it| it.min_evaluation_period = None),
            ("epmax", |it| it.max_evaluation_period = None),
        ];
        for (name, without) in unset {
            let (mut attributes, mut expected) = (all, all);
            attributes.apply(&read(name).unwrap());
            without(&mut expected);
            assert_eq!(attributes, expected, "{name}");
        }
    }

    #[test]
    fn an_attribute_prevails_over_the_same_one_above() {
        let set = |query| {
            let mut attributes = Attributes::default();
            attributes.apply(&read(query).unwrap());
            attributes
        };
        let all = "pmin=1&pmax=2&gt=3&lt=1&st=0.5&epmin=5&epmax=6";
        assert_eq!(Attributes::default().or(set(all)), set(all));
        assert_eq!(
            set(all).or(set("pmin=9&pmax=9&gt=9&lt=8&st=0.1&epmin=8&epmax=9")),
            set(all)
        );
        assert_eq!(set("pmin=1").or(set("pmin=2&lt=3")), set("pmin=1&lt=3"));
    }

    #[test]
    fn thresholds_are_only_for_resources_and_their_instances() {
        let paths = ["/", "/3", "/3/0", "/3/0/9", "/3/0/7/0"].map(|path| path.parse().unwrap());
        for (query, allowed) in [
            (
                "pmin=1&pmax&epmin=1&epmax=2",
                [false, true, true, true, true],
            ),
            ("gt=1", [false, false, false, true, true]),
            ("lt", [false, false, false, true, true]),
            ("pmin=1&st=1", [false, false, false, true, true]),
        ] {
            let changes = read(query).unwrap();
            let result = paths.each_ref().map(|path| changes.allowed_at(path));
            assert_eq!(result, allowed, "{query}");
        }
    }

    #[test]
    fn what_does_not_fit_together_is_refused() {
        for query in [
            "lt=5&gt=5",
            "lt=6&gt=5",
            "lt=20&gt=40&st=10",
            "epmin=5&epmax=5",
        ] {
            assert_eq!(read(query), Err(AttributeError::Inconsistent), "{query}");
        }
        // The examples of LwM2M Transport 1.1, section 6.4.4, and a `pmax` that is only ignored.
        for query in ["gt=45&st=10", "lt=20&gt=85&st=10", "pmin=10&pmax=5"] {
            assert!(read(query).is_ok(), "{query}");
        }
    }

    #[test]
    fn a_malformed_query_is_refused() {
        use AttributeError::*;
        for (query, error) in [
            ("pmin=", Invalid("pmin")),
            ("pmin=+1", Invalid("pmin")),
            ("pmin=-1", Invalid("pmin")),
            ("pmin=1.5", Invalid("pmin")),
            ("pmax=4294967296", Invalid("pmax")),
            ("gt=", Invalid("gt")),
            ("gt=-", Invalid("gt")),
            ("gt=.5", Invalid("gt")),
            ("gt=5.", Invalid("gt")),
            ("gt=1e3", Invalid("gt")),
            ("gt=inf", Invalid("gt")),
            ("gt=NaN", Invalid("gt")),
            ("st=-1", Invalid("st")),
            ("st=0", Invalid("st")),
            ("st=-0.0", Invalid("st")),
            ("gt=5&lt=1&st=0.0", Invalid("st")),
            ("pmin=1&pmin=1", Repeated("pmin")),
            ("lt&lt", Repeated("lt")),
            ("dim=1", Unknown),
            ("PMIN=1", Unknown),
            ("=1", Unknown),
        ] {
            assert_eq!(read(query), Err(error), "{query}");
        }
        let too_large = format!("gt={}", "9".repeat(400));
        assert_eq!(read(&too_large), Err(Invalid("gt")));
        let mut request = Packet::new();
        request.add_option(CoapOption::UriQuery, [0xff].into());
        assert_eq!(AttributeChanges::read(&request), Err(Unknown));
    }

    #[test]
    fn a_number_that_cannot_be_written_is_refused() {
        for value in [f64::NAN, f64::INFINITY, f64::MAX] {
            let changes = AttributeChanges {
                min_period: Change::Set(1),
                greater_than: Change::Set(value),
                ..AttributeChanges::default()
            };
            let mut request = Packet::new();
            let error = Err(AttributeError::Invalid("gt"));
            assert_eq!(changes.write(&mut request), error);
            assert_eq!(request.get_option(CoapOption::UriQuery), None);
        }
        let changes = AttributeChanges {
            step: Change::Set(0.0),
            ..AttributeChanges::default()
        };
        assert_eq!(written(&changes), Err(AttributeError::Invalid("st")));
    }
}
