//! The arguments of an Execute, as plain text (LwM2M Core 1.1, section 6.3.5).

use alloc::{
    borrow::ToOwned,
    collections::BTreeMap,
    string::{String, ToString},
};
use core::{fmt, str::FromStr};

/// The arguments of an Execute: up to ten, each a digit with or without a value.
///
/// As text they are such as `0,2='10.3'`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Arguments(BTreeMap<u8, Option<String>>);

/// The text or the argument is not what it should be. A client answers with 4.00.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArgumentsError;

impl fmt::Display for ArgumentsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not arguments of an Execute")
    }
}

impl core::error::Error for ArgumentsError {}

impl Arguments {
    /// No arguments.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an argument, or replaces the one with its digit. `digit` is from 0 to 9, and a value
    /// is of printable ASCII characters but the space, `'`, `"` and `\`.
    pub fn set(&mut self, digit: u8, value: Option<&str>) -> Result<(), ArgumentsError> {
        let allowed = |byte: u8| byte.is_ascii_graphic() && !b"'\"\\".contains(&byte);
        if digit > 9 || !value.is_none_or(|value| value.bytes().all(allowed)) {
            return Err(ArgumentsError);
        }
        self.0.insert(digit, value.map(str::to_owned));
        Ok(())
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether there is one with this digit, with a value or without.
    pub fn has(&self, digit: u8) -> bool {
        self.0.contains_key(&digit)
    }

    /// The value of the argument with this digit, if it has one.
    pub fn value(&self, digit: u8) -> Option<&str> {
        self.0.get(&digit)?.as_deref()
    }

    /// Each argument, by its digit.
    pub fn iter(&self) -> impl Iterator<Item = (u8, Option<&str>)> {
        self.0
            .iter()
            .map(|(digit, value)| (*digit, value.as_deref()))
    }
}

impl fmt::Display for Arguments {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut separator = "";
        for (digit, value) in self.iter() {
            write!(f, "{separator}{digit}")?;
            if let Some(value) = value {
                write!(f, "='{value}'")?;
            }
            separator = ",";
        }
        Ok(())
    }
}

impl From<Arguments> for String {
    fn from(arguments: Arguments) -> Self {
        arguments.to_string()
    }
}

impl FromStr for Arguments {
    type Err = ArgumentsError;

    /// Takes the spaces that an example of the specification has and its grammar does not, and
    /// any character in a value but `'`. A digit may be there once.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut found = Self::default();
        let mut rest = text;
        while !rest.is_empty() {
            let mut chars = rest.trim_start_matches(' ').chars();
            let digit = chars.next().and_then(|digit| digit.to_digit(10));
            let digit = digit.ok_or(ArgumentsError)?;
            rest = chars.as_str();
            let value = match rest.strip_prefix("='") {
                Some(quoted) => {
                    let (value, after) = quoted.split_once('\'').ok_or(ArgumentsError)?;
                    rest = after;
                    Some(value.to_owned())
                }
                None => None,
            };
            let digit = u8::try_from(digit).map_err(|_| ArgumentsError)?;
            if found.0.insert(digit, value).is_some() {
                return Err(ArgumentsError);
            }
            if !rest.is_empty() {
                rest = rest.strip_prefix(',').ok_or(ArgumentsError)?;
                if rest.is_empty() {
                    return Err(ArgumentsError);
                }
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn the_examples_of_the_specification_are_read() {
        type Expected<'a> = &'a [(u8, Option<&'a str>)];
        let examples: [(&str, Expected); 5] = [
            ("5", &[(5, None)]),
            ("2='10.3'", &[(2, Some("10.3"))]),
            (
                "7, 0=' https://www.omaspecworks.org'",
                &[(0, Some(" https://www.omaspecworks.org")), (7, None)],
            ),
            ("0,1,2", &[(0, None), (1, None), (2, None)]),
            ("", &[]),
        ];
        for (text, expected) in examples {
            let arguments: Arguments = text.parse().unwrap();
            assert_eq!(arguments.iter().collect::<Vec<_>>(), expected, "{text}");
        }
    }

    #[test]
    fn arguments_read_back_as_they_are_written() {
        let mut arguments = Arguments::new();
        assert!(arguments.is_empty());
        arguments.set(3, None).unwrap();
        arguments.set(0, Some("a=b,c")).unwrap();
        arguments.set(9, Some("")).unwrap();
        assert_eq!(arguments.to_string(), "0='a=b,c',3,9=''");
        assert_eq!(String::from(arguments.clone()), arguments.to_string());
        assert_eq!(arguments.to_string().parse(), Ok(arguments.clone()));
        assert!(arguments.has(3) && !arguments.has(4));
        assert_eq!(arguments.value(0), Some("a=b,c"));
        assert_eq!(arguments.value(3), None);
    }

    #[test]
    fn anything_else_is_refused() {
        for text in [
            "a", "10", "1,", ",1", "1,,2", "1=", "1=2", "1='", "1='a", "1='a'b", "1,1", " ", "é",
            "1='a',1",
        ] {
            assert_eq!(text.parse::<Arguments>(), Err(ArgumentsError), "{text:?}");
        }
        let mut arguments = Arguments::new();
        assert!(arguments.set(10, None).is_err());
        for value in ["'", "\"", "\\", " ", "é", "\n"] {
            assert!(arguments.set(0, Some(value)).is_err(), "{value:?}");
        }
        assert!(arguments.is_empty());
    }
}
