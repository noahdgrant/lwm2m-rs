//! LwM2M paths, such as `/3/0/1`.

use core::{fmt, str::FromStr};

/// The ID no object, instance or resource may have (LwM2M Core 1.1, section 7.3).
const RESERVED_ID: u16 = u16::MAX;

/// What a request, a link or a value is about.
///
/// It is printed and parsed with a leading `/` and no trailing one. Parsing takes only what
/// printing gives, so two paths are equal exactly when their text is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Path {
    /// `/`: every object.
    Root,
    /// `/object`
    Object(u16),
    /// `/object/instance`
    Instance(u16, u16),
    /// `/object/instance/resource`
    Resource(u16, u16, u16),
    /// `/object/instance/resource/resource instance`
    ResourceInstance(u16, u16, u16, u16),
}

/// The text is not an LwM2M path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParsePathError;

impl fmt::Display for ParsePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not an LwM2M path")
    }
}

impl core::error::Error for ParsePathError {}

impl Path {
    /// The path whose segments these are, such as the Uri-Path options of a request.
    pub fn from_segments<'a>(
        segments: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, ParsePathError> {
        let mut ids = [0; 4];
        let mut len = 0;
        for segment in segments {
            *ids.get_mut(len).ok_or(ParsePathError)? = parse_id(segment)?;
            len += 1;
        }
        let [object, instance, resource, resource_instance] = ids;
        Ok(match len {
            0 => Self::Root,
            1 => Self::Object(object),
            2 => Self::Instance(object, instance),
            3 => Self::Resource(object, instance, resource),
            _ => Self::ResourceInstance(object, instance, resource, resource_instance),
        })
    }

    /// Whether something can have this path: none of its IDs is 65535, which is reserved (LwM2M
    /// Core 1.1, section 7.3). One that was parsed always is.
    pub fn is_valid(&self) -> bool {
        let (ids, len) = self.ids();
        !ids.iter().take(len).any(|id| *id == RESERVED_ID)
    }

    /// Whether `other` is this path or one below it.
    pub fn contains(&self, other: &Self) -> bool {
        let (ids, len) = self.ids();
        let (others, depth) = other.ids();
        len <= depth && ids.iter().take(len).eq(others.iter().take(len))
    }

    /// The IDs, and how many of them the path has.
    fn ids(&self) -> ([u16; 4], usize) {
        match *self {
            Self::Root => ([0; 4], 0),
            Self::Object(o) => ([o, 0, 0, 0], 1),
            Self::Instance(o, i) => ([o, i, 0, 0], 2),
            Self::Resource(o, i, r) => ([o, i, r, 0], 3),
            Self::ResourceInstance(o, i, r, ri) => ([o, i, r, ri], 4),
        }
    }
}

/// A decimal ID with no sign and no leading zero, neither of which `u16::from_str` refuses.
fn parse_id(text: &str) -> Result<u16, ParsePathError> {
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    if !digits || (text.len() > 1 && text.starts_with('0')) {
        return Err(ParsePathError);
    }
    match text.parse() {
        Ok(RESERVED_ID) | Err(_) => Err(ParsePathError),
        Ok(id) => Ok(id),
    }
}

impl FromStr for Path {
    type Err = ParsePathError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.strip_prefix('/').ok_or(ParsePathError)? {
            "" => Ok(Self::Root),
            segments => Self::from_segments(segments.split('/')),
        }
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Root => f.write_str("/"),
            Self::Object(o) => write!(f, "/{o}"),
            Self::Instance(o, i) => write!(f, "/{o}/{i}"),
            Self::Resource(o, i, r) => write!(f, "/{o}/{i}/{r}"),
            Self::ResourceInstance(o, i, r, ri) => write!(f, "/{o}/{i}/{r}/{ri}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn each_kind_reads_back_as_it_is_printed() {
        for (text, path) in [
            ("/", Path::Root),
            ("/3", Path::Object(3)),
            ("/3/0", Path::Instance(3, 0)),
            ("/3/0/1", Path::Resource(3, 0, 1)),
            ("/3/0/7/65534", Path::ResourceInstance(3, 0, 7, 65534)),
        ] {
            assert_eq!(text.parse(), Ok(path));
            assert_eq!(path.to_string(), text);
        }
    }

    #[test]
    fn a_path_with_the_reserved_id_is_not_valid() {
        assert!(Path::Root.is_valid() && Path::ResourceInstance(0, 0, 0, 65534).is_valid());
        for path in [
            Path::Object(65535),
            Path::Instance(3, 65535),
            Path::Resource(3, 0, 65535),
            Path::ResourceInstance(3, 65535, 0, 0),
        ] {
            assert!(!path.is_valid(), "{path}");
        }
    }

    #[test]
    fn a_path_contains_itself_and_what_is_below_it() {
        let paths = ["/", "/3", "/3/0", "/3/0/7", "/3/0/7/1"].map(|path| path.parse().unwrap());
        for (depth, path) in paths.iter().enumerate() {
            for (other_depth, other) in paths.iter().enumerate() {
                assert_eq!(Path::contains(path, other), depth <= other_depth);
            }
        }
        assert!(!Path::Object(3).contains(&Path::Instance(30, 0)));
        assert!(!Path::Instance(3, 0).contains(&Path::Resource(3, 1, 0)));
    }

    #[test]
    fn anything_else_is_refused() {
        for text in [
            "",
            "3",
            "//",
            "/3/",
            "/03",
            "/+3",
            "/-1",
            "/65536",
            "/a",
            "/65535",
            "/3/0/65535",
            "/1/2/3/4/5",
            " /3",
        ] {
            assert_eq!(text.parse::<Path>(), Err(ParsePathError), "{text:?}");
        }
    }
}
