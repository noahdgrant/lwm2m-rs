//! What a client answers a Discover with: what it has below a path, and the attributes of each
//! (LwM2M Core 1.1, section 6.3.2, and section 6.1.7.3 for a Bootstrap-Discover).
//!
//! ```
//! use lwm2m_core::{data::DecodeOptions, discover, path::Path};
//!
//! let text = "</3/0/7>;dim=2;pmin=10,</3/0/7/0>,</3/0/7/1>;lt=45";
//! let links = discover::decode(text, DecodeOptions::default())?;
//! assert_eq!(links[0].path, Path::Resource(3, 0, 7));
//! assert_eq!(links[0].dimension, Some(2));
//! assert_eq!(links[0].attributes.min_period, Some(10));
//! assert_eq!(links[2].attributes.less_than, Some(45.0));
//! # Ok::<(), lwm2m_core::links::ParseLinksError>(())
//! ```

use alloc::{borrow::Cow, string::String, vec::Vec};
use core::fmt::Write;

use crate::{
    attributes::{self, Attributes, Number},
    data::DecodeOptions,
    limit,
    links::{self, AlternatePath, ParseLinksError, Version},
    path::Path,
};

const ENABLER_VERSION: &str = "lwm2m";
const VERSION: &str = "ver";
const DIMENSION: &str = "dim";
const SHORT_SERVER_ID: &str = "ssid";
const SERVER_URI: &str = "uri";

/// One thing a client has.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Link {
    /// What it is. [`Path::Root`] is only in the answer to a Bootstrap-Discover.
    pub path: Path,
    /// The version of LwM2M, on [`Path::Root`] (`lwm2m`).
    pub enabler_version: Option<Version>,
    /// The version of an object, when the client says (`ver`). `None` is also for one that cannot
    /// be read: look at [`has_unreadable_version`](Self::has_unreadable_version) before taking it
    /// as 1.0.
    pub version: Option<Version>,
    /// Whether the client says a version that cannot be read. [`version`](Self::version) is `None`
    /// then, which otherwise means version 1.0 of an object that LwM2M does not define itself
    /// (LwM2M Core 1.1, section 7.2.3). It is not written.
    pub has_unreadable_version: bool,
    /// How many instances a multiple-instance resource has (`dim`).
    pub dimension: Option<u16>,
    /// Which server an instance of the Security, the Server or the OSCORE object is for (`ssid`),
    /// in the answer to a Bootstrap-Discover.
    pub short_server_id: Option<u16>,
    /// The URI of the server an instance of the Security or the OSCORE object is for (`uri`), in
    /// the answer to a Bootstrap-Discover.
    pub server_uri: Option<String>,
    /// The notification attributes. Those of the resource a Discover is for include the ones set
    /// above it, and so may those of the instance a Discover is for: LwM2M Core 1.2, section
    /// 6.3.2, asks for that. The others are only those set at the path itself.
    pub attributes: Attributes,
}

impl Link {
    /// A link with no attributes.
    pub fn new(path: Path) -> Self {
        Self {
            path,
            enabler_version: None,
            version: None,
            has_unreadable_version: false,
            dimension: None,
            short_server_id: None,
            server_uri: None,
            attributes: Attributes::default(),
        }
    }
}

/// Writes the payload, in CoRE Link Format.
///
/// The links are the paths of LwM2M, as in the specification's examples, also when the client has
/// an alternate path: the specification does not say, and Leshan refuses an answer whose links
/// start with it.
///
/// A threshold or a step that is not a finite number is left out.
pub fn encode(links: &[Link]) -> String {
    let mut out = String::new();
    for link in links {
        if !out.is_empty() {
            out.push(',');
        }
        put(&mut out, format_args!("<{}>", link.path));
        if let Some(version) = link.enabler_version {
            put(&mut out, format_args!(";{ENABLER_VERSION}={version}"));
        }
        if let Some(version) = link.version {
            put(&mut out, format_args!(";{VERSION}={version}"));
        }
        if let Some(dimension) = link.dimension {
            put(&mut out, format_args!(";{DIMENSION}={dimension}"));
        }
        if let Some(id) = link.short_server_id {
            put(&mut out, format_args!(";{SHORT_SERVER_ID}={id}"));
        }
        if let Some(uri) = &link.server_uri {
            put(&mut out, format_args!(";{SERVER_URI}=\""));
            for character in uri.chars() {
                if matches!(character, '"' | '\\') {
                    out.push('\\');
                }
                out.push(character);
            }
            out.push('"');
        }
        let set = &link.attributes;
        put_number(&mut out, attributes::MIN_PERIOD, set.min_period);
        put_number(&mut out, attributes::MAX_PERIOD, set.max_period);
        put_number(&mut out, attributes::GREATER_THAN, set.greater_than);
        put_number(&mut out, attributes::LESS_THAN, set.less_than);
        put_number(&mut out, attributes::STEP, set.step);
        let (min, max) = (set.min_evaluation_period, set.max_evaluation_period);
        put_number(&mut out, attributes::MIN_EVALUATION_PERIOD, min);
        put_number(&mut out, attributes::MAX_EVALUATION_PERIOD, max);
    }
    out
}

/// Reads the payload. When the client has an alternate path, links are read with it in front, and
/// without.
///
/// The links are in the payload's order. Those that are not of something of LwM2M are left out. So
/// are those with an `anchor`, or with a `rel` that does not have `hosts`, as they do not say that
/// the client has it (RFC 6690, sections 2.1 to 2.3), and attributes with a name that is not known.
/// An object with a version that cannot be read is there without it, with
/// [`Link::has_unreadable_version`]. The memory used is limited by the payload's length and
/// [`DecodeOptions::max_values`] together: a link can be of 5 bytes, and a [`Link`] is of 136 where a
/// pointer has 64 bits.
pub fn decode(text: &str, options: DecodeOptions<'_>) -> Result<Vec<Link>, ParseLinksError> {
    let root = options.root;
    let prefix = root.map_or("", AlternatePath::as_str);
    let mut found = Vec::new();
    for link in links::parse(text) {
        let link = link?;
        if !link.is_hosted() {
            continue;
        }
        let path = link.target.strip_prefix(prefix).unwrap_or(link.target);
        // Some of the specification's own examples end in a slash.
        let path = match path {
            "" if root.is_some() => "/",
            "/" => path,
            "//" => continue,
            _ => path.strip_suffix('/').unwrap_or(path),
        };
        let Ok(path) = path.parse() else {
            continue;
        };
        let version = |name| {
            let version = link.attribute(name);
            version.map(|version| version.parse()).transpose()
        };
        let object_version = version(VERSION);
        let id = |name| {
            let id = number::<u32>(&link, name)?.map(u16::try_from).transpose();
            id.map_err(|_| ParseLinksError::Attribute)
        };
        let link = Link {
            path,
            enabler_version: version(ENABLER_VERSION)?,
            has_unreadable_version: object_version.is_err(),
            version: object_version.unwrap_or_default(),
            dimension: id(DIMENSION)?,
            short_server_id: id(SHORT_SERVER_ID)?,
            server_uri: link.attribute(SERVER_URI).map(Cow::into_owned),
            attributes: Attributes {
                min_period: number(&link, attributes::MIN_PERIOD)?,
                max_period: number(&link, attributes::MAX_PERIOD)?,
                greater_than: number(&link, attributes::GREATER_THAN)?,
                less_than: number(&link, attributes::LESS_THAN)?,
                step: number(&link, attributes::STEP)?,
                min_evaluation_period: number(&link, attributes::MIN_EVALUATION_PERIOD)?,
                max_evaluation_period: number(&link, attributes::MAX_EVALUATION_PERIOD)?,
            },
        };
        limit::push(&mut found, link, options.max_values).ok_or(ParseLinksError::TooManyLinks)?;
    }
    Ok(found)
}

fn put(out: &mut String, text: core::fmt::Arguments<'_>) {
    // Writing to a `String` does not fail.
    let _ = out.write_fmt(text);
}

fn put_number<T: Number>(out: &mut String, name: &str, value: Option<T>) {
    if let Some(value) = value.filter(|value| value.is_valid()) {
        put(out, format_args!(";{name}={value}"));
    }
}

fn number<T: Number>(link: &links::Link<'_>, name: &str) -> Result<Option<T>, ParseLinksError> {
    link.attribute(name)
        .map(|value| T::read(&value).ok_or(ParseLinksError::Attribute))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Result<Vec<Link>, ParseLinksError> {
        decode(text, DecodeOptions::default())
    }

    fn paths(links: &[Link]) -> Vec<Path> {
        links.iter().map(|link| link.path).collect()
    }

    #[test]
    fn a_resource_and_its_instances_are_read_and_written_the_same() {
        // The example of LwM2M Core 1.1.1, section 6.3.2, without its spaces.
        let text = "</3/0/7>;dim=2;pmin=10;pmax=60;gt=50;lt=42.2,</3/0/7/0>,</3/0/7/1>;lt=45";
        let links = read(text).unwrap();
        let mut resource = Link::new(Path::Resource(3, 0, 7));
        resource.dimension = Some(2);
        resource.attributes = Attributes {
            min_period: Some(10),
            max_period: Some(60),
            greater_than: Some(50.0),
            less_than: Some(42.2),
            ..Attributes::default()
        };
        let mut second = Link::new(Path::ResourceInstance(3, 0, 7, 1));
        second.attributes.less_than = Some(45.0);
        let first = Link::new(Path::ResourceInstance(3, 0, 7, 0));
        assert_eq!(links, [resource, first, second]);
        assert_eq!(encode(&links), text);
    }

    #[test]
    fn the_examples_of_a_discover_are_read() {
        let object = "</3>;pmin=10,</3/0>,</3/0/1>, </3/0/2>, </3/0/3>";
        let links = read(object).unwrap();
        assert_eq!(links[0].attributes.min_period, Some(10));
        assert_eq!(links.len(), 5);
        let instance = "</3/0>;pmax=60, </3/0/1>, </3/0/6>;dim=2,</3/0/7>;dim=2;gt=50;lt=42.2";
        let links = read(instance).unwrap();
        assert_eq!(links[0].attributes.max_period, Some(60));
        assert_eq!(links[2].dimension, Some(2));
        assert_eq!(links[3].attributes.less_than, Some(42.2));
    }

    #[test]
    fn an_answer_of_leshan_reads_back_the_same() {
        let text = "</3303>;ver=1.1,</3303/0>,</3303/0/5700>;gt=100000000;lt=-10.5;st=0.0001,</3303/0/5701>";
        let links = read(text).unwrap();
        assert_eq!(links.len(), 4);
        assert_eq!(links[0].version, Some(Version(1, 1)));
        assert_eq!(links[2].attributes.greater_than, Some(1e8));
        assert_eq!(links[2].attributes.less_than, Some(-10.5));
        assert_eq!(links[2].attributes.step, Some(0.0001));
        assert_eq!(encode(&links), text);
    }

    #[test]
    fn the_examples_of_a_bootstrap_discover_are_read() {
        // From LwM2M Core 1.1.1, section 6.1.7.3, with their slashes at the end.
        let text = "</>;lwm2m=1.1,</0/0>;ssid=101;uri=\"coaps://server_1.example.com\", </0/1/>, </1/0/>;ssid=101, </3/0>,</5>,</55>;ver=1.9,</55/0>";
        let links = read(text).unwrap();
        let expected = [
            Path::Root,
            Path::Instance(0, 0),
            Path::Instance(0, 1),
            Path::Instance(1, 0),
            Path::Instance(3, 0),
            Path::Object(5),
            Path::Object(55),
            Path::Instance(55, 0),
        ];
        assert_eq!(paths(&links), expected);
        assert_eq!(links[0].enabler_version, Some(Version(1, 1)));
        assert_eq!(links[1].short_server_id, Some(101));
        let uri = links[1].server_uri.as_deref();
        assert_eq!(uri, Some("coaps://server_1.example.com"));
        assert_eq!(links[6].version, Some(Version(1, 9)));
        assert_eq!(read(&encode(&links)).unwrap(), links);
    }

    #[test]
    fn every_attribute_reads_back() {
        let mut link = Link::new(Path::Resource(3, 0, 9));
        link.attributes = Attributes {
            min_period: Some(0),
            max_period: Some(u32::MAX),
            greater_than: Some(1e300),
            less_than: Some(-0.5),
            step: Some(1.0),
            min_evaluation_period: Some(3),
            max_evaluation_period: Some(4),
        };
        link.server_uri = Some("a\"b\\c,d;e>é".into());
        let text = encode(core::slice::from_ref(&link));
        assert_eq!(read(&text).unwrap(), [link]);
    }

    #[test]
    fn links_past_the_limit_are_refused() {
        let options = DecodeOptions::default().with_max_values(5);
        // What is not of LwM2M is left out, and does not count.
        let text = "</a>,</3>,</3>,</3>,</3>,</3>";
        let links = decode(text, options).unwrap();
        assert_eq!((links.len(), links.capacity()), (5, 5));
        let more = decode(&alloc::format!("{text},</3>"), options);
        assert_eq!(more, Err(ParseLinksError::TooManyLinks));
    }

    #[test]
    fn links_are_read_with_the_alternate_path_and_without() {
        let root: AlternatePath = "/lwm2m".parse().unwrap();
        let options = DecodeOptions::default().with_root(Some(&root));
        let text = "</lwm2m>;lwm2m=1.1,</lwm2m/3>,</lwm2m/3/0>";
        let links = decode(text, options).unwrap();
        let expected = [Path::Root, Path::Object(3), Path::Instance(3, 0)];
        assert_eq!(paths(&links), expected);
        let text = "</>;lwm2m=1.1,</3>,</3/0>";
        assert_eq!(encode(&links), text);
        assert_eq!(decode(text, options).unwrap(), links);
        assert_eq!(decode("</lwm2m2/3>,</a/3>", options), Ok(Vec::new()));
    }

    #[test]
    fn what_is_not_of_lwm2m_is_left_out() {
        let text = "</sensors>;pmin=x,</3/0/0/0/0>,</3/0//>,<//>,<>,</3/0>;obs;pmin=\"5\"";
        let links = read(text).unwrap();
        assert_eq!(paths(&links), [Path::Instance(3, 0)]);
        assert_eq!(links[0].attributes.min_period, Some(5));
        assert_eq!(read(""), Ok(Vec::new()));
        assert_eq!(encode(&[]), "");
    }

    /// RFC 6690, sections 2.1 to 2.3.
    #[test]
    fn links_with_another_context_or_relation_are_left_out() {
        let text =
            "</3>;rel=alternate,</3/0>;rel=\"next hosts\",</3/0/1>;anchor=\"/4\";pmin=x,</3/0/2>";
        let links = read(text).unwrap();
        let expected = [Path::Instance(3, 0), Path::Resource(3, 0, 2)];
        assert_eq!(paths(&links), expected);
    }

    /// RFC 7641, section 6.
    #[test]
    fn an_obs_attribute_is_ignored_with_a_value_and_more_than_once_too() {
        let without = "</3>;ver=1.1,</3/0>,</3/0/9>;pmin=5";
        let expected = read(without).unwrap();
        let objects = without.parse::<links::ObjectLinks>().unwrap();
        for obs in [";obs", ";obs=1", ";obs=\"a,b;c\"", ";obs;obs", ";obs=0;obs"] {
            let text = alloc::format!("</3>{obs};ver=1.1,</3/0>{obs},</3/0/9>{obs};pmin=5{obs}");
            assert_eq!(read(&text).unwrap(), expected, "{text}");
            assert_eq!(text.parse(), Ok(objects.clone()), "{text}");
        }
    }

    #[test]
    fn a_number_that_is_not_finite_is_not_written() {
        let mut link = Link::new(Path::Resource(3, 0, 9));
        link.attributes.greater_than = Some(f64::NAN);
        link.attributes.step = Some(f64::INFINITY);
        assert_eq!(encode(&[link]), "</3/0/9>");
    }

    #[test]
    fn a_version_that_cannot_be_read_does_not_cost_the_rest() {
        for version in ["=1.300", "=1", "=x", "=", ""] {
            let text =
                alloc::format!("</9>;pmin=5;ver{version},</9/0>,</9/0/1>;dim=2,</3>;ver=1.1");
            let links = read(&text).unwrap();
            let mut object = Link::new(Path::Object(9));
            object.has_unreadable_version = true;
            object.attributes.min_period = Some(5);
            let mut resource = Link::new(Path::Resource(9, 0, 1));
            resource.dimension = Some(2);
            let mut other = Link::new(Path::Object(3));
            other.version = Some(Version(1, 1));
            let instance = Link::new(Path::Instance(9, 0));
            assert_eq!(links, [object, instance, resource, other], "{version}");
            assert_eq!(
                encode(&links),
                "</9>;pmin=5,</9/0>,</9/0/1>;dim=2,</3>;ver=1.1"
            );
        }
    }

    #[test]
    fn a_malformed_payload_is_an_error() {
        use ParseLinksError::*;
        for (text, error) in [
            ("</3/0", Format),
            ("</3/0>,", Format),
            ("</>;lwm2m=x", Version),
            ("</3/0/7>;dim=65536", Attribute),
            ("</3/0/7>;dim", Attribute),
            ("</0/0>;ssid=x", Attribute),
            ("</3/0/9>;pmin=-1", Attribute),
            ("</3/0/9>;gt=inf", Attribute),
        ] {
            assert_eq!(read(text), Err(error), "{text:?}");
        }
    }

    #[test]
    fn a_payload_cut_or_changed_anywhere_never_panics() {
        let text = "</0/0>;ssid=1;uri=\"coap://é\\\"\",</3/0/7/>;dim=2;gt=50.5";
        for (at, character) in text.char_indices() {
            let (before, after) = text.split_at(at);
            let _ = read(before);
            for new in ["\"", "\\", "<", ">", ";", ",", "=", "/", "é"] {
                let changed = [before, new, &after[character.len_utf8()..]].concat();
                let _ = read(&changed);
            }
        }
    }
}
