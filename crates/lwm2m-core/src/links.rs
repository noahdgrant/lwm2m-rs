//! The objects a client lists when it registers, and what a value with links is to.
//!
//! Both are in CoRE Link Format (RFC 6690). `coap-lite` has a parser for it that repairs
//! malformed links and can panic on a malformed quoted value, so this one is separate, and strict.

use alloc::{
    borrow::{Cow, ToOwned},
    string::String,
    vec::Vec,
};
use core::{fmt, str::FromStr};

use crate::{
    coap::{
        CoapOption, ContentFormat, MessageClass, Packet, RequestType, ResponseType,
        option_value::OptionValueU16,
    },
    data::DecodeOptions,
    path::Path,
};

/// What marks the link of the path the objects are under (LwM2M Transport 1.1, section 6.4.1).
const RESOURCE_TYPE: &str = "oma.lwm2m";

/// CoRE Link Format, as a Content-Format of CoAP.
const LINK_FORMAT: u16 = 40;

/// The answer to a request about `/.well-known/core`, which has the links of an endpoint (RFC 6690,
/// section 4). It is `None` for a request about anything else.
///
/// `links` gives them, and is only called for a GET. There are no filters: a query is ignored, as section
/// 4.1 has it for who has none. A request by multicast that has one should get no answer at all.
pub fn well_known(request: &Packet, links: impl FnOnce() -> String) -> Option<Packet> {
    let path = request.get_option(CoapOption::UriPath)?;
    if !path.iter().eq([".well-known", "core"].map(str::as_bytes)) {
        return None;
    }
    let mut response = Packet::new();
    let accept = request.get_options_as::<OptionValueU16>(CoapOption::Accept);
    let mut accept = accept.into_iter().flatten().flatten().map(|value| value.0);
    let code = match request.header.code {
        MessageClass::Request(RequestType::Get) if accept.any(|accept| accept != LINK_FORMAT) => {
            ResponseType::NotAcceptable
        }
        MessageClass::Request(RequestType::Get) => {
            response.set_content_format(ContentFormat::ApplicationLinkFormat);
            response.payload = links().into_bytes();
            ResponseType::Content
        }
        _ => ResponseType::MethodNotAllowed,
    };
    response.header.code = MessageClass::Response(code);
    Some(response)
}

/// The payload of a Register, or of an Update that changes the objects.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectLinks {
    alternate_path: Option<AlternatePath>,
    /// The content formats the client supports, by CoAP number, when it says (`ct`).
    pub content_formats: Vec<u16>,
    /// The objects and object instances.
    pub objects: Vec<ObjectLink>,
}

/// One object or object instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectLink {
    /// The object's or the instance's ID.
    pub id: ObjectId,
    /// The object's version, when the client says.
    pub version: Option<Version>,
}

/// What an [`ObjectLink`] is of. No ID may be 65535, as for a [`Path`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ObjectId {
    /// An object, which may have no instance.
    Object(u16),
    /// An object's instance.
    Instance(u16, u16),
}

/// The version of an object: major, then minor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Version(pub u8, pub u8);

/// A path the client keeps its objects under in place of `/`, such as `/lwm2m`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlternatePath(String);

/// The text is not what it should be.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseLinksError {
    /// It is not CoRE Link Format.
    Format,
    /// An object's version is not two numbers with a point between.
    Version,
    /// The content formats are not numbers with a space between.
    ContentFormat,
    /// The alternate path is not one.
    AlternatePath,
    /// Another attribute has a value it cannot have.
    Attribute,
    /// It has more links than may be read
    /// ([`DecodeOptions::max_values`](crate::data::DecodeOptions::max_values)).
    TooManyLinks,
}

impl fmt::Display for ParseLinksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Format => "not CoRE Link Format",
            Self::Version => "not an object version",
            Self::ContentFormat => "not a list of content formats",
            Self::AlternatePath => "not an alternate path",
            Self::Attribute => "not a value of the attribute",
            Self::TooManyLinks => "too many links",
        })
    }
}

impl core::error::Error for ParseLinksError {}

impl ObjectLinks {
    /// Where the objects are, when that is not `/`.
    pub fn alternate_path(&self) -> Option<&AlternatePath> {
        self.alternate_path.as_ref()
    }

    /// Reads them as [`from_str`](Self::from_str) does, and also gives what was left out because
    /// the version of an object cannot be read: that object, and its instances.
    pub fn read(text: &str) -> Result<(Self, Vec<ObjectId>), ParseLinksError> {
        let mut found = Self::default();
        // The root may be listed after the objects under it, and need not have its type when
        // it is `/`, as in the example of LwM2M Core 1.1, section 6.2.1.
        let has_type = |link: &Link<'_>| {
            link.attribute("rt")
                .is_some_and(|types| types.split(' ').any(|name| name == RESOURCE_TYPE))
        };
        let (mut typed, mut slash) = (None, None);
        for link in parse(text) {
            let link = link?;
            if typed.is_none() && has_type(&link) {
                typed = Some(link);
            }
            if slash.is_none() && link.target == "/" {
                slash = Some(link);
            }
        }
        if let Some(root) = typed.or(slash) {
            if root.target != "/" {
                found.alternate_path = Some(root.target.parse()?);
            }
            // They may be on a separate link to `/`.
            let formats = (root.attribute("ct")).or_else(|| slash?.attribute("ct"));
            if let Some(formats) = formats {
                found.content_formats = formats
                    .split(' ')
                    .map(|format| number(format).ok_or(ParseLinksError::ContentFormat))
                    .collect::<Result<_, _>>()?;
            }
        }

        let prefix = found
            .alternate_path
            .as_ref()
            .map_or("", |path| path.as_str());
        let (mut unsupported, mut left_out) = (Vec::new(), Vec::new());
        for link in parse(text) {
            let link = link?;
            if !link.is_hosted() {
                continue;
            }
            let path = link.target.strip_prefix(prefix).map(str::parse);
            let id = match path {
                Some(Ok(Path::Object(object))) => ObjectId::Object(object),
                Some(Ok(Path::Instance(object, instance))) => ObjectId::Instance(object, instance),
                _ => continue,
            };
            let version = link.attribute("ver");
            match version.map(|version| version.parse()).transpose() {
                Ok(version) => found.objects.push(ObjectLink { id, version }),
                Err(_) => {
                    unsupported.push(id.object());
                    left_out.push(id);
                }
            }
        }
        if !unsupported.is_empty() {
            unsupported.sort_unstable();
            found.objects.retain(|link| {
                let is_supported = unsupported.binary_search(&link.id.object()).is_err();
                if !is_supported {
                    left_out.push(link.id);
                }
                is_supported
            });
        }
        Ok((found, left_out))
    }

    /// The same links, with the objects under `path`.
    pub fn with_alternate_path(mut self, path: AlternatePath) -> Self {
        self.alternate_path = Some(path);
        self
    }
}

impl AlternatePath {
    /// The path as text. It starts with `/` and does not end with one.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for AlternatePath {
    type Err = ParseLinksError;

    /// Takes a path with a leading `/` and no empty segment. No segment may be a number
    /// (LwM2M Transport 1.1, section 6.4.1), and percent-encoding is not supported.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let segments = text
            .strip_prefix('/')
            .ok_or(ParseLinksError::AlternatePath)?;
        let allowed =
            |byte: u8| byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte);
        let number = |segment: &str| segment.bytes().all(|byte| byte.is_ascii_digit());
        // An empty segment counts as a number.
        let valid = segments
            .split('/')
            .all(|segment| !number(segment) && segment.bytes().all(allowed));
        valid
            .then(|| Self(text.to_owned()))
            .ok_or(ParseLinksError::AlternatePath)
    }
}

impl ObjectId {
    fn object(self) -> u16 {
        match self {
            Self::Object(object) | Self::Instance(object, _) => object,
        }
    }
}

impl From<ObjectId> for Path {
    fn from(id: ObjectId) -> Self {
        match id {
            ObjectId::Object(object) => Self::Object(object),
            ObjectId::Instance(object, instance) => Self::Instance(object, instance),
        }
    }
}

/// A decimal number with no sign, which `from_str` takes.
fn number<T: FromStr>(text: &str) -> Option<T> {
    text.bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| text.parse().ok())
        .flatten()
}

impl FromStr for Version {
    type Err = ParseLinksError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.split_once('.')
            .and_then(|(major, minor)| Some(Self(number(major)?, number(minor)?)))
            .ok_or(ParseLinksError::Version)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.0, self.1)
    }
}

impl FromStr for ObjectLinks {
    type Err = ParseLinksError;

    /// Links that are not to an object or an instance are left out: a client may list
    /// resources of its own that are not LwM2M's. So are those with an `anchor`, or with a `rel`
    /// that does not have `hosts`, as they do not say that the client has it (RFC 6690, sections 2.1
    /// to 2.3).
    ///
    /// So is an object whose version cannot be read, with its instances, as one that is not
    /// supported: it does not stop the registration (LwM2M Core 1.1, section 6.2.1).
    /// [`read`](ObjectLinks::read) says which.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::read(text).map(|(links, _)| links)
    }
}

impl fmt::Display for ObjectLinks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut separator = "";
        if self.alternate_path.is_some() || !self.content_formats.is_empty() {
            let root = self
                .alternate_path
                .as_ref()
                .map_or("/", |path| path.as_str());
            write!(f, "<{root}>;rt=\"{RESOURCE_TYPE}\"")?;
            // One is not in quotes in the examples of LwM2M 1.0, which an old server may go by.
            match &self.content_formats[..] {
                [] => {}
                [one] => write!(f, ";ct={one}")?,
                [first, others @ ..] => {
                    write!(f, ";ct=\"{first}")?;
                    for format in others {
                        write!(f, " {format}")?;
                    }
                    f.write_str("\"")?;
                }
            }
            separator = ",";
        }
        let prefix = self
            .alternate_path
            .as_ref()
            .map_or("", |path| path.as_str());
        for object in &self.objects {
            write!(f, "{separator}<{prefix}{}>", Path::from(object.id))?;
            if let Some(version) = object.version {
                write!(f, ";ver={version}")?;
            }
            separator = ",";
        }
        Ok(())
    }
}

/// The object instances that a [`Value::CoreLink`](crate::data::Value::CoreLink) has links to, as
/// a [`Value::ObjectLink`](crate::data::Value::ObjectLink) has them: the object, then the instance.
///
/// Links to anything else are left out: to an object, a resource or a resource instance, and to
/// what is not of LwM2M, such as a URI with a scheme. So are links to an instance that are not
/// plainly its path, such as `</9/9>`: one with a host, a query or percent-encoding is not
/// recognised. When the client has an alternate path, links
/// are read with it in front, and without. Any link counts for [`DecodeOptions::max_values`].
/// Nothing follows an error.
///
/// Only what the grammar of RFC 6690, section 2, has is a list of links here, as no payload can be made
/// of any other. What a peer lists of itself is read with less care.
pub fn linked_instances<'a>(
    text: &'a str,
    options: DecodeOptions<'a>,
) -> impl Iterator<Item = Result<(u16, u16), ParseLinksError>> + 'a {
    let prefix = options.root.map_or("", AlternatePath::as_str);
    let instance = move |target: &str| {
        let path = target.strip_prefix(prefix).unwrap_or(target);
        let path = path.strip_prefix('/')?;
        // Some of the specification's own examples of links end in a slash.
        let path = path.strip_suffix('/').unwrap_or(path);
        let (object, instance) = path.split_once('/')?;
        Some((number(object)?, number(instance)?))
    };
    let mut left = options.max_values;
    let mut links = scan(text, true);
    core::iter::from_fn(move || {
        loop {
            let link = match links.next()? {
                Ok(link) => link,
                Err(error) => return Some(Err(error)),
            };
            let Some(fewer) = left.checked_sub(1) else {
                links = scan("", true);
                return Some(Err(ParseLinksError::TooManyLinks));
            };
            left = fewer;
            if let Some(instance) = instance(link.target) {
                return Some(Ok(instance));
            }
        }
    })
}

/// Reads a list of links, one at a time. Nothing follows an error.
pub(crate) fn parse(text: &str) -> impl Iterator<Item = Result<Link<'_>, ParseLinksError>> {
    scan(text, false)
}

/// Whether it is a list of links as the grammar has it (RFC 6690, section 2).
pub(crate) fn is_strict(text: &str) -> bool {
    scan(text, true).all(|link| link.is_ok())
}

fn scan(text: &str, strict: bool) -> impl Iterator<Item = Result<Link<'_>, ParseLinksError>> {
    let mut rest = Scanner(text, strict);
    core::iter::from_fn(move || {
        if rest.0.is_empty() {
            return None;
        }
        let link = rest.link_and_comma();
        if link.is_err() {
            rest.0 = "";
        }
        Some(link)
    })
}

/// A link: its target and its attributes.
///
/// The attributes are still text, since each can be of two bytes only, and would take many times
/// that in a list.
#[derive(Clone, Copy)]
pub(crate) struct Link<'a> {
    pub(crate) target: &'a str,
    /// They are well-formed.
    attributes: &'a str,
}

impl<'a> Link<'a> {
    /// The value of the attribute's first occurrence.
    pub(crate) fn attribute(&self, name: &str) -> Option<Cow<'a, str>> {
        let mut rest = Scanner(self.attributes, false);
        while let Ok(Some((key, value))) = rest.attribute() {
            if key == name {
                return Some(unescape(value));
            }
        }
        None
    }

    /// Whether it says that who lists it has the target: it has no other context, and the relation
    /// is `hosts`, as it is without one (RFC 6690, sections 2.1 to 2.3).
    pub(crate) fn is_hosted(&self) -> bool {
        self.attribute("anchor").is_none()
            && self
                .attribute("rel")
                .is_none_or(|relations| relations.split(' ').any(|name| name == "hosts"))
    }
}

/// Whether a target is a URI or a reference (RFC 3986). One may have characters beyond ASCII, as the
/// percent-encoding is decoded (RFC 6690, section 2).
fn is_reference(target: &str) -> bool {
    let is_allowed = |c: char| match c {
        ' ' | '"' | '<' | '>' | '\\' | '^' | '`' | '{' | '|' | '}' => false,
        _ => !c.is_control(),
    };
    let mut encoded = target.split('%').skip(1);
    target.chars().all(is_allowed)
        && encoded.all(|rest| {
            let code = rest.get(..2).unwrap_or_default();
            code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

/// How the value of an attribute is there.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    None,
    Token,
    Quoted,
}

/// Whether the grammar has an attribute of this name with this value (RFC 6690, section 2).
fn is_parameter(name: &str, form: Form, value: &str) -> bool {
    // `parmname`, which one with a language has an asterisk after (RFC 5987, section 3.2.1).
    let is_name = |c: char| c.is_ascii_alphanumeric() || "!#$&+-.^_`|~".contains(c);
    let is_token = |c: char| c.is_ascii_graphic() && !"\",;\\".contains(c);
    // A reg-rel-type, or a URI.
    let is_relation = |text: &str| {
        let is_known = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-".contains(c);
        text.starts_with(|c: char| c.is_ascii_lowercase()) && text.chars().all(is_known)
            || text.contains(':') && is_reference(text)
    };
    let bare = name.strip_suffix('*').unwrap_or(name);
    if bare.is_empty() || !bare.chars().all(is_name) {
        return false;
    }
    if form == Form::Token && (value.is_empty() || !value.chars().all(is_token)) {
        return false;
    }
    match name {
        "rel" | "rev" | "rt" | "if" if form == Form::Quoted => {
            let mut types = value.split(' ').filter(|text| !text.is_empty());
            !value.is_empty()
                && !value.starts_with(' ')
                && !value.ends_with(' ')
                && types.all(is_relation)
        }
        "rel" | "rev" | "rt" | "if" => form == Form::Token && is_relation(value),
        "anchor" => form == Form::Quoted && is_reference(value),
        "title" => form == Form::Quoted,
        "type" => form != Form::None && value.contains('/'),
        "sz" => {
            form == Form::Token
                && value.bytes().all(|byte| byte.is_ascii_digit())
                && (value == "0" || !value.starts_with('0'))
        }
        "href" => false,
        "hreflang" | "media" => form != Form::None,
        _ => !name.ends_with('*') || form == Form::Token,
    }
}

/// A value without the backslashes that only a quoted one has.
fn unescape(value: &str) -> Cow<'_, str> {
    if !value.contains('\\') {
        return Cow::Borrowed(value);
    }
    let mut chars = value.chars();
    let next = || match chars.next()? {
        '\\' => chars.next(),
        other => Some(other),
    };
    Cow::Owned(core::iter::from_fn(next).collect())
}

/// What is left to read of CoRE Link Format (RFC 6690, section 2), and whether it has to be as the grammar
/// has it.
struct Scanner<'a>(&'a str, bool);

impl<'a> Scanner<'a> {
    fn eat(&mut self, expected: char) -> bool {
        match self.0.strip_prefix(expected) {
            Some(rest) => {
                self.0 = rest;
                true
            }
            None => false,
        }
    }

    fn expect(&mut self, expected: char) -> Result<(), ParseLinksError> {
        self.eat(expected)
            .then_some(())
            .ok_or(ParseLinksError::Format)
    }

    /// Everything before the first character `end` accepts, or all of it.
    fn until(&mut self, end: impl Fn(char) -> bool) -> &'a str {
        let (taken, rest) = self.0.split_at(self.0.find(end).unwrap_or(self.0.len()));
        self.0 = rest;
        taken
    }

    /// Reads a link, and the comma after it if another follows.
    fn link_and_comma(&mut self) -> Result<Link<'a>, ParseLinksError> {
        let link = self.link()?;
        if !self.0.is_empty() {
            self.expect(',')?;
            // The specification's own example has a space here, which RFC 6690 does not.
            if !self.1 {
                self.0 = self.0.trim_start_matches(' ');
            }
            if self.0.is_empty() {
                return Err(ParseLinksError::Format);
            }
        }
        Ok(link)
    }

    fn link(&mut self) -> Result<Link<'a>, ParseLinksError> {
        self.expect('<')?;
        let target = self.until(|c| c == '>');
        self.expect('>')?;
        if self.1 && !is_reference(target) {
            return Err(ParseLinksError::Format);
        }
        let start = self.0;
        while self.attribute()?.is_some() {}
        let (attributes, _) = start.split_at(start.len() - self.0.len());
        Ok(Link { target, attributes })
    }

    /// Reads the name and the value of an attribute, if there is another. The value is as it was
    /// sent, but for the quotes around it.
    fn attribute(&mut self) -> Result<Option<(&'a str, &'a str)>, ParseLinksError> {
        if !self.eat(';') {
            return Ok(None);
        }
        let name = self.until(|c| matches!(c, '=' | ';' | ',' | '"' | '<' | '>' | ' '));
        if name.is_empty() {
            return Err(ParseLinksError::Format);
        }
        let before = self.0;
        let value = if !self.eat('=') {
            ""
        } else if self.eat('"') {
            self.quoted()?
        } else {
            self.until(|c| matches!(c, ';' | ',' | '"' | '\\' | ' '))
        };
        let form = match before.strip_prefix('=') {
            None => Form::None,
            Some(quoted) if quoted.starts_with('"') => Form::Quoted,
            Some(_) => Form::Token,
        };
        if self.1 && !is_parameter(name, form, value) {
            return Err(ParseLinksError::Format);
        }
        Ok(Some((name, value)))
    }

    /// The rest of a quoted string whose opening quote was read.
    fn quoted(&mut self) -> Result<&'a str, ParseLinksError> {
        let text = self.0;
        let mut chars = text.char_indices();
        loop {
            match chars.next().ok_or(ParseLinksError::Format)? {
                (end, '"') => {
                    self.0 = chars.as_str();
                    return Ok(text.split_at(end).0);
                }
                (_, '\\') => {
                    chars.next().ok_or(ParseLinksError::Format)?;
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{string::ToString, vec};

    fn object(object: u16, version: Option<Version>) -> ObjectLink {
        let id = ObjectId::Object(object);
        ObjectLink { id, version }
    }

    fn instance(object: u16, instance: u16) -> ObjectLink {
        let id = ObjectId::Instance(object, instance);
        ObjectLink { id, version: None }
    }

    /// The payload Leshan 2.0.0-M18's demo client registers with.
    const LESHAN: &str = "</>;rt=\"oma.lwm2m\";ct=\"60 110 112 11542 11543\",</1/0>,</3>;ver=1.2,</3/0>,</6/0>,</3303>;ver=1.1,</3303/0>,</3442/0>";

    #[test]
    fn what_leshan_sends_is_read_and_written_the_same() {
        let links: ObjectLinks = LESHAN.parse().unwrap();
        let expected = ObjectLinks {
            alternate_path: None,
            content_formats: vec![60, 110, 112, 11542, 11543],
            objects: vec![
                instance(1, 0),
                object(3, Some(Version(1, 2))),
                instance(3, 0),
                instance(6, 0),
                object(3303, Some(Version(1, 1))),
                instance(3303, 0),
                instance(3442, 0),
            ],
        };
        assert_eq!(links, expected);
        assert_eq!(links.to_string(), LESHAN);
    }

    #[test]
    fn objects_are_found_under_an_alternate_path() {
        let text = "</lwm2m>;rt=\"oma.lwm2m\",</lwm2m/1/0>,</lwm2m/5>";
        let links: ObjectLinks = text.parse().unwrap();
        assert_eq!(links.alternate_path().unwrap().as_str(), "/lwm2m");
        assert_eq!(links.objects, [instance(1, 0), object(5, None)]);
        assert_eq!(links.to_string(), text);
    }

    #[test]
    fn the_root_needs_no_type() {
        // The example of LwM2M Core 1.1.1, section 6.2.1.
        let text =
            "</>;ct=110, </1/0>,</1/1>,</2/0>,</2/1>,</2/2>,</2/3>,</2/4>,</3/0>,</4/0>,</5>";
        let links: ObjectLinks = text.parse().unwrap();
        assert_eq!(links.content_formats, [110]);
        assert_eq!(links.alternate_path(), None);
        assert_eq!(links.objects.len(), 10);
        // The typed link is the root when there is both.
        let links: ObjectLinks = "</>;ct=110,</a>;rt=oma.lwm2m;ct=60,</a/3>".parse().unwrap();
        assert_eq!(links.content_formats, [60]);
        assert_eq!(links.objects, [object(3, None)]);
    }

    #[test]
    fn the_content_formats_may_be_on_another_link_than_the_alternate_path() {
        let links: ObjectLinks = "</>;ct=110,</a>;rt=\"oma.lwm2m\",</a/3>".parse().unwrap();
        assert_eq!(links.content_formats, [110]);
        assert_eq!(links.alternate_path().unwrap().as_str(), "/a");
    }

    #[test]
    fn an_alternate_path_may_hold_what_a_segment_may() {
        for path in ["/a", "/a/b-1", "/a:b@c", "/a;b=1,2", "/~!$&'()*+"] {
            let text = alloc::format!("<{path}>;rt=\"oma.lwm2m\",<{path}/3/0>");
            let links: ObjectLinks = text.parse().unwrap();
            assert_eq!(links.alternate_path().unwrap().as_str(), path);
            assert_eq!(links.objects, [instance(3, 0)]);
            assert_eq!(links.to_string(), text);
        }
        for path in ["", "a", "/", "//a", "/a%20b", "/a?b", "/a\"b"] {
            assert!(path.parse::<AlternatePath>().is_err(), "{path:?}");
        }
    }

    #[test]
    fn an_attribute_nobody_knows_may_hold_any_token() {
        // Of those with a meaning we do not use, a size may be of any length.
        for text in ["</3>;x=a<b=c>d;ver=1.1", "</3>;sz=99999999999;ver=1.1"] {
            let links: ObjectLinks = text.parse().unwrap();
            assert_eq!(links.objects, [object(3, Some(Version(1, 1)))]);
        }
    }

    #[test]
    fn a_space_may_follow_a_comma() {
        let links: ObjectLinks = "</1/0>, </5>".parse().unwrap();
        assert_eq!(links.objects, [instance(1, 0), object(5, None)]);
    }

    #[test]
    fn the_root_may_come_last_and_have_other_types() {
        let links: ObjectLinks = "</a/3/0>,</a>;rt=\"x oma.lwm2m\";ct=112".parse().unwrap();
        assert_eq!(links.objects, [instance(3, 0)]);
        assert_eq!(links.content_formats, [112]);
        // They are compared as text.
        let links: ObjectLinks = "</a/3/0>,</a>;rt=\"OMA.LWM2M\"".parse().unwrap();
        assert_eq!((links.objects.len(), links.alternate_path()), (0, None));
    }

    #[test]
    fn links_to_anything_but_objects_are_left_out() {
        let text = "</sensors/temp>;obs;title=\"a, \\\"b\\\"; <c>\",</3/0/1>,</3/0>,<coap://x/3/0>";
        let links: ObjectLinks = text.parse().unwrap();
        assert_eq!(links.objects, [instance(3, 0)]);
    }

    /// RFC 6690, sections 2.1 to 2.3.
    #[test]
    fn links_of_another_context_or_relation_are_left_out() {
        for (attributes, is_hosted) in [
            ("rel=hosts", true),
            ("rel=\"next hosts\"", true),
            ("rel=alternate", false),
            ("rel=\"next hostsx\"", false),
            ("rel=\"\"", false),
            ("anchor=\"/3/1\"", false),
            ("rel=hosts;anchor=\"coap://x\"", false),
        ] {
            // Also when the version cannot be read.
            for version in ["ver=1.0", "ver=x"] {
                let text = alloc::format!("</1/0>,</3>;{version};{attributes},</4/0>");
                let (links, left_out) = ObjectLinks::read(&text).unwrap();
                let is_there = links.objects.len() == 3 || !left_out.is_empty();
                assert_eq!(is_there, is_hosted, "{text}");
                assert!(links.objects.contains(&instance(4, 0)), "{text}");
            }
        }
        // The root is found by its type all the same.
        let text = "</lwm2m>;rt=\"oma.lwm2m\";rel=start,</lwm2m/3/0>";
        let links: ObjectLinks = text.parse().unwrap();
        assert_eq!(links.alternate_path().unwrap().as_str(), "/lwm2m");
        assert_eq!(links.objects, [instance(3, 0)]);
    }

    #[test]
    fn no_links_are_no_objects() {
        assert_eq!("".parse(), Ok(ObjectLinks::default()));
        assert_eq!(ObjectLinks::default().to_string(), "");
    }

    #[test]
    fn an_object_with_a_version_that_cannot_be_read_is_left_out_with_its_instances() {
        for version in [
            "=1.300",
            "=256.0",
            "=1",
            "=1.+1",
            "=1.0.1",
            "=\"1.0 \"",
            "=x",
            "=",
            "",
        ] {
            let text = alloc::format!(
                "</>;ct=110,</9/0>,</3/0>,</9>;ver{version},</9/1>,</10>;ver=1.1,</3>;ver=1.2"
            );
            let (links, left_out) = ObjectLinks::read(&text).unwrap();
            assert_eq!(text.parse(), Ok(links.clone()));
            let expected = [
                instance(3, 0),
                object(10, Some(Version(1, 1))),
                object(3, Some(Version(1, 2))),
            ];
            assert_eq!(links.objects, expected, "{version}");
            assert_eq!(links.content_formats, [110]);
            let expected = [
                ObjectId::Object(9),
                ObjectId::Instance(9, 0),
                ObjectId::Instance(9, 1),
            ];
            assert_eq!(left_out, expected, "{version}");
        }
    }

    #[test]
    fn several_objects_with_versions_that_cannot_be_read_are_left_out_in_any_order() {
        let text = "</30/0>,</9/0>,</30>;ver=x,</3/0>,</9>;ver=x,</20>;ver=1,</5/0>,</20/0>,</9/1>,</30/1>";
        let (links, mut left_out) = ObjectLinks::read(text).unwrap();
        assert_eq!(links.objects, [instance(3, 0), instance(5, 0)]);
        assert_eq!(links.to_string(), "</3/0>,</5/0>");
        left_out.sort_unstable();
        let expected = [
            ObjectId::Object(9),
            ObjectId::Object(20),
            ObjectId::Object(30),
            ObjectId::Instance(9, 0),
            ObjectId::Instance(9, 1),
            ObjectId::Instance(20, 0),
            ObjectId::Instance(30, 0),
            ObjectId::Instance(30, 1),
        ];
        assert_eq!(left_out, expected);
    }

    fn linked(text: &str, options: DecodeOptions<'_>) -> Result<Vec<(u16, u16)>, ParseLinksError> {
        linked_instances(text, options).collect()
    }

    #[test]
    fn the_instances_that_links_are_to_are_found_among_the_others() {
        let default = DecodeOptions::default();
        let text = "</3/0>;title=\"</4/4>, a\",</3>,</3/0/1>;gt=23,</9/9>,</3/0/11/0>,</1/2/>,\
                    </65535/65535>,<coap://x/5/0>,<//5/0>,<5/0>,</5/0?a>,</a/0>,</5/65536>,</>,<>";
        let expected = [(3, 0), (9, 9), (1, 2), (65535, 65535)];
        assert_eq!(linked(text, default), Ok(expected.into()));
        assert_eq!(linked("", default), Ok(Vec::new()));

        let root = "/lwm2m".parse().unwrap();
        let options = default.with_root(Some(&root));
        let text = "</lwm2m/3/0>,</9/9>,</lwm2m>,</lwm2m/3>,</lwm2m2/3>,</a/3/0>";
        assert_eq!(linked(text, options), Ok(vec![(3, 0), (9, 9)]));
    }

    /// RFC 6690, section 2.
    #[test]
    fn the_links_that_a_value_has_are_as_the_grammar_has_them() {
        for text in [
            "",
            "</3/0>",
            "</3303/0/5700>;gt=23",
            "<coap://a.example/b?c=d#e>;rel=next,<>;rt=\"oma.lwm2m  core.s\"",
            "</a%2Fb>;obs;sz=0;ct=\"0 60\";title=\"one, \\\"two\\\"\";if=urn:a:b",
            "</\u{e4}>;anchor=\"/b\";type=text/plain;title*=UTF-8''x;media=all;sz=12",
        ] {
            assert!(is_strict(text), "{text}");
        }
        for text in [
            "</3/0>, </1/0>",
            "</3/0>,",
            "</a b>",
            "</a%2>",
            "</a>;",
            "</a>;n\u{e4}me=1",
            "</a>;a@b=1",
            "</a>;*=1",
            "</a>;a=",
            "</a>;a=\u{e4}",
            "</a>;sz=x",
            "</a>;sz=012",
            "</a>;sz=\"1\"",
            "</a>;rt=Upper",
            "</a>;rt",
            "</a>;rt=\"\"",
            "</a>;rt=\" a\"",
            "</a>;anchor=/b",
            "</a>;title=one",
            "</a>;type=text",
            "</a>;href=/b",
            "</a>;media",
        ] {
            assert!(!is_strict(text), "{text}");
        }
        assert_eq!(
            linked("</3/0>, </1/0>", DecodeOptions::default()),
            Err(ParseLinksError::Format)
        );
        // A list of its own resources from a peer is read all the same.
        assert!(parse("</3/0>, </1/0>;sz=x").all(|link| link.is_ok()));
    }

    #[test]
    fn what_is_not_links_has_an_error_and_nothing_after_it() {
        let default = DecodeOptions::default();
        for text in ["not a link", "3:0", "</3/0", "</3/0>,", "</3/0>;gt=\"1"] {
            assert!(linked(text, default).is_err(), "{text}");
        }
        let mut links = linked_instances("</3/0>,x,</4/0>", default);
        assert_eq!(links.next(), Some(Ok((3, 0))));
        assert_eq!(links.next(), Some(Err(ParseLinksError::Format)));
        assert_eq!(links.next(), None);

        // Those to anything else count too.
        let options = default.with_max_values(2);
        assert_eq!(linked("</a>,</3/0>", options), Ok(vec![(3, 0)]));
        let mut links = linked_instances("</a>,</3/0>,</b>,</4/0>", options);
        assert_eq!(links.next(), Some(Ok((3, 0))));
        assert_eq!(links.next(), Some(Err(ParseLinksError::TooManyLinks)));
        assert_eq!(links.next(), None);
    }

    #[test]
    fn malformed_text_is_an_error() {
        use ParseLinksError::*;
        for (text, error) in [
            ("</3/0", Format),
            ("/3/0", Format),
            ("</3/0>,", Format),
            ("</3/0>;", Format),
            ("</3/0></4/0>", Format),
            ("</3>;ver=\"", Format),
            ("</3>;ver=\"1.0", Format),
            ("</3>;ver=\"1.0\\", Format),
            ("</>;rt=\"oma.lwm2m\";ct=\"60  110\"", ContentFormat),
            ("</>;rt=\"oma.lwm2m\";ct=65536", ContentFormat),
            ("</>;ct=+60", ContentFormat),
            ("</a/>;rt=\"oma.lwm2m\"", AlternatePath),
            ("</a b>;rt=\"oma.lwm2m\"", AlternatePath),
            ("</1>;rt=\"oma.lwm2m\"", AlternatePath),
            ("</a/1>;rt=\"oma.lwm2m\"", AlternatePath),
        ] {
            assert_eq!(text.parse::<ObjectLinks>(), Err(error), "{text:?}");
        }
    }

    #[test]
    fn a_payload_cut_or_changed_anywhere_never_panics() {
        for at in 0..LESHAN.len() {
            let _ = LESHAN[..at].parse::<ObjectLinks>();
            for byte in ["\"", "\\", "<", ">", ";", ",", "=", "é"] {
                let mut text = LESHAN.to_string();
                text.replace_range(at..=at, byte);
                let _ = text.parse::<ObjectLinks>();
            }
        }
    }
}
