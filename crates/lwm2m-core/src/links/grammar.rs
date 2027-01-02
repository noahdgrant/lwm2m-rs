//! What the grammar of CoRE Link Format has in a link (RFC 6690, section 2).

use core::{net::Ipv6Addr, ops::RangeInclusive};

/// How the value of an attribute is there.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
    None,
    Token,
    Quoted,
}

/// Whether the grammar has an attribute of this name with this value. That of a quoted string is as it
/// was sent, without the quotes.
pub(super) fn is_parameter(name: &str, form: Form, value: &str) -> bool {
    let is_token = |c: char| c.is_ascii_graphic() && !"\",;\\".contains(c);
    if !is_some(name.strip_suffix('*').unwrap_or(name), is_attribute) {
        return false;
    }
    let is_well_formed = match form {
        Form::None => true,
        Form::Token => is_some(value, is_token),
        Form::Quoted => is_quoted(value),
    };
    if !is_well_formed {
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
        "type" => form != Form::None && is_media_type(value),
        "sz" => {
            form == Form::Token
                && value.bytes().all(|byte| byte.is_ascii_digit())
                && (value == "0" || !value.starts_with('0'))
        }
        "href" => false,
        "hreflang" => form == Form::Token && is_language(value),
        "media" => form != Form::None,
        _ => !name.ends_with('*') || form == Form::Token && is_extended(value),
    }
}

fn is_some(text: &str, is_allowed: impl Fn(char) -> bool) -> bool {
    !text.is_empty() && text.chars().all(is_allowed)
}

/// An `attr-char` (RFC 5987, section 3.2.1).
fn is_attribute(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$&+-.^_`|~".contains(c)
}

/// What is between the quotes of a quoted string (RFC 2616, section 2.2): no control characters, but
/// for a tab, a line that goes on with a space, and what a backslash is before.
fn is_quoted(text: &str) -> bool {
    let mut rest = text.chars();
    while let Some(c) = rest.next() {
        let is_allowed = match c {
            '\\' => rest.next().is_some_and(|c| c.is_ascii()),
            '\r' => rest.next() == Some('\n') && rest.next().is_some_and(|c| " \t".contains(c)),
            '\t' => true,
            _ => !c.is_ascii_control(),
        };
        if !is_allowed {
            return false;
        }
    }
    true
}

/// A `reg-rel-type`, or a URI.
fn is_relation(text: &str) -> bool {
    let is_known = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-".contains(c);
    text.starts_with(|c: char| c.is_ascii_lowercase()) && text.chars().all(is_known) || is_uri(text)
}

/// RFC 4288, section 4.2.
fn is_media_type(text: &str) -> bool {
    let is_name = |text: &str| {
        let is_allowed = |c: char| c.is_ascii_alphanumeric() || "!#$&.+-^_".contains(c);
        text.len() <= 127 && is_some(text, is_allowed)
    };
    (text.split_once('/')).is_some_and(|(of, kind)| is_name(of) && is_name(kind))
}

/// An `ext-value` (RFC 5987, section 3.2.1).
fn is_extended(text: &str) -> bool {
    let mut parts = text.splitn(3, '\'');
    let (Some(charset), Some(language), Some(value)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    is_some(charset, |c| {
        c.is_ascii_alphanumeric() || "!#$%&+-^_`{}~".contains(c)
    }) && (language.is_empty() || is_language(language))
        && is_encoded(value, is_attribute)
}

/// A `Language-Tag` (RFC 5646, section 2.1).
fn is_language(text: &str) -> bool {
    /// Those that are not as the rest.
    const IRREGULAR: [&str; 17] = [
        "en-GB-oed",
        "i-ami",
        "i-bnn",
        "i-default",
        "i-enochian",
        "i-hak",
        "i-klingon",
        "i-lux",
        "i-mingo",
        "i-navajo",
        "i-pwn",
        "i-tao",
        "i-tay",
        "i-tsu",
        "sgn-BE-FR",
        "sgn-BE-NL",
        "sgn-CH-DE",
    ];
    if IRREGULAR.iter().any(|tag| tag.eq_ignore_ascii_case(text)) {
        return true;
    }
    let is = |tag: &str, length: RangeInclusive<usize>, of: fn(&u8) -> bool| {
        length.contains(&tag.len()) && tag.as_bytes().iter().all(of)
    };
    let (letter, digit, either) = (
        u8::is_ascii_alphabetic,
        u8::is_ascii_digit,
        u8::is_ascii_alphanumeric,
    );
    let is_private = |tag: &str| tag.eq_ignore_ascii_case("x");
    let mut rest = text.split('-').peekable();
    if let Some(language) = rest.next_if(|tag| !is_private(tag)) {
        if !is(language, 2..=8, letter) {
            return false;
        }
        let extended = if language.len() <= 3 { 3 } else { 0 };
        for _ in 0..extended {
            rest.next_if(|tag| is(tag, 3..=3, letter));
        }
        // A script, and a region.
        rest.next_if(|tag| is(tag, 4..=4, letter));
        rest.next_if(|tag| is(tag, 2..=2, letter) || is(tag, 3..=3, digit));
        let is_variant = |tag: &str| {
            is(tag, 5..=8, either) || is(tag, 4..=4, either) && tag.as_bytes()[0].is_ascii_digit()
        };
        while rest.next_if(|tag| is_variant(tag)).is_some() {}
        while (rest.next_if(|tag| is(tag, 1..=1, either) && !is_private(tag))).is_some() {
            if rest.next_if(|tag| is(tag, 2..=8, either)).is_none() {
                return false;
            }
            while rest.next_if(|tag| is(tag, 2..=8, either)).is_some() {}
        }
    }
    match rest.next() {
        None => true,
        Some(tag) => {
            is_private(tag) && rest.peek().is_some() && rest.all(|tag| is(tag, 1..=8, either))
        }
    }
}

/// Whether all of it is allowed, or percent-encoded.
fn is_encoded(text: &str, is_allowed: impl Fn(char) -> bool) -> bool {
    let mut parts = text.split('%');
    parts.next().unwrap_or_default().chars().all(&is_allowed)
        && parts.all(|part| {
            let code = part.as_bytes().get(..2);
            code.is_some_and(|code| code.iter().all(u8::is_ascii_hexdigit))
                && part.chars().skip(2).all(&is_allowed)
        })
}

/// A URI or a reference (RFC 3986, appendix A). One may have characters beyond ASCII, as the
/// percent-encoding is decoded (RFC 6690, section 2).
pub(super) fn is_reference(text: &str) -> bool {
    let first = text.split(['/', '?', '#']).next().unwrap_or_default();
    // What has a colon in its first segment has a scheme (section 4.2).
    if first.contains(':') {
        is_uri(text)
    } else {
        is_relative(text)
    }
}

fn is_uri(text: &str) -> bool {
    let is_scheme = |c: char| c.is_ascii_alphanumeric() || "+-.".contains(c);
    text.split_once(':').is_some_and(|(scheme, rest)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme.chars().all(is_scheme)
            && is_relative(rest)
    })
}

/// What a URI has after its scheme.
fn is_relative(text: &str) -> bool {
    let is_in_path = |c: char| is_in_host(c) || ":@/".contains(c);
    let is_after = |c: char| is_in_path(c) || c == '?';
    let (text, fragment) = text.split_once('#').unwrap_or((text, ""));
    let (text, query) = text.split_once('?').unwrap_or((text, ""));
    let (authority, path) = match text.strip_prefix("//") {
        Some(rest) => rest.split_at(rest.find('/').unwrap_or(rest.len())),
        None => ("", text),
    };
    is_authority(authority)
        && is_encoded(path, is_in_path)
        && is_encoded(query, is_after)
        && is_encoded(fragment, is_after)
}

/// What the name of a host may have: `unreserved` and `sub-delims`.
fn is_in_host(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || "-._~!$&'()*+,;=".contains(c)
        || !c.is_ascii() && !c.is_control() && !c.is_whitespace()
}

fn is_authority(text: &str) -> bool {
    let (user, host) = text.split_once('@').unwrap_or(("", text));
    // The colons of an address are all before its bracket.
    let end = host.rfind(']').map_or(0, |end| end + 1);
    let (host, port) = match host[end..].split_once(':') {
        Some((name, port)) => (&host[..end + name.len()], port),
        None => (host, ""),
    };
    let literal = host.strip_prefix('[').and_then(|it| it.strip_suffix(']'));
    is_encoded(user, |c| is_in_host(c) || c == ':')
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && match literal {
            Some(address) => address.parse::<Ipv6Addr>().is_ok() || is_future(address),
            None => is_encoded(host, is_in_host),
        }
}

/// An `IPvFuture`.
fn is_future(text: &str) -> bool {
    let rest = text.strip_prefix(['v', 'V']);
    rest.and_then(|rest| rest.split_once('.'))
        .is_some_and(|(version, address)| {
            is_some(version, |c| c.is_ascii_hexdigit())
                && is_some(address, |c| c.is_ascii() && (is_in_host(c) || c == ':'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_is_as_the_grammar_of_uris_has_it() {
        for text in [
            "",
            "/",
            "/a//b",
            "a/b:c",
            "./1:b",
            "?a=b?/c",
            "#a?/",
            "/a;b=1,2@:c",
            "coap:",
            "coap+tcp://a.example:1/b?c#d",
            "//a:b@c:",
            "http://[2001:db8::1]:80/",
            "http://u@[::ffff:192.0.2.1]",
            "http://[v1F.a:b]/",
            "urn:oma:lwm2m:oma:3",
            "/\u{e4}%2f",
            "//%41",
        ] {
            assert!(is_reference(text), "{text}");
        }
        for text in [
            "/a[0]",
            "a#b#c",
            "1:b",
            ":b",
            "a_b:c",
            "http://[zz]/",
            "http://[::1",
            "http://::1/",
            "http://[::1]a/",
            "http://a[::1]/",
            "http://[v.a]/",
            "http://[v1.]/",
            "http://a:b/",
            "http://a@b@c/",
            "?a[",
            "#[",
            "/a b",
            "/a\\b",
            "/a\0",
            "/a\u{85}",
            "/a%2",
            "/a%2g",
            "/a%\u{e4}",
        ] {
            assert!(!is_reference(text), "{text}");
        }
    }

    #[test]
    fn a_language_is_as_the_grammar_of_its_tags_has_it() {
        for text in [
            "en",
            "de-CH",
            "zh-cmn-Hans-CN",
            "sl-rozaj-biske-1994",
            "es-419",
            "en-a-bbb-cc-x-d",
            "x-whatever",
            "I-Klingon",
        ] {
            assert!(is_language(text), "{text}");
        }
        for text in [
            "",
            "e",
            "en-",
            "-en",
            "e1",
            "en_GB",
            "en-a",
            "x",
            "en-x",
            "en-DE-Latn",
            "i-a",
            "abcdefghi",
        ] {
            assert!(!is_language(text), "{text}");
        }
    }
}
