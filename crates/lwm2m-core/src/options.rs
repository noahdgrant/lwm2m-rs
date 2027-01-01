//! Which options of a CoAP message are understood, and what becomes of the others (RFC 7252, section
//! 5.4).

use core::ops::RangeInclusive;

use coap_lite::{CoapOption, Packet};

/// Request-Tag (RFC 9175, section 3.2), which coap-lite has no name for. It tells the blocks of
/// one request from those of another to the same resource.
pub(crate) const REQUEST_TAG: CoapOption = CoapOption::Unknown(292);

/// Echo (RFC 9175, section 2.2), which coap-lite has no name for either. It shows that a request was
/// made after the response that had the same value.
///
/// LwM2M Transport 1.1.1 cites the draft of June 2018, draft-ietf-core-echo-request-tag-02. There
/// neither option has a number yet, and the value of this one has 4 to 40 bytes. The numbers and the
/// lengths here are those of the RFC.
pub const ECHO: CoapOption = CoapOption::Unknown(252);

/// What an option may be like.
struct Rule {
    /// How many bytes its value has.
    length: RangeInclusive<usize>,
    repeatable: bool,
}

/// The rule for an option that is understood in a request, or else in a response. One that is not
/// defined for the message it is in counts as not understood (RFC 7252, section 5.4).
///
/// If-Match and If-None-Match are not here, as nothing heeds them.
fn rule(number: u16, in_request: bool) -> Option<Rule> {
    let (length, repeatable) = match CoapOption::from(number) {
        // RFC 7252, section 5.10.
        CoapOption::UriHost if in_request => (1..=255, false),
        CoapOption::UriPort if in_request => (0..=2, false),
        CoapOption::UriPath | CoapOption::UriQuery if in_request => (0..=255, true),
        CoapOption::Accept if in_request => (0..=2, false),
        CoapOption::ProxyUri if in_request => (1..=1034, false),
        CoapOption::ProxyScheme if in_request => (1..=255, false),
        // A response has one at most (section 5.10.6.1).
        CoapOption::ETag => (1..=8, in_request),
        CoapOption::LocationPath | CoapOption::LocationQuery => (0..=255, true),
        CoapOption::ContentFormat => (0..=2, false),
        CoapOption::MaxAge => (0..=4, false),
        // RFC 7641, section 2.
        CoapOption::Observe => (0..=3, false),
        // RFC 7959, sections 2.1 and 4.
        CoapOption::Block1 | CoapOption::Block2 => (0..=3, false),
        CoapOption::Size1 | CoapOption::Size2 => (0..=4, false),
        ECHO => (1..=40, false),
        REQUEST_TAG => (0..=8, true),
        _ => return None,
    };
    Some(Rule { length, repeatable })
}

/// The options that say where something is, but for Location-Path and Location-Query. They are reserved,
/// and nothing says yet what they mean (RFC 7252, section 5.10.7).
const RESERVED_LOCATION: [u16; 4] = [128, 132, 136, 140];

/// One of those that is there with a location, which then cannot be told.
fn not_supported(packet: &Packet) -> Option<u16> {
    let has = |number: &u16| packet.get_option(CoapOption::from(*number)).is_some();
    let mut location = [CoapOption::LocationPath, CoapOption::LocationQuery].map(u16::from);
    let has_location = location.iter_mut().any(|number| has(number));
    let mut reserved = RESERVED_LOCATION.into_iter();
    reserved.find(|number| has_location && has(number))
}

/// Whether an option has to be understood (RFC 7252, section 5.4.6).
fn is_critical(number: u16) -> bool {
    number % 2 == 1
}

fn is_request(packet: &Packet) -> bool {
    // Not the variants of MessageClass, which has no names for newer codes.
    matches!(u8::from(packet.header.code), 1..=31)
}

/// Checks the options of a message. An option with a length that it may not have, and each one too
/// many, is as one that is not understood (RFC 7252, sections 5.4.3 and 5.4.5). Section 5.4.3 says so
/// of requests only, and nothing of responses, where the same is done.
///
/// Fails with the number of the first critical option that is not understood. The elective ones that
/// are wrong are taken out, so that whoever reads the message need not look. Those with an unknown
/// number stay: they may tell one request in blocks from another.
///
/// A request with a location that has a part which is not supported fails too, though that option is
/// elective (section 5.10.7). Nobody answers a response, so one is as if it had no location.
pub(crate) fn check(packet: &mut Packet) -> Result<(), u16> {
    let in_request = is_request(packet);
    let not_supported = not_supported(packet);
    if in_request && let Some(number) = not_supported {
        return Err(number);
    }
    let mut is_clean = not_supported.is_none();
    for (&number, values) in packet.options() {
        let is_right = match rule(number, in_request) {
            Some(rule) => {
                (rule.repeatable || values.len() <= 1)
                    && values
                        .iter()
                        .all(|value| rule.length.contains(&value.len()))
            }
            None if is_critical(number) => false,
            None => true,
        };
        if !is_right && is_critical(number) {
            return Err(number);
        }
        is_clean &= is_right;
    }
    if !is_clean {
        // An option cannot be removed from a packet: it would be there with no value.
        let mut clean = Packet::new();
        clean.header = packet.header.clone();
        clean.set_token(packet.get_token().to_vec());
        clean.payload = core::mem::take(&mut packet.payload);
        for (&number, values) in packet.options() {
            let option = CoapOption::from(number);
            if not_supported.is_some()
                && matches!(option, CoapOption::LocationPath | CoapOption::LocationQuery)
            {
                continue;
            }
            let rule = rule(number, in_request);
            let most = match &rule {
                Some(rule) if !rule.repeatable => 1,
                _ => usize::MAX,
            };
            // One too many stays so when the first is wrong.
            for value in values.iter().take(most) {
                if (rule.as_ref()).is_none_or(|rule| rule.length.contains(&value.len())) {
                    clean.add_option(CoapOption::from(number), value.clone());
                }
            }
        }
        *packet = clean;
    }
    Ok(())
}

/// The first value of an option, if it has a length that it may have. For a message that may not have
/// been [checked](check).
pub(crate) fn first(packet: &Packet, option: CoapOption) -> Option<&[u8]> {
    let value = packet.get_first_option(option)?;
    let rule = rule(option.into(), is_request(packet))?;
    rule.length.contains(&value.len()).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};
    use coap_lite::{MessageClass, RequestType, ResponseType};

    const GET: MessageClass = MessageClass::Request(RequestType::Get);
    const CONTENT: MessageClass = MessageClass::Response(ResponseType::Content);

    /// What is left of an option with values of these lengths, as their places (`u8::MAX` for an empty
    /// one), or the option that is not understood.
    fn left(code: MessageClass, number: u16, lengths: &[usize]) -> Result<Vec<u8>, u16> {
        let mut packet = Packet::new();
        packet.header.code = code;
        packet.set_token(vec![7; 3]);
        packet.payload = vec![8; 5];
        packet.add_option(CoapOption::Unknown(65000), vec![9]);
        for (place, length) in (0..).zip(lengths) {
            packet.add_option(CoapOption::from(number), vec![place; *length]);
        }
        check(&mut packet)?;
        // Whatever becomes of the option, the rest stays.
        assert_eq!(packet.header.code, code);
        assert_eq!(packet.get_token(), [7; 3]);
        assert_eq!(packet.payload, [8; 5]);
        assert!(packet.get_option(CoapOption::Unknown(65000)).is_some());
        let values = packet.get_option(CoapOption::from(number));
        // It is not there with no value, which would look as if it were.
        assert!(values.is_none_or(|values| !values.is_empty()));
        let values = values.into_iter().flatten();
        Ok(values
            .map(|value| value.first().copied().unwrap_or(u8::MAX))
            .collect())
    }

    #[test]
    fn an_option_has_the_lengths_and_is_there_as_often_as_the_rfcs_say() {
        // The number, the least and the largest length, whether it may be repeated, and where it is
        // understood: RFC 7252, table 4, RFC 7641, table 1, RFC 7959, tables 1 and 2, and RFC 9175,
        // tables 1 and 2.
        for (number, least, most, repeatable, codes) in [
            (3, 1, 255, false, &[GET][..]),
            (4, 1, 8, true, &[GET]),
            (4, 1, 8, false, &[CONTENT]),
            (6, 0, 3, false, &[GET, CONTENT]),
            (7, 0, 2, false, &[GET]),
            (8, 0, 255, true, &[CONTENT]),
            (11, 0, 255, true, &[GET]),
            (12, 0, 2, false, &[GET, CONTENT]),
            (14, 0, 4, false, &[CONTENT]),
            (15, 0, 255, true, &[GET]),
            (17, 0, 2, false, &[GET]),
            (20, 0, 255, true, &[CONTENT]),
            (23, 0, 3, false, &[GET, CONTENT]),
            (27, 0, 3, false, &[GET, CONTENT]),
            (28, 0, 4, false, &[GET, CONTENT]),
            (35, 1, 1034, false, &[GET]),
            (39, 1, 255, false, &[GET]),
            (60, 0, 4, false, &[GET, CONTENT]),
            (252, 1, 40, false, &[GET, CONTENT]),
            (292, 0, 8, true, &[GET]),
        ] {
            for &code in codes {
                let is = |lengths: &[usize]| left(code, number, lengths);
                let first = |length| vec![if length == 0 { u8::MAX } else { 0 }];
                assert_eq!(is(&[least]), Ok(first(least)), "{number}");
                assert_eq!(is(&[most]), Ok(first(most)), "{number}");
                // An odd one is critical.
                let ignored = |left: Vec<u8>| match number % 2 {
                    0 => Ok(left),
                    _ => Err(number),
                };
                assert_eq!(is(&[most + 1]), ignored(vec![]), "{number}");
                if least > 0 {
                    assert_eq!(is(&[least - 1]), ignored(vec![]), "{number}");
                }
                if repeatable {
                    assert_eq!(is(&[most, most]), Ok(vec![0, 1]), "{number}");
                    assert_eq!(is(&[most, most + 1, most]), ignored(vec![0, 2]), "{number}");
                } else {
                    assert_eq!(is(&[most, most]), ignored(vec![0]), "{number}");
                    // The second is one too many also when the first is wrong.
                    assert_eq!(is(&[most + 1, most]), ignored(vec![]), "{number}");
                }
            }
        }
    }

    #[test]
    fn a_critical_option_is_understood_only_where_it_is_defined() {
        for number in [3, 7, 11, 15, 17, 35, 39] {
            assert_eq!(left(CONTENT, number, &[1]), Err(number));
        }
        // If-Match, If-None-Match, OSCORE and one that nobody knows.
        for number in [1, 5, 9, 65001] {
            for code in [GET, CONTENT] {
                assert_eq!(left(code, number, &[0]), Err(number));
            }
        }
        // No-Response, which is elective.
        assert_eq!(left(GET, 258, &[1, 1]), Ok(vec![0, 1]));
    }

    #[test]
    fn a_location_with_a_part_that_is_not_supported_is_none() {
        for number in [128, 132, 136, 140] {
            for location in [CoapOption::LocationPath, CoapOption::LocationQuery] {
                let with = |code| {
                    let mut packet = Packet::new();
                    packet.header.code = code;
                    packet.add_option(location, b"rd".to_vec());
                    packet.add_option(CoapOption::Unknown(number), vec![1]);
                    packet.payload = vec![8; 5];
                    let checked = check(&mut packet);
                    (packet, checked)
                };
                assert_eq!(with(GET).1, Err(number));
                let (response, checked) = with(CONTENT);
                assert_eq!(checked, Ok(()));
                assert!(response.get_option(location).is_none());
                assert_eq!(response.payload, [8; 5]);
            }
            // Without a location, and next to another number, it is any other option.
            for code in [GET, CONTENT] {
                assert_eq!(left(code, number, &[1]), Ok(vec![0]));
            }
        }
        for code in [GET, CONTENT] {
            let mut packet = Packet::new();
            packet.header.code = code;
            packet.add_option(CoapOption::LocationPath, b"rd".to_vec());
            packet.add_option(CoapOption::Unknown(144), vec![1]);
            assert_eq!(check(&mut packet), Ok(()));
            assert!(packet.get_option(CoapOption::LocationPath).is_some());
        }
    }

    #[test]
    fn a_method_without_a_name_is_a_request_too() {
        assert_eq!(left(MessageClass::Reserved(8), 11, &[1]), Ok(vec![0]));
    }
}
