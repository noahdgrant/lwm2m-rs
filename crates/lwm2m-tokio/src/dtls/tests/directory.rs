//! Authorities that may only sign for some directory names. This needs the patch at the end of the
//! workspace's Cargo.toml: `without_patch` has what holds without it.

use PeerRejected::{BadCertificate, CertificateUnknown};
use dtls::{PeerRejected, PeerVerifier};
use lwm2m_core::{
    bootstrap::{CertificateUsage, Matching},
    registration::ProtocolVersion,
};

use super::{
    authorities::{
        certificate, chain, checks, client_says, middle, parts, root, server_says, trusted,
    },
    raw_public_keys::{HERE, alert},
    *,
};
use crate::keys::{
    Attribute, COMMON_NAME, COUNTRY, DIRECTORY_NAME, DNS_NAME, DOMAIN_COMPONENT, IA5_STRING,
    ORGANIZATION, ORGANIZATIONAL_UNIT, PRINTABLE_STRING, SEQUENCE, TELETEX_STRING, Template,
    UTF8_STRING, directory_name, tlv,
};

pub(super) const DEVICE_1: (u8, &[u8]) = (DNS_NAME, b"1.factory.example");
/// DNS names have to be constrained too, as they do not count otherwise.
pub(super) const FACTORY: (u8, &[u8]) = (DNS_NAME, b"factory.example");

const C: Attribute<'_> = (COUNTRY, PRINTABLE_STRING, b"DE");
pub(super) const O: Attribute<'_> = (ORGANIZATION, UTF8_STRING, b"Factory");
pub(super) const OTHER_O: Attribute<'_> = (ORGANIZATION, UTF8_STRING, b"Other");
pub(super) const CN: Attribute<'_> = (COMMON_NAME, UTF8_STRING, b"device");

pub(super) fn only(authority: Template, name: &[u8]) -> Template {
    authority.constrained(&[FACTORY, (DIRECTORY_NAME, name)], &[])
}

pub(super) fn not(authority: Template, name: &[u8]) -> Template {
    authority.constrained(&[FACTORY], &[(DIRECTORY_NAME, name)])
}

/// A device with this name.
pub(super) fn device(name: &[u8]) -> Template {
    Template::new("", &DEVICE).called(name).names(&[DEVICE_1])
}

pub(super) fn says(leaf: &Template, middle: &Template) -> Result<(), PeerRejected> {
    server_says(checks(), &chain(leaf, middle)).map(drop)
}

/// The same when it is the trusted authority that has the constraints.
pub(super) fn says_below(root: Template, chain: &[Vec<u8>]) -> Result<(), PeerRejected> {
    let root = certificate(root.self_signed(&P384));
    let checks = CertificateChecks::new().with_authority(root).unwrap();
    server_says(checks, chain).map(drop)
}

/// Whether a name can be signed for by one that may sign for `base` only, and by one that may sign
/// for all but `base`. Neither is so when they cannot be compared.
fn compared(name: &[&[Attribute<'_>]], base: &[&[Attribute<'_>]]) -> (bool, bool) {
    let base = directory_name(base);
    let subject = device(&directory_name(name));
    let refused = |result: Result<(), PeerRejected>| {
        if let Err(why) = result {
            assert_eq!(why, CertificateUnknown);
        }
        result.is_ok()
    };
    let result =
        [only(middle(), &base), not(middle(), &base)].map(|it| refused(says(&subject, &it)));
    // By the trusted authority itself it is the same, and for a name in the Subject Alternative Name.
    let direct = [subject.signed_by("root", &P384)];
    let with_root = [only(root(), &base), not(root(), &base)];
    assert_eq!(with_root.map(|it| refused(says_below(it, &direct))), result);
    let name = directory_name(name);
    let names = [DEVICE_1, (DIRECTORY_NAME, &name)];
    let named = Template::new("", &DEVICE).names(&names);
    let between = [only(middle(), &base), not(middle(), &base)];
    assert_eq!(between.map(|it| refused(says(&named, &it))), result);
    (result[0], result[1])
}

const SAME: (bool, bool) = (true, false);
const DIFFERENT: (bool, bool) = (false, true);
const UNKNOWN: (bool, bool) = (false, false);

#[test]
fn an_authority_signs_only_for_the_directory_names_below_its_own() {
    for (name, base, expected) in [
        (&[&[C][..], &[O], &[CN]][..], &[&[C][..], &[O]][..], SAME),
        (&[&[C], &[O]], &[&[C], &[O]], SAME),
        // Every name is below the empty one.
        (&[&[C], &[O]], &[], SAME),
        (&[&[C], &[OTHER_O], &[CN]], &[&[C], &[O]], DIFFERENT),
        // It has less than the constraint, or the same in another place.
        (&[&[C]], &[&[C], &[O]], DIFFERENT),
        (&[&[O], &[C]], &[&[C], &[O]], DIFFERENT),
        (&[&[CN], &[O]], &[&[O]], DIFFERENT),
        // Several attributes that belong together are in the order of DER, whoever writes them.
        (&[&[O, C], &[CN]], &[&[C, O]], SAME),
        (&[&[C, O]], &[&[C]], DIFFERENT),
        (&[&[C]], &[&[C, O]], DIFFERENT),
        // When one of them differs, they could still be the same in another order.
        (&[&[C, OTHER_O]], &[&[C, O]], UNKNOWN),
        // Two of one type are the same only when both are.
        (&[&[O, OTHER_O]], &[&[O, OTHER_O]], SAME),
        (
            &[&[O, OTHER_O]],
            &[&[O, (ORGANIZATION, UTF8_STRING, b"More")]],
            UNKNOWN,
        ),
        // X.501 allows no such name, and nobody says whether these are the same.
        (
            &[&[O, (ORGANIZATION, UTF8_STRING, b"FACTORY")]],
            &[&[O, OTHER_O]],
            UNKNOWN,
        ),
    ] {
        assert_eq!(compared(name, base), expected, "{name:?} {base:?}");
    }
}

#[test]
fn text_is_compared_without_its_type_its_case_and_its_spaces() {
    const TELEPHONE: &[u8] = &[0x55, 4, 20];
    const INTEGER: u8 = 2;
    let text = |attribute, one: (u8, &[u8]), other: (u8, &[u8])| {
        let [one, other] = [one, other].map(|(tag, value)| (attribute, tag, value));
        compared(&[&[one], &[CN]], &[&[other]])
    };
    let unit = |one, other| text(ORGANIZATIONAL_UNIT, one, other);
    let mueller = "Müller".as_bytes();
    for (one, other, expected) in [
        (
            (UTF8_STRING, &b"A Unit"[..]),
            (PRINTABLE_STRING, &b"A Unit"[..]),
            SAME,
        ),
        (
            (UTF8_STRING, b"a UNIT"),
            (PRINTABLE_STRING, b"A Unit"),
            SAME,
        ),
        (
            (UTF8_STRING, b"  A\t\n Unit "),
            (UTF8_STRING, b"A Unit"),
            SAME,
        ),
        // Control characters should not be there.
        (
            (UTF8_STRING, b"A Un\0it\x7F"),
            (IA5_STRING, b"A Unit"),
            UNKNOWN,
        ),
        ((UTF8_STRING, b""), (UTF8_STRING, b" "), SAME),
        ((UTF8_STRING, b"AUnit"), (UTF8_STRING, b"A Unit"), DIFFERENT),
        (
            (UTF8_STRING, b"A Unit 2"),
            (UTF8_STRING, b"A Unit"),
            DIFFERENT,
        ),
        // What is not of ASCII can be written in several ways.
        ((UTF8_STRING, mueller), (UTF8_STRING, mueller), SAME),
        (
            (UTF8_STRING, mueller),
            (UTF8_STRING, "MÜLLER".as_bytes()),
            UNKNOWN,
        ),
        (
            (UTF8_STRING, mueller),
            (UTF8_STRING, "Mu\u{308}ller".as_bytes()),
            UNKNOWN,
        ),
        ((UTF8_STRING, "Ａ".as_bytes()), (UTF8_STRING, b"A"), UNKNOWN),
        // Nobody says what its characters are.
        (
            (TELETEX_STRING, b"A Unit"),
            (TELETEX_STRING, b"A Unit"),
            SAME,
        ),
        (
            (TELETEX_STRING, b"A Unit"),
            (UTF8_STRING, b"A Unit"),
            UNKNOWN,
        ),
        (
            (TELETEX_STRING, b"A Unit"),
            (TELETEX_STRING, b"B Unit"),
            UNKNOWN,
        ),
        ((INTEGER, &[1]), (INTEGER, &[2]), UNKNOWN),
    ] {
        assert_eq!(unit(one, other), expected, "{one:?} {other:?}");
        assert_eq!(unit(other, one), expected, "{other:?} {one:?}");
    }
    // The spaces of a domain count (RFC 5280, section 7.3).
    let domain = |one, other| text(DOMAIN_COMPONENT, (IA5_STRING, one), (IA5_STRING, other));
    assert_eq!(domain(b"Example", b"eXAMPLE"), SAME);
    assert_eq!(domain(b"Example", b"Other"), DIFFERENT);
    // Some do not count them, so nobody can be sure of these.
    assert_eq!(domain(b"Example ", b"Example"), UNKNOWN);
    assert_eq!(domain(b"Example", b"Example "), UNKNOWN);
    // It is not known how others are compared.
    let telephone = |one, other| {
        text(
            TELEPHONE,
            (PRINTABLE_STRING, one),
            (PRINTABLE_STRING, other),
        )
    };
    assert_eq!(telephone(b"+1 555", b"+1 555"), SAME);
    assert_eq!(telephone(b"+1 555", b"+1-555"), UNKNOWN);
    // What is surely different is so whatever is beside it.
    let known = (TELEPHONE, PRINTABLE_STRING, &b"1"[..]);
    let other = (TELEPHONE, PRINTABLE_STRING, &b"2"[..]);
    assert_eq!(
        compared(&[&[known], &[O]], &[&[other], &[OTHER_O]]),
        DIFFERENT
    );
}

#[test]
fn each_name_of_a_certificate_has_to_be_allowed() {
    let [ours, other] = [O, OTHER_O].map(|name| directory_name(&[&[name], &[CN]]));
    let base = directory_name(&[&[O]]);
    let with = |subject: &[u8], names: &[&[u8]]| {
        let names = names.iter().map(|name| (DIRECTORY_NAME, *name));
        let names: Vec<_> = std::iter::once(DEVICE_1).chain(names).collect();
        Template::new("", &DEVICE).called(subject).names(&names)
    };
    let may = only(middle(), &base);
    assert_eq!(says(&with(&ours, &[&ours, &ours]), &may), Ok(()));
    assert_eq!(
        says(&with(&ours, &[&ours, &other]), &may),
        Err(CertificateUnknown)
    );
    assert_eq!(says(&with(&other, &[&ours]), &may), Err(CertificateUnknown));
    let may_not = not(middle(), &base);
    assert_eq!(says(&with(&other, &[&other]), &may_not), Ok(()));
    assert_eq!(
        says(&with(&other, &[&other, &ours]), &may_not),
        Err(CertificateUnknown)
    );
    assert_eq!(
        says(&with(&ours, &[&other]), &may_not),
        Err(CertificateUnknown)
    );

    // An empty subject is no name.
    let nameless = with(&directory_name(&[]), &[]);
    assert_eq!(says(&nameless, &may), Ok(()));
    assert_eq!(
        says(&nameless, &not(middle(), &directory_name(&[]))),
        Ok(())
    );

    // Several constraints: one that permits it is enough, and one that excludes it too.
    let [name, part, others] = [
        base.clone(),
        directory_name(&[&[O], &[CN]]),
        directory_name(&[&[OTHER_O]]),
    ];
    let [name, part, others] = [&name, &part, &others].map(|name| (DIRECTORY_NAME, &name[..]));
    let both = middle().constrained(&[FACTORY, others, name], &[]);
    assert_eq!(says(&with(&ours, &[&other]), &both), Ok(()));
    let all_but = middle().constrained(&[FACTORY, name], &[others, part]);
    assert_eq!(says(&with(&ours, &[]), &all_but), Err(CertificateUnknown));
    assert_eq!(says(&with(&base, &[]), &all_but), Ok(()));

    // The other forms are compared as before.
    let of = |name: &[u8]| {
        Template::new("", &DEVICE)
            .called(&ours)
            .names(&[(DNS_NAME, name)])
    };
    assert_eq!(says(&of(b"1.factory.example"), &may), Ok(()));
    assert_eq!(says(&of(b"1.other.example"), &may), Err(CertificateUnknown));
    // A name in a form that no constraint is about does not count, nor does a Common Name.
    let only_directories = middle().constrained(&[name], &[]);
    assert_eq!(
        says(&device(&ours), &only_directories),
        Err(CertificateUnknown)
    );
    let unnamed = Template::new("", &DEVICE).called(&ours);
    assert_eq!(says(&unnamed, &only_directories), Err(CertificateUnknown));
}

#[test]
fn a_client_that_knows_the_certificate_takes_it_only_when_the_authority_may_sign_it() {
    let says = |subject: &[u8]| {
        let names = [(DNS_NAME, &b"example.com"[..])];
        let server = Template::new("", &SERVER).called(subject).names(&names);
        let base = directory_name(&[&[O]]);
        let middle = middle().constrained(&[(DIRECTORY_NAME, &base)], &[]);
        let chain = chain(&server, &middle);
        let usage = CertificateUsage::ServiceCertificateConstraint;
        let expected = ServerCertificate::new(usage, Matching::Exact, &chain[0][..]).unwrap();
        let expected = expected.with_checks(checks());
        // One of LwM2M 1.0 always needs the name too, which does not count without a constraint on
        // DNS names.
        let verifier = expected.clone().verifier("example.com").unwrap();
        let older = verifier.of_version(ProtocolVersion::V1_0);
        assert_eq!(
            older.of_session().verify_certificate(&parts(&chain)),
            Err(CertificateUnknown)
        );
        client_says(expected, &chain)
    };
    assert_eq!(says(&directory_name(&[&[O], &[CN]])), Ok(()));
    assert_eq!(
        says(&directory_name(&[&[OTHER_O], &[CN]])),
        Err(CertificateUnknown)
    );
}

/// The device, an authority of its name and the one above that, below the trusted one.
fn below_two(device: &Template, second: &Template, first: &Template) -> [Vec<u8>; 3] {
    let second_name = directory_name(&[&[O], &[(COMMON_NAME, UTF8_STRING, b"second")]]);
    [
        device.signed_as(&second_name, &OTHER),
        second
            .clone()
            .called(&second_name)
            .signed_by("middle", &SERVER),
        first.signed_by("root", &P384),
    ]
}

#[test]
fn the_constraints_of_each_authority_are_about_all_below_it_and_nothing_above() {
    let authority = |keys| Template::new("middle", keys).authority();
    let (first, second) = (authority(&SERVER), authority(&OTHER));
    let [all, unit, others] = [
        directory_name(&[&[O]]),
        directory_name(&[&[O], &[(ORGANIZATIONAL_UNIT, UTF8_STRING, b"Unit")]]),
        directory_name(&[&[OTHER_O]]),
    ];
    let ours = |name: &[&[Attribute<'_>]]| device(&directory_name(name));
    let of_unit = ours(&[
        &[O],
        &[(ORGANIZATIONAL_UNIT, PRINTABLE_STRING, b"UNIT")],
        &[CN],
    ]);
    let of_none = ours(&[&[O], &[CN]]);
    let of_others = ours(&[&[OTHER_O], &[CN]]);
    let says = |device: &Template, second: &Template, first: &Template| {
        server_says(checks(), &below_two(device, second, first)).map(drop)
    };

    // Each of them is looked at.
    let (narrow, wide) = (only(second.clone(), &unit), only(first.clone(), &all));
    assert_eq!(says(&of_unit, &narrow, &wide), Ok(()));
    assert_eq!(says(&of_none, &narrow, &wide), Err(CertificateUnknown));
    // The second cannot sign for more than the first.
    let wider = second.clone().constrained(
        &[FACTORY, (DIRECTORY_NAME, &all), (DIRECTORY_NAME, &others)],
        &[],
    );
    assert_eq!(says(&of_none, &wider, &wide), Ok(()));
    assert_eq!(says(&of_others, &wider, &wide), Err(CertificateUnknown));
    // The name of the second is not one that the first may sign for, or is excluded there.
    assert_eq!(
        says(&of_unit, &second, &only(first.clone(), &unit)),
        Err(CertificateUnknown)
    );
    assert_eq!(
        says(&of_others, &second, &not(first.clone(), &all)),
        Err(CertificateUnknown)
    );
    // What the second may sign for says nothing of itself or of the one above.
    assert_eq!(says(&of_others, &not(second, &all), &first), Ok(()));

    // And so is the trusted one, whose constraints are about both.
    let chain = below_two(&of_none, &authority(&OTHER), &first);
    assert_eq!(
        says_below(only(root(), &all), &chain),
        Err(CertificateUnknown)
    );
    let named = first.called(&directory_name(&[&[O]]));
    let second = authority(&OTHER).called(&directory_name(&[&[O], &[C]]));
    let chain = [
        of_none.signed_as(&directory_name(&[&[O], &[C]]), &OTHER),
        second.signed_as(&directory_name(&[&[O]]), &SERVER),
        named.signed_by("root", &P384),
    ];
    assert_eq!(says_below(only(root(), &all), &chain), Ok(()));
    assert_eq!(
        says_below(not(root(), &all), &chain),
        Err(CertificateUnknown)
    );
}

#[test]
fn an_authority_may_renew_its_own_certificate_whatever_its_name_is() {
    // The first makes one with its own name and another key (RFC 5280, section 6.1.3).
    let base = directory_name(&[&[O]]);
    let first = only(Template::new("middle", &SERVER).authority(), &base);
    let says = |name: &str, device: &Template| {
        let chain = [
            device.signed_by(name, &OTHER),
            Template::new(name, &OTHER)
                .authority()
                .names(&[(DIRECTORY_NAME, &directory_name(&[&[OTHER_O]]))])
                .constrained(&[FACTORY], &[])
                .signed_by("middle", &SERVER),
            first.signed_by("root", &P384),
        ];
        server_says(checks(), &chain).map(drop)
    };
    let ours = device(&directory_name(&[&[O], &[CN]]));
    assert_eq!(says("middle", &ours), Ok(()));
    assert_eq!(says("Middle", &ours), Ok(()));
    assert_eq!(says("other", &ours), Err(CertificateUnknown));
    // Its names of other forms are still compared, which is stricter than that section.
    let with_dns_name = |name: &[u8]| {
        let renewed = Template::new("Middle", &OTHER).authority();
        let chain = [
            ours.signed_by("Middle", &OTHER),
            renewed
                .names(&[(DNS_NAME, name)])
                .signed_by("middle", &SERVER),
            first.signed_by("root", &P384),
        ];
        server_says(checks(), &chain).map(drop)
    };
    assert_eq!(with_dns_name(b"factory.example"), Ok(()));
    assert_eq!(with_dns_name(b"other.example"), Err(CertificateUnknown));
    // What it signs with that is confined as before, also when it has its name. The reason is that of
    // the other way there is, as the two authorities have one name.
    let other = device(&directory_name(&[&[OTHER_O]]));
    assert_eq!(says("middle", &other), Err(BadCertificate));
    let same = Template::new("middle", &DEVICE).names(&[DEVICE_1]);
    assert_eq!(says("middle", &same), Err(BadCertificate));
}

#[test]
fn of_several_ways_to_an_authority_one_that_allows_the_name_is_taken() {
    let ours = device(&directory_name(&[&[O], &[CN]]));
    let [base, other] = [O, OTHER_O].map(|name| directory_name(&[&[name]]));
    let signed = |middle: Template| middle.signed_by("root", &P384);
    let (may, may_not) = (
        signed(only(middle(), &base)),
        signed(only(middle(), &other)),
    );
    let leaf = ours.signed_by("middle", &OTHER);
    let says = |shown: &[&Vec<u8>]| {
        let shown: Vec<_> = std::iter::once(&leaf)
            .chain(shown.iter().copied())
            .cloned()
            .collect();
        server_says(checks(), &shown).map(drop)
    };
    assert_eq!(says(&[&may, &may_not]), Ok(()));
    assert_eq!(says(&[&may_not, &may]), Ok(()));
    assert_eq!(says(&[&may_not, &may_not]), Err(CertificateUnknown));

    // Two trusted ones with one name and key, of which one may not.
    let roots = [only(root(), &other), only(root(), &base)];
    let direct = [ours.signed_by("root", &P384)];
    let trusted = |roots: &[Template]| {
        let roots = roots
            .iter()
            .map(|root| certificate(root.self_signed(&P384)));
        let checks = roots.fold(CertificateChecks::new(), |checks, root| {
            checks.with_authority(root).unwrap()
        });
        server_says(checks, &direct).map(drop)
    };
    assert_eq!(trusted(&roots), Ok(()));
    assert_eq!(trusted(&roots[..1]), Err(CertificateUnknown));
}

#[test]
fn constraints_that_cannot_be_read_let_nothing_through() {
    let ours = device(&directory_name(&[&[O], &[CN]]));
    let name = tlv(DIRECTORY_NAME, &[&directory_name(&[&[O]])]);
    let dns = tlv(SEQUENCE, &[&tlv(DNS_NAME, &[FACTORY.1])]);
    let with = |subtree: &[&[u8]]| {
        let permitted = tlv(0xA0, &[&dns, &tlv(SEQUENCE, subtree)]);
        middle().extension(30, true, &tlv(SEQUENCE, &[&permitted]))
    };
    assert_eq!(says(&ours, &with(&[&name])), Ok(()));
    let minimum = tlv(0x80, &[&[1]]);
    let maximum = tlv(0x81, &[&[9]]);
    let no_name = tlv(DIRECTORY_NAME, &[b"\x30\x05"]);
    let two = tlv(
        DIRECTORY_NAME,
        &[&directory_name(&[&[O]]), &directory_name(&[&[O]])],
    );
    for subtree in [
        &[&name[..], &minimum][..],
        &[&name, &maximum],
        &[&name, &name],
        &[&no_name],
        &[&two],
        &[],
    ] {
        assert!(says(&ours, &with(subtree)).is_err(), "{subtree:x?}");
    }
    // Twice, of which the second would allow it.
    let base = directory_name(&[&[OTHER_O]]);
    let twice = only(only(middle(), &base), &directory_name(&[&[O]]));
    assert!(says(&ours, &twice).is_err());
    // A name in the certificate that cannot be read.
    let names = [DEVICE_1, (DIRECTORY_NAME, &b"\x30\x05"[..])];
    let unreadable = Template::new("", &DEVICE).names(&names);
    assert!(says(&unreadable, &only(middle(), &base)).is_err());
}

#[test]
fn names_and_constraints_that_are_malformed_anywhere_let_nothing_through() {
    let ours = directory_name(&[&[O], &[CN]]);
    let others = directory_name(&[&[OTHER_O]]);
    let with_type =
        |name: &'static [u8]| directory_name(&[&[OTHER_O], &[(name, UTF8_STRING, b"x")]]);
    let refused = |name: &[u8], base: &[u8]| {
        for authority in [only(middle(), base), not(middle(), base)] {
            assert!(
                says(&device(name), &authority).is_err(),
                "{name:x?} {base:x?}"
            );
        }
    };
    // They differ in the first part, so what follows would not have to be looked at.
    assert_eq!(says(&device(&others), &not(middle(), &ours)), Ok(()));
    // Nor when there are only constraints on names of another form.
    let only_dns = middle().constrained(&[FACTORY], &[]);
    assert_eq!(says(&device(&others), &only_dns), Ok(()));
    for malformed in [
        // Types of attributes that no identifier is written like (X.690, section 8.19.2).
        with_type(&[]),
        with_type(&[0x80, 0x55, 4, 10]),
        with_type(&[0x55, 4, 0x80, 10]),
        with_type(&[0x55, 4, 0x8A]),
        // A part without an attribute.
        directory_name(&[&[OTHER_O], &[]]),
    ] {
        refused(&malformed, &ours);
        refused(&ours, &malformed);
        assert!(says(&device(&malformed), &only_dns).is_err());
    }
    // It is so for a certificate without any directory name too.
    let unnamed = device(&directory_name(&[]));
    let malformed = directory_name(&[&[O], &[]]);
    assert_eq!(says(&unnamed, &not(middle(), &ours)), Ok(()));
    let direct = [unnamed.signed_by("root", &P384)];
    assert!(says_below(not(root(), &malformed), &direct).is_err());
}

#[test]
fn a_certificate_with_too_many_names_to_compare_is_refused() {
    let base = directory_name(&[&[O]]);
    let other = directory_name(&[&[OTHER_O]]);
    let with = |names: usize, constraints: usize| {
        let mut all = vec![DEVICE_1];
        all.resize(names, (DIRECTORY_NAME, &base[..]));
        let leaf = Template::new("", &DEVICE).called(&base).names(&all);
        let excluded = vec![(DIRECTORY_NAME, &other[..]); constraints];
        says(&leaf, &middle().constrained(&[FACTORY], &excluded))
    };
    // These and the subject, with each of those and that on DNS names: 250,000 are too many.
    assert_eq!(with(500, 498), Ok(()));
    assert_eq!(with(500, 499), Err(CertificateUnknown));
}

#[test]
fn an_authority_of_which_only_the_key_is_known_confines_what_it_signs_by_those_below_it() {
    let usage = CertificateUsage::TrustAnchorAssertion;
    let says = |name| {
        let subject = directory_name(&[&[name]]);
        let names = [(DNS_NAME, &b"example.com"[..])];
        let server = Template::new("", &SERVER).called(&subject).names(&names);
        let base = directory_name(&[&[O]]);
        let middle = middle().constrained(&[names[0], (DIRECTORY_NAME, &base)], &[]);
        let key = trusted().public_key().as_der().to_vec();
        let expected = ServerCertificate::new(usage, Matching::Exact, key).unwrap();
        client_says(expected, &chain(&server, &middle))
    };
    assert_eq!(says(O), Ok(()));
    assert_eq!(says(OTHER_O), Err(CertificateUnknown));
}

#[test]
fn both_sides_connect_only_with_names_that_their_authority_may_sign_for() {
    const CERTIFICATE_UNKNOWN: u8 = 46;
    const HOST: (u8, &[u8]) = (DNS_NAME, b"example.com");

    let now = Instant::now();
    let base = directory_name(&[&[O]]);
    let root = root().constrained(&[FACTORY, HOST, (DIRECTORY_NAME, &base)], &[]);
    let root = certificate(root.self_signed(&P384));
    let between = directory_name(&[&[O], &[(COMMON_NAME, UTF8_STRING, b"middle")]]);
    let signed = |organization, name, keys: &Keys| {
        let subject = directory_name(&[&[organization], &[CN]]);
        let leaf = Template::new("", keys).called(&subject).names(&[name]);
        let leaf = certificate(leaf.signed_as(&between, &OTHER));
        let middle = middle().called(&between).signed_by("root", &P384);
        let own = CertificateKeyPair::new(leaf, keys.private()).unwrap();
        own.with_authorities([certificate(middle)])
    };
    let start = |of_server, of_device| {
        let checks = CertificateChecks::new().with_authority(root.clone());
        let credentials = DtlsCredentials::new().with_certificate_authorities(
            signed(of_server, HOST, &SERVER),
            checks.unwrap(),
            Certificate::endpoint_name,
        );
        let expected = ServerCertificate::signed_by(root.clone()).unwrap();
        let own = signed(of_device, DEVICE_1, &DEVICE);
        let verifier = expected.verifier("example.com").unwrap();
        let setup = client(Proof::Certificate(own, verifier));
        (
            Sessions::new(DtlsConfig::default(), credentials, now),
            Device::start(HERE, &setup, now),
        )
    };

    let (mut server, mut device) = start(O, O);
    let peer = connect(&mut server, &mut device, now);
    assert_eq!(peer.endpoint(), Some("1.factory.example"));
    assert!(works(&mut server, &mut device, &peer, now));

    let (mut server, mut device) = start(O, OTHER_O);
    exchange(&mut server, &mut device, now);
    assert_eq!(alert(&device), Some(CERTIFICATE_UNKNOWN));

    let (mut server, mut device) = start(OTHER_O, O);
    while device.failed.is_none() {
        for datagram in device.take_sent() {
            server.receive(device.address, &datagram, now);
        }
        for (_, datagram) in take_sent(&mut server) {
            device.receive(&datagram, now);
        }
    }
    let sent = device.take_sent().concat();
    let sent: Vec<_> = records(&sent).map(|record| record.fragment).collect();
    assert_eq!(sent, [[2, CERTIFICATE_UNKNOWN]]);
}
