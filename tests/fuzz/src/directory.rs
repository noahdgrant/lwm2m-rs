//! Name constraints on directory names, as DTLS on Tokio checks them: with the library that follows
//! certificates to an authority, and here with signatures that are all right.

use std::time::Duration;

use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, SignatureVerificationAlgorithm,
    UnixTime, alg_id,
};
use webpki::{EndEntityCert, Error, KeyUsage, anchor_from_trusted_cert};

use crate::{Target, case::Case, rng::Rng};

pub const TARGET: Target = Target {
    name: "directory",
    run,
    cases: 40_000,
    reaches: &[
        "allowed",
        "allowed below a constraint",
        "not allowed",
        "not known",
        "below a self-issued one",
        "changed and allowed",
        "changed and not allowed",
        "changed and not read",
    ],
};

/// What a name is made of.
const WORDS: &[&str] = &[
    "\u{30}\u{0}",
    "\u{31}\u{0}",
    "\u{30}",
    "\u{31}",
    "\u{6}\u{0}",
];

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OBJECT_IDENTIFIER: u8 = 0x06;
const OCTET_STRING: u8 = 0x04;
const DIRECTORY_NAME: u8 = 0xA4;
const DNS_NAME: u8 = 0x82;

/// organizationName, organizationalUnitName and commonName.
const ATTRIBUTES: [u8; 3] = [10, 11, 3];
const VALUES: [&[&str]; 5] = [&[], &["a"], &["a", "b"], &["ab"], &["é"]];

/// Each relative name has attributes, by their places in the lists above.
type Model = Vec<Vec<(usize, usize)>>;

/// Takes any signature.
#[derive(Debug)]
struct Unsigned;

impl SignatureVerificationAlgorithm for Unsigned {
    fn verify_signature(&self, _: &[u8], _: &[u8], _: &[u8]) -> Result<(), InvalidSignature> {
        Ok(())
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }
}

fn tlv(tag: u8, contents: &[&[u8]]) -> Vec<u8> {
    let contents = contents.concat();
    let length = contents.len();
    let mut value = vec![tag];
    match length {
        0..=127 => value.push(length as u8),
        128..=255 => value.extend([0x81, length as u8]),
        256..=65535 => value.extend([0x82, (length >> 8) as u8, length as u8]),
        _ => value.extend([
            0x83,
            (length >> 16) as u8,
            (length >> 8) as u8,
            length as u8,
        ]),
    }
    value.extend(contents);
    value
}

fn model(rng: &mut Rng, least: usize) -> Model {
    let parts = 0..least + rng.below(3);
    let part = |rng: &mut Rng| {
        let mut part: Vec<(usize, usize)> = Vec::new();
        for _ in 0..rng.pick(&[1, 1, 1, 2]) {
            let attribute = rng.below(ATTRIBUTES.len());
            if part.iter().all(|(known, _)| *known != attribute) {
                part.push((attribute, rng.pick(&[0, 1, 1, 1, 2, 2, 3, 4])));
            }
        }
        part.sort_unstable();
        part
    };
    parts.map(|_| part(rng)).collect()
}

/// One of the ways to write the name. Odd ones may not be known to be the same: they have control
/// characters, or several attributes that belong together with other spaces, which can put them in
/// another order.
fn written(rng: &mut Rng, name: &Model, is_odd: bool) -> Vec<u8> {
    let parts = name.iter().map(|part| {
        let has_spaces = is_odd || part.len() == 1;
        let attributes = part.iter().map(|(attribute, value)| {
            let mut spaces = |some: &[&'static str]| match has_spaces {
                true => rng.pick(some),
                false => some[0],
            };
            let (before, after) = (spaces(&["", "", " ", "\t"]), spaces(&["", "", " "]));
            let between = spaces(&[" ", "  ", "\t\n "]);
            let mut text = String::from(before);
            if is_odd {
                text.push_str(rng.pick(&["", "", "\0"]));
            }
            for (at, word) in VALUES[*value].iter().enumerate() {
                if at > 0 {
                    text.push_str(between);
                }
                match rng.percent(50) {
                    true => text.push_str(&word.to_uppercase()),
                    false => text.push_str(word),
                }
            }
            text.push_str(after);
            let tag = match text.is_ascii() {
                true => rng.pick(&[0x0C, 0x13, 0x16]),
                false => 0x0C,
            };
            let attribute = [0x55, 4, ATTRIBUTES[*attribute]];
            let attribute = tlv(OBJECT_IDENTIFIER, &[&attribute]);
            tlv(SEQUENCE, &[&attribute, &tlv(tag, &[text.as_bytes()])])
        });
        let mut attributes: Vec<_> = attributes.collect();
        attributes.sort();
        tlv(SET, &[&attributes.concat()])
    });
    let parts: Vec<_> = parts.collect();
    tlv(SEQUENCE, &[&parts.concat()])
}

/// A certificate, and what it says.
struct Made {
    subject: Model,
    issuer: Model,
    others: Vec<Model>,
    permitted: Vec<Model>,
    excluded: Vec<Model>,
    der: Vec<u8>,
}

fn extension(number: u8, value: &[u8]) -> Vec<u8> {
    let id = tlv(OBJECT_IDENTIFIER, &[&[0x55, 0x1D, number]]);
    tlv(SEQUENCE, &[&id, &tlv(OCTET_STRING, &[value])])
}

/// The names are given with how they are written, and `number` makes the key another one.
fn make(
    rng: &mut Rng,
    is_odd: bool,
    number: u8,
    (subject, subject_der): &(Model, Vec<u8>),
    (issuer, issuer_der): &(Model, Vec<u8>),
) -> Made {
    let mut models = |chance: usize, limit: usize, least: usize| -> Vec<Model> {
        let count = match rng.percent(chance) {
            true => 1 + rng.below(limit),
            false => 0,
        };
        (0..count).map(|_| model(rng, least)).collect()
    };
    let others = models(20, 2, 0);
    let (permitted, excluded) = (models(30, 4, 0), models(30, 2, 1));
    let mut general = |models: &[Model]| -> Vec<Vec<u8>> {
        let names = models.iter();
        let names = names.map(|name| tlv(DIRECTORY_NAME, &[&written(rng, name, is_odd)]));
        names.collect()
    };
    let mut names = general(&others);
    names.push(tlv(DNS_NAME, &[b"example.com"]));
    let subtrees = [(0xA0, general(&permitted)), (0xA1, general(&excluded))];
    let subtrees = subtrees.map(|(tag, names)| {
        let names: Vec<_> = names.iter().map(|name| tlv(SEQUENCE, &[name])).collect();
        match names.is_empty() {
            true => Vec::new(),
            false => tlv(tag, &[&names.concat()]),
        }
    });
    let mut extensions = vec![extension(17, &tlv(SEQUENCE, &[&names.concat()]))];
    // Basic Constraints of an authority. The first is of none.
    if number > 0 {
        extensions.push(extension(19, &tlv(SEQUENCE, &[&tlv(1, &[&[0xFF]])])));
    }
    if subtrees.iter().any(|subtrees| !subtrees.is_empty()) {
        extensions.push(extension(30, &tlv(SEQUENCE, &[&subtrees.concat()])));
    }
    let algorithm = tlv(SEQUENCE, &[alg_id::ECDSA_SHA256.as_ref()]);
    let key = tlv(SEQUENCE, &[alg_id::ECDSA_P256.as_ref()]);
    let time = |time: &[u8]| tlv(0x17, &[time]);
    let signed = tlv(
        SEQUENCE,
        &[
            &tlv(0xA0, &[&tlv(2, &[&[2]])]),
            &tlv(2, &[&[1]]),
            &algorithm,
            issuer_der,
            &tlv(
                SEQUENCE,
                &[&time(b"200101000000Z"), &time(b"400101000000Z")],
            ),
            subject_der,
            &tlv(SEQUENCE, &[&key, &tlv(3, &[&[0, 4, number]])]),
            &tlv(0xA3, &[&tlv(SEQUENCE, &[&extensions.concat()])]),
        ],
    );
    let der = tlv(SEQUENCE, &[&signed, &algorithm, &tlv(3, &[&[0, 1]])]);
    Made {
        subject: subject.clone(),
        issuer: issuer.clone(),
        others,
        permitted,
        excluded,
        der,
    }
}

impl Made {
    fn is_self_issued(&self) -> bool {
        self.subject == self.issuer
    }

    /// Whether RFC 5280, section 6.1.3, (b) and (c), lets it sign for this name.
    fn may_sign(&self, name: &Model) -> bool {
        let is_permitted = self.permitted.iter().any(|base| name.starts_with(base));
        let is_excluded = self.excluded.iter().any(|base| may_be_below(name, base));
        !is_excluded && (self.permitted.is_empty() || is_permitted)
    }
}

/// Whether the name is below the other, or it is not known: several attributes that belong together are
/// only compared in the order that they have, so they are not known to differ from as many others.
fn may_be_below(name: &Model, base: &Model) -> bool {
    let same = |(one, other): (&Vec<_>, &Vec<_>)| {
        one == other || (one.len() > 1 && one.len() == other.len())
    };
    name.len() >= base.len() && name.iter().zip(base).all(same)
}

/// Whether each on the path, which begins with that of the peer, has only names that those above it
/// may sign for.
fn is_allowed(path: &[Made]) -> bool {
    path.iter().enumerate().all(|(at, below)| {
        if at > 0 && below.is_self_issued() {
            return true;
        }
        let subject = Some(&below.subject).filter(|subject| !subject.is_empty());
        let mut names = subject.into_iter().chain(&below.others);
        names.all(|name| path[at + 1..].iter().all(|above| above.may_sign(name)))
    })
}

fn is_plain(name: &Model) -> bool {
    let mut values = name.iter().flatten().map(|(_, value)| VALUES[*value]);
    values.all(|value| value.concat().is_ascii())
}

/// What webpki says to the certificates, of which the last is trusted.
fn follow(path: &[&[u8]]) -> Result<(), Error> {
    let certificates: Vec<_> = path.iter().map(|der| CertificateDer::from(*der)).collect();
    let [peer, between @ .., trusted] = &certificates[..] else {
        unreachable!("there are two at least");
    };
    let anchors = [anchor_from_trusted_cert(trusted)?];
    let now = UnixTime::since_unix_epoch(Duration::from_secs(1_700_000_000));
    let usage = KeyUsage::server_auth();
    let peer = EndEntityCert::try_from(peer)?;
    let path = peer.verify_for_usage(&[&Unsigned], &anchors, between, now, usage, None, None);
    path.map(drop)
}

fn run(case: &mut Case) {
    let rng = &mut case.rng;
    let is_odd = rng.percent(20);
    // The names are often below each other, as the constraints want them, or the same.
    let mut names = vec![model(rng, 1)];
    for _ in 0..1 + rng.below(4) {
        let last = names.last().cloned().unwrap_or_default();
        names.push(match rng.below(4) {
            0 => last,
            1 => model(rng, 0),
            _ => [last, model(rng, 1)].concat(),
        });
    }
    names.reverse();
    // An issuer is found by how its name is written, so there is one path at most.
    let mut known: Vec<(Model, Vec<u8>)> = Vec::new();
    for name in names {
        let der = written(rng, &name, is_odd);
        if known.iter().all(|(_, known)| *known != der) {
            known.push((name, der));
        }
    }
    let first = known.last().expect("one at least").clone();
    known.push(first);
    let numbered = known.windows(2).zip(0..);
    let mut path: Vec<_> = numbered
        .map(|(two, number)| make(rng, is_odd, number, &two[0], &two[1]))
        .collect();
    if path.len() == 1 {
        let trusted = (known[0].0.clone(), known[0].1.clone());
        path.push(make(rng, is_odd, 1, &trusted, &trusted));
    }

    let ders: Vec<_> = path.iter().map(|made| &made.der[..]).collect();
    let result = follow(&ders);
    let is_plain = path.iter().all(|made| {
        let lists = [&made.others, &made.permitted, &made.excluded];
        is_plain(&made.subject) && lists.into_iter().flatten().all(is_plain)
    });
    let is_known = is_plain && !is_odd;
    let expected = is_allowed(&path);
    match &result {
        Ok(()) => assert!(expected),
        Err(Error::NameConstraintViolation) => assert!(!expected || !is_known),
        Err(error) => panic!("{error:?}"),
    }
    case.count(match (&result, expected) {
        (Ok(()), _) => "allowed",
        (Err(_), false) => "not allowed",
        (Err(_), true) => "not known",
    });
    if result.is_ok() {
        let mut above = path[1..].iter();
        if above.any(|made| !made.permitted.is_empty() || !made.excluded.is_empty()) {
            case.count("allowed below a constraint");
        }
        if path[1..path.len() - 1].iter().any(Made::is_self_issued) {
            case.count("below a self-issued one");
        }
    }

    // One of them has some bytes changed, which may be anything.
    let changed = case.rng.below(path.len());
    let mut other = path[changed].der.clone();
    match case.rng.percent(30) {
        true => case.rng.mutate(&mut other, WORDS),
        // The length stays, so that more of it can still be read.
        false => {
            for _ in 0..1 + case.rng.below(3) {
                let at = case.rng.below(other.len());
                other[at] = other[case.rng.below(other.len())];
            }
        }
    }
    let mut ders: Vec<_> = path.iter().map(|made| &made.der[..]).collect();
    ders[changed] = &other;
    let result = case.within("a path with a changed certificate", 8192, || follow(&ders));
    case.count(match result {
        Ok(()) => "changed and allowed",
        Err(Error::NameConstraintViolation) => "changed and not allowed",
        Err(_) => "changed and not read",
    });
}
