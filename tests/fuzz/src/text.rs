//! What is text: links, attributes, arguments and the parameters of a registration.

use lwm2m_core::{
    arguments::Arguments,
    attributes::{AttributeChanges, AttributeError, Attributes, Change},
    bootstrap::BootstrapRequest,
    coap::{CoapOption, Packet},
    data::DecodeOptions,
    discover::{self, Link},
    links::{ObjectId, ObjectLink, ObjectLinks, ParseLinksError, Version},
    path::Path,
    registration::{Bindings, ProtocolVersion, Register, Update},
};

use crate::{Target, case::Case, rng::Rng};

pub const LINKS: Target = Target {
    name: "links",
    run: links,
    cases: 400_000,
    reaches: &["read again", "refused", "paths"],
};

pub const DISCOVER: Target = Target {
    name: "discover",
    run: discover,
    cases: 150_000,
    reaches: &["read again", "refused", "too many links"],
};

pub const ATTRIBUTES: Target = Target {
    name: "attributes",
    run: attributes,
    cases: 300_000,
    reaches: &["read again", "refused", "too long to write"],
};

pub const ARGUMENTS: Target = Target {
    name: "arguments",
    run: arguments,
    cases: 500_000,
    reaches: &["read again", "refused"],
};

pub const REGISTRATION: Target = Target {
    name: "registration",
    run: registration,
    cases: 200_000,
    reaches: &[
        "read again",
        "refused",
        "update read again",
        "update refused",
        "bootstrap read again",
    ],
};

pub const LINK_WORDS: &[&str] = &[
    "</1/0>,",
    ",<>",
    "</>;rt=\"oma.lwm2m\";ct=\"60 110 112\"",
    "</a>;rt=oma.lwm2m",
    ";ver=1.1",
    ";ver=\"256.0\"",
    ";ct=60",
    ";dim=65535",
    ";ssid=101",
    ";uri=\"coaps://\\\"a\"",
    ";pmin=10",
    ";pmax",
    ";gt=-0",
    ";st=1.7976931348623157",
    ";lwm2m=1.1",
    ";lwm2m=\"1.1\"",
    " , ",
    "\\\"",
    "99999999999999999999",
];

/// The shortest link again and again, each of which takes many times its length in memory.
fn repeated_link(rng: &mut Rng) -> String {
    vec!["</1>"; rng.pick(&[300, 5000])].join(",")
}

/// What a device may send in a Register.
pub fn object_links(rng: &mut Rng) -> ObjectLinks {
    let mut links = ObjectLinks::default();
    if rng.percent(20) {
        links = links.with_alternate_path(rng.alternate_path());
    }
    if rng.percent(20) {
        links.content_formats = rng.pick(&[vec![60], vec![60, 110, 112, 11542], vec![65535, 0]]);
    }
    for _ in 0..rng.below(6) {
        let id = match rng.percent(30) {
            true => ObjectId::Object(rng.id()),
            false => ObjectId::Instance(rng.id(), rng.id()),
        };
        let version = rng.maybe(20, version);
        links.objects.push(ObjectLink { id, version });
    }
    links
}

fn version(rng: &mut Rng) -> Version {
    let parts = [0, 1, 2, 9, 10, 255];
    Version(rng.pick(&parts), rng.pick(&parts))
}

fn links(case: &mut Case) {
    let links = object_links(&mut case.rng);
    let text = links.to_string();
    case.note(|| format!("{links:?}: {text}"));
    assert_eq!(text.parse(), Ok(links));
    for _ in 0..8 {
        let mut text = case.rng.mutate_text(&text, LINK_WORDS);
        if case.rng.percent(2) {
            text = repeated_link(&mut case.rng);
        }
        case.note(|| text.clone());
        // The shortest entry is a link of 5 bytes. While the list grows there are two of it.
        let limit = text.len() * (2 * size_of::<ObjectLink>() / 5 + 8) + 1024;
        match case.within("memory to read", limit, || text.parse::<ObjectLinks>()) {
            Ok(links) => {
                let again = links.to_string();
                assert_eq!(again.parse(), Ok(links), "{again}");
                case.count("read again");
            }
            Err(_) => case.count("refused"),
        }
    }
    let path = case.rng.path();
    let text = path.to_string();
    assert_eq!(text.parse(), Ok(path));
    let text = case.rng.mutate_text(&text, &["/", "0", "65535", "+1"]);
    if let Ok(path) = text.parse::<Path>() {
        assert_eq!(path.to_string(), text);
        case.count("paths");
    }
}

/// Attributes that may be on a link, which cannot say a number that is not finite.
fn attribute_set(rng: &mut Rng) -> Attributes {
    let finite = |rng: &mut Rng| {
        let float = rng.float();
        if float.is_finite() { float } else { 0.5 }
    };
    let mut attributes = Attributes::default();
    attributes.min_period = rng.maybe(20, |rng| rng.number() as u32);
    attributes.max_period = rng.maybe(20, |rng| rng.number() as u32);
    attributes.greater_than = rng.maybe(20, finite);
    attributes.less_than = rng.maybe(20, finite);
    attributes.step = rng.maybe(20, |rng| finite(rng).abs());
    attributes.min_evaluation_period = rng.maybe(20, |rng| rng.number() as u32);
    attributes.max_evaluation_period = rng.maybe(20, |rng| rng.number() as u32);
    attributes
}

/// What a device may answer a Discover with.
pub fn discovered(rng: &mut Rng, base: Path) -> Vec<Link> {
    let mut links = Vec::new();
    for _ in 0..rng.below(6) {
        let ids = 1 + rng.below(4);
        let mut link = Link::new(rng.below_path(base, ids));
        link.version = rng.maybe(10, version);
        link.dimension = rng.maybe(10, Rng::id);
        link.short_server_id = rng.maybe(10, Rng::id);
        link.server_uri = rng.maybe(10, |rng| rng.text(20));
        link.attributes = attribute_set(rng);
        links.push(link);
    }
    if rng.percent(10) {
        let mut root = Link::new(Path::Root);
        root.enabler_version = Some(version(rng));
        links.insert(0, root);
    }
    links
}

fn discover(case: &mut Case) {
    let links = discovered(&mut case.rng, Path::Root);
    let text = discover::encode(&links);
    case.note(|| format!("{links:?}: {text}"));
    // As text, NaN is the same as NaN and 0 is not the same as -0.
    let same = |read: &Result<Vec<Link>, _>, links: &Vec<Link>, text: &str| {
        let links: &Result<_, ()> = &Ok(links);
        assert_eq!(format!("{read:?}"), format!("{links:?}"), "{text}");
    };
    let all = DecodeOptions::default();
    same(&discover::decode(&text, all), &links, &text);
    let root = case.rng.maybe(20, Rng::alternate_path);
    for _ in 0..8 {
        let mut text = case.rng.mutate_text(&text, LINK_WORDS);
        if case.rng.percent(2) {
            text = repeated_link(&mut case.rng);
        }
        case.note(|| text.clone());
        let max = case.rng.pick(&[1, 5, 5, 20, 100, 10_000]);
        let options = all.with_root(root.as_ref()).with_max_values(max);
        let limit = 2 * max * size_of::<Link>() + 8 * text.len() + 1024;
        match case.within("memory to read", limit, || discover::decode(&text, options)) {
            Ok(mut links) => {
                assert!(links.len() <= max, "{} links, and not {max}", links.len());
                // That is not written.
                links
                    .iter_mut()
                    .for_each(|link| link.has_unreadable_version = false);
                let again = discover::encode(&links);
                same(&discover::decode(&again, all), &links, &again);
                case.count("read again");
            }
            Err(ParseLinksError::TooManyLinks) => case.count("too many links"),
            Err(_) => case.count("refused"),
        }
    }
}

/// Reads parameters, which takes little more than the text in them.
fn read<T>(case: &mut Case, length: usize, act: impl FnOnce() -> T) -> T {
    case.within("memory to read", 4 * length + 1024, act)
}

fn change<T>(rng: &mut Rng, make: impl FnOnce(&mut Rng) -> T) -> Change<T> {
    match rng.below(10) {
        0 => Change::Unset,
        1 | 2 => Change::Set(make(rng)),
        _ => Change::Keep,
    }
}

/// What a server may ask for, and more: the attributes may not fit together.
pub fn attribute_changes(rng: &mut Rng) -> AttributeChanges {
    let mut changes = AttributeChanges::default();
    changes.min_period = change(rng, |rng| rng.number() as u32);
    changes.max_period = change(rng, |rng| rng.number() as u32);
    changes.greater_than = change(rng, Rng::float);
    changes.less_than = change(rng, Rng::float);
    changes.step = change(rng, Rng::float);
    changes.min_evaluation_period = change(rng, |rng| rng.number() as u32);
    changes.max_evaluation_period = change(rng, |rng| rng.number() as u32);
    changes
}

/// The queries of a request, each changed by chance.
fn mutate_query(rng: &mut Rng, request: &Packet, words: &[&str]) -> Packet {
    let mut changed = Packet::new();
    let queries = request.get_option(CoapOption::UriQuery);
    for query in queries.into_iter().flatten() {
        let mut query = query.clone();
        if rng.percent(40) {
            rng.mutate(&mut query, words);
        }
        let times = if rng.percent(3) { 2 } else { 1 };
        for _ in 0..times {
            changed.add_option(CoapOption::UriQuery, query.clone());
        }
    }
    if rng.percent(10) {
        changed.add_option(CoapOption::UriQuery, rng.pick(words).into());
    }
    changed
}

fn queries(request: &Packet) -> (usize, String) {
    let queries = request.get_option(CoapOption::UriQuery);
    let queries: Vec<_> = queries.into_iter().flatten().collect();
    let length = queries.iter().map(|query| query.len()).sum();
    let text = queries.iter().map(|query| String::from_utf8_lossy(query));
    (length, text.collect::<Vec<_>>().join("&"))
}

const ATTRIBUTE_WORDS: &[&str] = &[
    "pmin=5",
    "pmax",
    "gt=-1.5",
    "lt=0.1",
    "st=0",
    "epmin=1",
    "epmax=2",
    "=",
    "-",
    ".",
    "1e5",
    "inf",
    "00000000000000000000000000000000",
];

fn attributes(case: &mut Case) {
    let changes = attribute_changes(&mut case.rng);
    let mut request = Packet::new();
    if changes.write(&mut request).is_ok() {
        case.note(|| format!("{changes:?}: {}", queries(&request).1));
        assert_eq!(AttributeChanges::read(&request), Ok(changes));
    }
    for _ in 0..8 {
        let request = mutate_query(&mut case.rng, &request, ATTRIBUTE_WORDS);
        let (length, text) = queries(&request);
        case.note(|| text.clone());
        let Ok(changes) = read(case, length, || AttributeChanges::read(&request)) else {
            case.count("refused");
            continue;
        };
        let mut again = Packet::new();
        match changes.write(&mut again) {
            Ok(()) => {
                assert_eq!(AttributeChanges::read(&again), Ok(changes), "{text}");
                case.count("read again");
            }
            // A number may take more digits than it came with.
            Err(AttributeError::Invalid(_)) if length > 200 => case.count("too long to write"),
            Err(error) => panic!("{error:?}: {text}"),
        }
    }
}

/// The arguments of an Execute, as text.
pub fn argument_text(rng: &mut Rng) -> String {
    let mut arguments = Arguments::new();
    for _ in 0..rng.below(5) {
        let value = rng.maybe(50, |rng| rng.text(12));
        // What an argument cannot have is refused, and that is no argument then.
        let _ = arguments.set(rng.below(12) as u8, value.as_deref());
    }
    arguments.to_string()
}

fn arguments(case: &mut Case) {
    let text = argument_text(&mut case.rng);
    let arguments: Arguments = text.parse().expect("what is written can be read");
    assert_eq!(arguments.to_string(), text);
    for _ in 0..8 {
        let text = case
            .rng
            .mutate_text(&text, &["0", ",", "='", "'", " ", "5='x',", "=''"]);
        case.note(|| text.clone());
        match read(case, text.len(), || text.parse::<Arguments>()) {
            Ok(arguments) => {
                assert_eq!(arguments.to_string().parse(), Ok(arguments), "{text}");
                case.count("read again");
            }
            Err(_) => case.count("refused"),
        }
    }
}

const REGISTRATION_WORDS: &[&str] = &[
    "ep=a",
    "lt=0",
    "lt=4294967296",
    "lt=+5",
    "lwm2m=1.0",
    "lwm2m=1.1",
    "lwm2m=1.2",
    "b=UQ",
    "b=U",
    "b=UTSN",
    "b=SQS",
    "Q",
    "Q=",
    "sms=1",
    "sms=+1",
    "pct=112",
    "pct=60",
    "x=y",
    "=",
];

/// The parameters a device may register with, and some it may not.
pub fn register(rng: &mut Rng) -> Register {
    let endpoint = match rng.below(20) {
        0 => rng.text(300),
        _ => format!("device-{}", rng.below(8)),
    };
    let lifetime = rng.pick(&[0, 1, 60, 300, 86400, u32::MAX]);
    let mut parameters = Register::new(endpoint, lifetime);
    if rng.percent(5) {
        parameters.endpoint = None;
    }
    if rng.percent(30) {
        parameters.version = ProtocolVersion::V1_0;
    }
    parameters.bindings = bindings(rng);
    parameters.queue_mode = rng.percent(20);
    parameters.sms_number = rng.maybe(10, |rng| rng.text(20));
    parameters
}

fn bindings(rng: &mut Rng) -> Bindings {
    let mut bindings = Bindings::UDP;
    if rng.percent(20) {
        bindings.udp = rng.percent(70);
        bindings.tcp = rng.percent(30);
        bindings.sms = rng.percent(50);
        bindings.non_ip = rng.percent(30);
    }
    bindings
}

pub fn update(rng: &mut Rng) -> Update {
    let mut update = Update::default();
    update.lifetime = rng.maybe(50, |rng| rng.pick(&[0, 1, 60, u32::MAX]));
    update.bindings = rng.maybe(30, bindings);
    update.queue_mode = rng.maybe(30, |rng| rng.percent(50));
    update.sms_number = rng.maybe(10, |rng| rng.text(20));
    update
}

/// A `+` before a number is read, and cannot be written.
fn without_plus(number: &mut Option<String>) {
    if let Some(number) = number {
        *number = number.replace('+', "0");
    }
}

fn registration(case: &mut Case) {
    let parameters = register(&mut case.rng);
    let mut request = Packet::new();
    if parameters.write(&mut request).is_ok() {
        case.note(|| format!("{parameters:?}: {}", queries(&request).1));
        assert_eq!(Register::read(&request).as_ref(), Ok(&parameters));
    }
    let change = update(&mut case.rng);
    let version = parameters.version;
    let mut update_request = Packet::new();
    if change.write(&mut update_request, version).is_ok() {
        assert_eq!(Update::read(&update_request, version), Ok(change.clone()));
    }
    let mut updated = parameters.clone();
    updated.apply(&change);
    if let Some(difference) = parameters.update_to(&updated) {
        let mut applied = parameters.clone();
        applied.apply(&difference);
        assert_eq!(applied, updated);
    }
    for _ in 0..6 {
        let request = mutate_query(&mut case.rng, &request, REGISTRATION_WORDS);
        let (length, text) = queries(&request);
        case.note(|| text.clone());
        match read(case, length, || Register::read(&request)) {
            Ok(mut parameters) => {
                without_plus(&mut parameters.sms_number);
                let mut again = Packet::new();
                parameters
                    .write(&mut again)
                    .expect("what is read can be written");
                assert_eq!(Register::read(&again), Ok(parameters), "{text}");
                case.count("read again");
            }
            Err(_) => case.count("refused"),
        }
        // The same queries as those of a Bootstrap-Request, which skips what it does not know.
        if let Ok(parameters) = read(case, length, || BootstrapRequest::read(&request)) {
            let mut again = Packet::new();
            let written = parameters.write(&mut again, ProtocolVersion::V1_1);
            written.expect("what is read can be written");
            assert_eq!(BootstrapRequest::read(&again), Ok(parameters), "{text}");
            case.count("bootstrap read again");
        }
        let request = mutate_query(&mut case.rng, &update_request, REGISTRATION_WORDS);
        let (length, text) = queries(&request);
        match read(case, length, || Update::read(&request, version)) {
            Ok(mut update) => {
                without_plus(&mut update.sms_number);
                let mut again = Packet::new();
                let written = update.write(&mut again, version);
                written.expect("what is read can be written");
                assert_eq!(Update::read(&again, version), Ok(update), "{text}");
                case.count("update read again");
            }
            Err(_) => case.count("update refused"),
        }
    }
}
