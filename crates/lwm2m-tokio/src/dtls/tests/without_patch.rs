//! What holds without the patch at the end of the workspace's Cargo.toml, so for whoever depends on this
//! crate and does not write those lines too. `directory` has what holds with it.
//!
//! `scripts/unpatched.sh` runs these in place of those, beside all other tests. They fail with the patch,
//! and those without it, so neither run can pass with the wrong library.

use PeerRejected::CertificateUnknown;
use dtls::PeerRejected;
use lwm2m_core::bootstrap::{CertificateUsage, Matching};

use super::{
    authorities::{chain, checks, client_says, middle, root, server_says, trusted},
    directory::{CN, DEVICE_1, FACTORY, O, OTHER_O, device, not, only, says, says_below},
    *,
};
use crate::keys::{DIRECTORY_NAME, DNS_NAME, Template, directory_name};

#[test]
#[ignore = "scripts/unpatched.sh runs it, without the patch"]
fn nothing_below_a_constraint_on_directory_names_is_accepted() {
    let [ours, other] = [O, OTHER_O].map(|name| directory_name(&[&[name], &[CN]]));
    let [base, nobody, empty] = [
        directory_name(&[&[O]]),
        directory_name(&[&[CN], &[O]]),
        directory_name(&[]),
    ];
    for name in [&ours, &other, &empty] {
        let named = [DEVICE_1, (DIRECTORY_NAME, name)];
        for device in [device(name), Template::new("", &DEVICE).names(&named)] {
            let direct = [device.signed_by("root", &P384)];
            // Without such a constraint it is accepted, and one on DNS names is compared.
            let confined = |authority: Template| authority.constrained(&[FACTORY], &[]);
            assert_eq!(says(&device, &middle()), Ok(()));
            assert_eq!(says(&device, &confined(middle())), Ok(()));
            assert_eq!(says_below(confined(root()), &direct), Ok(()));

            // Whether it permits the name, excludes it or is about another.
            for base in [&base, &nobody, &empty] {
                for confined in [only, not] {
                    let result = says(&device, &confined(middle(), base));
                    assert_eq!(result, Err(CertificateUnknown), "{name:x?} {base:x?}");
                    let result = says_below(confined(root(), base), &direct);
                    assert_eq!(result, Err(CertificateUnknown), "{name:x?} {base:x?}");
                }
            }
        }
    }
    // Nor below an authority that is itself below the one with the constraint.
    let chain = chain(&device(&ours), &middle());
    assert_eq!(server_says(checks(), &chain).map(drop), Ok(()));
    for confined in [only, not] {
        let result = says_below(confined(root(), &base), &chain);
        assert_eq!(result, Err(CertificateUnknown));
    }
}

#[test]
#[ignore = "scripts/unpatched.sh runs it, without the patch"]
fn a_client_takes_no_server_below_a_constraint_on_directory_names() {
    let name = (DNS_NAME, &b"example.com"[..]);
    let subject = directory_name(&[&[O], &[CN]]);
    let server = Template::new("", &SERVER).called(&subject).names(&[name]);
    let base = directory_name(&[&[O]]);
    let confined = (DIRECTORY_NAME, &base[..]);
    for (middle, expected) in [
        (middle().constrained(&[name], &[]), Ok(())),
        (
            middle().constrained(&[name, confined], &[]),
            Err(CertificateUnknown),
        ),
        (
            middle().constrained(&[name], &[confined]),
            Err(CertificateUnknown),
        ),
    ] {
        let chain = chain(&server, &middle);
        let signed = ServerCertificate::signed_by(trusted()).unwrap();
        assert_eq!(client_says(signed, &chain), expected);
        // Nor one whose certificate it knows, or the key of whose authority.
        let usage = CertificateUsage::ServiceCertificateConstraint;
        let known = ServerCertificate::new(usage, Matching::Exact, &chain[0][..]).unwrap();
        assert_eq!(client_says(known.with_checks(checks()), &chain), expected);
        let usage = CertificateUsage::TrustAnchorAssertion;
        let key = trusted().public_key().as_der().to_vec();
        let anchored = ServerCertificate::new(usage, Matching::Exact, key).unwrap();
        assert_eq!(client_says(anchored, &chain), expected);
    }
}

#[test]
#[ignore = "scripts/unpatched.sh runs it, without the patch"]
fn a_malformed_directory_name_is_refused_only_below_a_constraint_on_one() {
    let malformed = directory_name(&[&[OTHER_O], &[]]);
    let only_dns = middle().constrained(&[FACTORY], &[]);
    assert_eq!(says(&device(&malformed), &only_dns), Ok(()));
    let base = directory_name(&[&[O]]);
    for confined in [only, not] {
        let result = says(&device(&malformed), &confined(middle(), &base));
        assert_eq!(result, Err(CertificateUnknown));
    }
}
