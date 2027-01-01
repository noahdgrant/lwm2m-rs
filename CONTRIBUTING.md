# Contributing to lwm2m-rs

Ask questions in [Discussions](https://github.com/noahdgrant/lwm2m-rs/discussions), and report bugs and ask for features in [issues](https://github.com/noahdgrant/lwm2m-rs/issues/new/choose). Report a vulnerability privately, as the [security policy](SECURITY.md) says.

## Build and test

```sh
scripts/check.sh
scripts/interop.sh
scripts/example.sh
scripts/fuzz.sh
scripts/unpatched.sh
```

Together they run every check CI does, except the build with the oldest supported Rust and `scripts/publish.sh --dry-run`, which builds the packages for crates.io. The first needs [rustup](https://rustup.rs), which installs the toolchain the repository pins, and [cargo-deny](https://github.com/EmbarkStudios/cargo-deny). The second tests the client and the server against [Eclipse Leshan](https://github.com/eclipse-leshan/leshan), which it downloads. It needs Linux and Java 17 or later, and is skipped without Java. The third builds the examples for microcontrollers, and says how large they are.

The fourth gives random input to everything that reads the network: the data formats, the links, the parameters, the block-wise transfers, the client, alone and with several servers, and the server. It needs nothing but Rust, takes a minute or two, and tries the same input each time. After a change to one of these, let it try other input for longer, and name the targets to run only those:

```sh
scripts/fuzz.sh --minutes 240
scripts/fuzz.sh data client --minutes 30
```

When it finds something it prints the command that does the same again, such as `scripts/fuzz.sh client --seed 583`, which also says all that happened. The seed holds only until [tests/fuzz](tests/fuzz) or its randomness changes, so write a test of what it found beside the code. The targets and what they check are described there.

The fifth tests `lwm2m-tokio` with `rustls-webpki` from crates.io, in a copy of the repository without the patch at the end of `Cargo.toml`. Cargo takes that patch only from the workspace that it builds, so those who depend on the crate do not have it.

The client's notifications have a simulation, `crates/lwm2m-client/tests/simulation.rs`, of one client and of two accounts of one server. `scripts/check.sh` runs 400 random courses of each. After a change to observations, or to how messages are sent, run it with 20,000, and with others than those. Each course is given by its number:

```sh
SIMULATION_RUNS=20000 cargo test --release -p lwm2m-client --all-features --test simulation
SIMULATION_RUNS=20000..40000 cargo test --release -p lwm2m-client --all-features --test simulation
```

To see what the project has of the specifications, and that the tests which show it pass, run only those:

```sh
scripts/conformance.sh
scripts/conformance.sh --interop "RFC 7641, section 4.5"
```

It prints a result for each item and rule of [CONFORMANCE.md](CONFORMANCE.md). `--interop` is for the tests against Leshan, which it leaves out otherwise. CI does not run it, as it runs all tests.

## Send a change

Open an issue first: a pull request closes one, and its body ends with `Closes #<issue>`. Give the pull request a [Conventional Commits](https://www.conventionalcommits.org) title, `type(scope): subject`. It is squash-merged under that title.

The title goes in the changelog when its type is `feat`, `fix`, `perf` or `revert`, or when it has a `!`, which marks a breaking change. So write it for those who use the crates. Add a feature to the table in the [README](README.md#what-is-supported) too. When a change adds or changes something that the specifications ask for, change [CONFORMANCE.md](CONFORMANCE.md), and the page of the text in [conformance/](conformance), with it. `scripts/check.sh` checks that the tests they name are there and that the totals are right.

## Make a release

[release-please](https://github.com/googleapis/release-please) keeps a pull request open with the next version and the changelog, from the titles of the pull requests on `main`. Before 1.0, a breaking change raises the second number of the version, and all else the third.

Merging that pull request tags the release and publishes all crates on crates.io, once CI has passed on that commit. An upload cannot be taken back, so only a person merges it.

If there is a release and not all crates are on crates.io, run the [Release workflow](https://github.com/noahdgrant/lwm2m-rs/actions/workflows/release-please.yml) with its tag. It leaves out what is there already. If CI failed on that commit, run that again first.

## Rules

The rules for the code are in [AGENTS.md](AGENTS.md). They apply to people as much as to coding agents.
