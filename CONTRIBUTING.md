# Contributing to lwm2m-rs

Ask questions in [Discussions](https://github.com/noahdgrant/lwm2m-rs/discussions), and report bugs and ask for features in [issues](https://github.com/noahdgrant/lwm2m-rs/issues/new/choose). Report a vulnerability privately, as the [security policy](SECURITY.md) says.

## Build and test

```sh
scripts/check.sh
scripts/interop.sh
scripts/example.sh
scripts/fuzz.sh
```

Together they run every check CI does, except the build with the oldest supported Rust and `scripts/publish.sh --dry-run`, which builds the packages for crates.io. The first needs [rustup](https://rustup.rs), which installs the toolchain the repository pins, and [cargo-deny](https://github.com/EmbarkStudios/cargo-deny). The second tests the client and the server against [Eclipse Leshan](https://github.com/eclipse-leshan/leshan), which it downloads. It needs Linux and Java 17 or later, and is skipped without Java. The third builds the example for a microcontroller, and says how large it is.

The fourth gives random input to everything that reads the network: the data formats, the links, the parameters, the block-wise transfers, the client and the server. It needs nothing but Rust, takes a minute or two, and tries the same input each time. After a change to one of these, let it try other input for longer, and name the targets to run only those:

```sh
scripts/fuzz.sh --minutes 240
scripts/fuzz.sh data client --minutes 30
```

When it finds something it prints the command that does the same again, such as `scripts/fuzz.sh client --seed 583`, which also says all that happened. The seed holds only until [tests/fuzz](tests/fuzz) or its randomness changes, so write a test of what it found beside the code. The targets and what they check are described there.

## Send a change

Open an issue first: a pull request closes one, and its body ends with `Closes #<issue>`. Give the pull request a [Conventional Commits](https://www.conventionalcommits.org) title, `type(scope): subject`. It is squash-merged under that title.

Add what matters to those who use the crates to the [changelog](CHANGELOG.md), and to the table in the [README](README.md#what-is-supported) when it is a feature.

## Make a release

All crates are released together, with one version. Only a person does this.

1. In a pull request, raise the version in `Cargo.toml`: that of the workspace, and the `=` ones that the crates have of each other. Then in `crates/lwm2m-core/README.md`, which `scripts/publish.sh --dry-run` checks, and in the `[dependencies]` of the other READMEs when `0.1` is no longer right. `cargo check` in the workspace and in `examples/stm32-nucleo` updates both `Cargo.lock`.
2. In the same one, put the date in [CHANGELOG.md](CHANGELOG.md), as `## [0.1.0] - 2026-01-31`, and the link for the version below.
3. When it is merged and CI has passed on `main`, run `scripts/publish.sh` there. An upload cannot be taken back. With more than 5 new crates it stops after the fifth, as crates.io takes one more every 10 minutes: wait as long as it says, and run it again from the same commit.
4. Make the release on GitHub from that commit, with the tag `v` and the version.

## Rules

The rules for the code are in [AGENTS.md](AGENTS.md). They apply to people as much as to coding agents.
