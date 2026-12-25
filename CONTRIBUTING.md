# Contributing to lwm2m-rs

Ask questions in [Discussions](https://github.com/noahdgrant/lwm2m-rs/discussions), and report bugs and ask for features in [issues](https://github.com/noahdgrant/lwm2m-rs/issues/new/choose). Report a vulnerability privately, as the [security policy](SECURITY.md) says.

## Build and test

```sh
scripts/check.sh
scripts/interop.sh
```

Together they run every check CI does, except the build with the oldest supported Rust. The first needs [rustup](https://rustup.rs), which installs the toolchain the repository pins, and [cargo-deny](https://github.com/EmbarkStudios/cargo-deny). The second tests the client and the server against [Eclipse Leshan](https://github.com/eclipse-leshan/leshan), which it downloads. It needs Linux and Java 17 or later, and is skipped without Java.

## Send a change

Open an issue first: a pull request closes one, and its body ends with `Closes #<issue>`. Give the pull request a [Conventional Commits](https://www.conventionalcommits.org) title, `type(scope): subject`. It is squash-merged under that title.

The rules for the code are in [AGENTS.md](AGENTS.md). They apply to people as much as to coding agents.
