# lwm2m-rs

- **Crates**: the [README](README.md#crates) says what each holds.
- **Checks**: `scripts/check.sh`, `scripts/interop.sh` for the tests against Leshan (`tests/interop`), `scripts/example.sh` for the microcontroller examples, `scripts/fuzz.sh` for random input to what reads the network (`tests/fuzz`), `scripts/unpatched.sh` for `lwm2m-tokio` without the `[patch]` of `Cargo.toml`, as its users have it, and `scripts/conformance.sh` for only the tests that `CONFORMANCE.md` and `conformance/` name.
- **Release**: merging release-please's pull request publishes to crates.io, so only a person merges it, or runs `scripts/publish.sh` without `--dry-run`.
- **Commits and PRs**: Conventional Commits titles. Every PR needs an issue first, which the PR closes.

## Rules

- Only `lwm2m-tokio` and `lwm2m-embassy` do I/O or read a clock. The other crates take bytes and the time from the caller, and build with `no_std` and `alloc`, as `lwm2m-embassy` does.
- No C: no dependency that builds or links it (`deny.toml`).
- Bytes from the network never panic, and never make memory grow without a limit.
- Behaviour the specification sets cites its section, such as `RFC 7252, section 4.2`.
- A test waits for the event it needs, not for time. The time a state machine is given is the test's own.
- Never name the owner's employer, or its products, hardware, documents or accounts.
- A committed file never names an issue or a pull request by number: say what it was about. Only `CHANGELOG.md` does, which release-please writes.
