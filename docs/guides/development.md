# Development

## Prerequisites

| For | Needs |
| --- | --- |
| Everything | Rust stable (pinned by `rust-toolchain.toml`), Python 3.11+ |
| Web package | `wasm-pack` |
| Swift package | macOS + Xcode |
| Android package | JDK 17, Android SDK + NDK, `cargo install cargo-ndk` (Gradle comes from `bindings/kotlin/gradlew`) |
| Relay image | Docker |

## Daily loop

```sh
cargo fmt --all
cargo clippy --workspace --all-targets
python3 scripts/check_file_length.py   # production files stay under 1,100 lines
cargo test --workspace
python3 scripts/reqs.py --write     # after touching requirements or `req:` tags
```

**Panics.** `clippy::unwrap_used` and `clippy::expect_used` are warnings (so CI fails) outside
tests. Return an error instead. A justified invariant (no OS randomness, encrypting an
in-memory buffer) gets `#[allow(clippy::expect_used, reason = "...")]` on its function.
Parsers use `Reader::array::<N>()` / `kith_core::array_at` instead of `try_into().expect(..)`.

**Fuzzing.** `fuzz/` (own workspace, nightly, [cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz.html))
has one target per parser that reads untrusted input: `parse_outer`, `parse_message`, `org_state`,
`policy_op`, `certificates`, `decode_change`, `snapshot`. Locally (or in `rust:1-bookworm`):

```sh
cargo install cargo-fuzz --locked && rustup toolchain install nightly --profile minimal
cd fuzz && cargo +nightly fuzz run parse_outer --fuzz-dir . -- -max_total_time=60
```

`.github/workflows/fuzz.yml` runs every target weekly and when `fuzz/` or a covered parser changes.
A crash is uploaded as an artifact; copy the input into a regular test before fixing it.

## Where code goes

| Change | Crate |
| --- | --- |
| New field in the change envelope | `kith-core` (+ ADR, it breaks signatures) |
| New wire message | `kith-protocol` (+ bump `PROTOCOL_VERSION` if incompatible) |
| Storage | `kith-store` |
| Native network client (WebSocket to the relay) | `kith-net` |
| Merging concurrent edits | `kith-merge` (`Merger` impls; Automerge is the default) |
| Sync algorithm | `kith-sync` (keep it sans-IO: no sockets, no clocks) |
| App-facing API | `kith-client`, then expose it in `bindings/ffi` and `bindings/wasm` |
| Relay behaviour | `kith-relay` (logic), `apps/relay-server` (I/O only) |

All library crates (everything under `crates/` except `kith-relay`) must
compile for `wasm32-unknown-unknown` on their own. CI checks this per crate.
Browser randomness comes from `getrandom` with the `js` feature, enabled in
`kith-core` so every crate above it inherits it.

## Platform builds

```sh
scripts/build-wasm.sh web            # → bindings/wasm/pkg
scripts/build-swift.sh               # → bindings/swift/KithFFI.xcframework (macOS only)
scripts/build-android.sh             # → bindings/kotlin/kith/src/main/{jniLibs,kotlin}
(cd bindings/kotlin && ./gradlew assembleRelease)
docker build -f apps/relay-server/Dockerfile -t kith-relay .
```

Update Gradle with `./gradlew wrapper --gradle-version <x.y.z>` in
`bindings/kotlin`, together with a new Android Gradle Plugin major.

Generated binding sources are not committed (see `.gitignore`). Hand-written
conveniences go in `bindings/swift/Sources/Kith/Extensions.swift` and
`bindings/kotlin/.../Extensions.kt`.

## Run CI locally

Every CI job (`.github/workflows/ci.yml`) is a plain command. Without a local
Rust install, run them in the official image:

```sh
docker run --rm -v "$PWD":/src:ro -w /src -e CARGO_TARGET_DIR=/tmp/t rust:1-bookworm bash -c '
  cargo fmt --all --check &&
  cargo clippy --workspace --all-targets --locked -- -D warnings &&
  cargo test --workspace --locked &&
  for c in kith-core kith-protocol kith-sync kith-crypto kith-store kith-merge kith-client; do
    cargo check --locked --target wasm32-unknown-unknown -p $c || exit 1; done &&
  rustup toolchain install 1.91 --profile minimal && RUSTUP_TOOLCHAIN=1.91 cargo check --workspace --locked'
python3 scripts/reqs.py
scripts/build-wasm.sh web && node bindings/wasm/tests/smoke.mjs   # needs wasm-pack + Node
# real-browser tests (Chromium via Playwright; official image has the browsers):
#   cargo build -p kith-relay-server && npm ci --prefix bindings/wasm/tests/browser
#   KITH_RELAY_BIN=target/debug/kith-relay node bindings/wasm/tests/browser/run.mjs
#   (in Docker: mcr.microsoft.com/playwright:v1.62.1-noble)
docker run --rm -v "$PWD":/repo -w /repo rhysd/actionlint:1.7.7   # after editing workflows
cargo deny check   # dependencies: advisories, licenses, sources (deny.toml; `cargo install cargo-deny --locked`)
```

**Dependencies and Actions.** `deny.toml` is checked by `.github/workflows/deny.yml` when a
manifest or `Cargo.lock` changes and weekly. An advisory that does not affect kith goes into its
`ignore` list with a reason. Workflow Actions are pinned to a commit SHA with the version as a
comment, and base images to a digest; update both by hand (Dependabot version updates are off).

The Swift package needs macOS: run `scripts/build-swift.sh && (cd bindings/swift && swift test)`
on a Mac, or rely on the `swift` CI job. The `android` CI job builds the AAR.
To build every release package without creating a release, run the Release
workflow manually with `dry_run`.
