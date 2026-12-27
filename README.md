# webbotauth-verify

[![Build Status](https://github.com/fgsch/webbotauth-verify/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fgsch/webbotauth-verify/actions/workflows/ci.yml)
[![Crate](https://img.shields.io/crates/v/webbotauth-verify.svg)](https://crates.io/crates/webbotauth-verify)
[![docs.rs](https://docs.rs/webbotauth-verify/badge.svg)](https://docs.rs/webbotauth-verify)

Offline verification for a subset of [Web Bot Auth](https://webbotauth.github.io/draft-ietf-webbotauth-httpsig-protocol/draft-ietf-webbotauth-httpsig-protocol.html), an Internet-Draft based on [RFC 9421 HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html). Supports Ed25519 by default, ML-DSA-44 with the opt-in `ml-dsa` Cargo feature, and both dictionary and legacy quoted-URL `Signature-Agent` headers.

Requires Rust 1.95+. The caller supplies the request, time, and trusted keys; the crate does not fetch keys or sign requests.

## Use

At startup, prepare the trusted public keys for each agent:

- **Ed25519**: pass 32 raw bytes to `Key::from_ed25519_public_key`. For a JWK, base64url-decode `x` first.
- **ML-DSA-44** (`ml-dsa` feature): pass 1312 raw bytes to `Key::from_ml_dsa_44_public_key`. For a JWK, base64url-decode `pub` first.

For compatibility with signers that use an opaque JWK `kid` instead of the required key thumbprint, call `Key::with_kid` before adding the key. For the same agent, a `kid` must not match another key’s `kid` or thumbprint.

Start with `let mut keys = TrustedKeys::default();` and call `keys.add(agent_url, key)?` for each key. Use agent URLs from trusted configuration, not from incoming requests.

```rust
use std::collections::HashMap;
use webbotauth_verify::{
    Header, Key, KeyError, KeySource, Request, SignatureError, VerifiedSignature, VerifyError,
    VerifyOptions, agent_identifier, verify,
};

#[derive(Default)]
struct TrustedKeys {
    by_agent: HashMap<String, Vec<Key>>,
}

impl TrustedKeys {
    fn add(&mut self, agent_url: &str, key: Key) -> Result<(), KeyError> {
        let agent = agent_identifier(agent_url)?;
        self.by_agent.entry(agent).or_default().push(key);
        Ok(())
    }
}

impl KeySource for TrustedKeys {
    fn resolve(&self, agent: &str, key_id: &str) -> Result<&Key, SignatureError> {
        self.by_agent
            .get(agent)
            .ok_or(SignatureError::UnknownAgent)?
            .iter()
            .find(|key| key.matches_key_id(key_id))
            .ok_or(SignatureError::UnknownKey)
    }
}

fn authenticate(
    method: &str,
    externally_effective_uri: &str,
    headers: &[Header<'_>],
    keys: &TrustedKeys,
    unix_seconds: i64,
) -> Result<VerifiedSignature, VerifyError> {
    let request = Request::new(method, externally_effective_uri, headers);
    verify(request, keys, unix_seconds, &VerifyOptions::default())
}
```

`TrustedKeys` searches only the keys configured for the named agent. `verify` rechecks the key ID and verifies the signature.

Call `authenticate` with the request’s method, absolute effective URI, and all headers in wire order, along with the prepared keys and current Unix time in seconds. See `Request` for input requirements.

On success, `authenticate` returns a `VerifiedSignature`. Its `agent_url` field contains the normalized URL from the signed `Signature-Agent` value.

### What verification proves

**A verified agent URL is not authorization, body validation, or replay protection.**

A signature that covers only `@authority` and `Signature-Agent` can be replayed against that authority with any method, path, or body while the signature remains valid ([Web Bot Auth draft §5.2](https://webbotauth.github.io/draft-ietf-webbotauth-httpsig-protocol/draft-ietf-webbotauth-httpsig-protocol.html#section-5.2)).

`VerifiedSignature::nonce` contains the signed nonce, if present. The caller is responsible for detecting reuse.

If the endpoint and the signer have agreed out of band to require additional coverage, check `VerifiedSignature::covered_components` for the exact identifiers, including the quotes around names such as `"@method"` and `"@path"`. The list contains only the components of the signature that verified, in signed order. Other signatures in `Signature-Input` do not count toward that policy.

## Development and verification

The Makefile targets require GNU Make. On Unix and Windows, development builds that include tests or benchmarks also require a C compiler.

`make check` runs formatting checks, Clippy, and the full test suite with and without `ml-dsa`, using locked dependencies. It reports coverage for the default configuration. It requires `rustfmt`, `clippy`, `llvm-tools-preview`, and the separately installed `cargo-llvm-cov`:

```sh
rustup component add rustfmt clippy llvm-tools-preview
cargo install cargo-llvm-cov --locked
make check
```

Use `rustup` to install the toolchain pinned by the `msrv` target in `Makefile`, then run `make msrv`. This checks all targets with locked dependencies, with and without `ml-dsa`. It is not part of `make check`.

`make coverage` and `make coverage-html` use the same coverage prerequisites. Optional dependency-checking targets require their own tools:

```sh
cargo install cargo-audit --locked     # make audit
cargo install cargo-outdated --locked  # make outdated
```

Run `make test` to test both configurations without coverage tooling.
