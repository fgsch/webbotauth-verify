// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT

//! The `bad_signature` cases check a well-formed signature against a different
//! authority, measuring rejection after cryptographic verification. Other
//! cases measure successful verification, unknown-key rejection, and the
//! effect of covered header size with and without cryptography.

use std::hint::black_box;

use base64::Engine as _;
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use webbotauth_verify::{
    Header, Key, KeySource, Request, SignatureError, VerifiedSignature, VerifyError, VerifyOptions,
    verify, verify_signature,
};
#[cfg(feature = "ml-dsa")]
use {base64::engine::general_purpose::URL_SAFE_NO_PAD, serde::Deserialize};

mod support;

use support::fixtures::{NOW, TARGET, ed25519_key, ed25519_vector};
#[cfg(feature = "ml-dsa")]
use {support::fixtures::SignatureFields, webbotauth_verify::KeyOptions};

const OTHER_TARGET: &str = "https://example.org/path/to/resource";

struct Keys<'a>(&'a [Key]);

impl KeySource for Keys<'_> {
    fn resolve(&self, _agent_url: &str, key_id: &str) -> Result<&Key, SignatureError> {
        self.0
            .iter()
            .find(|key| key.key_id() == key_id)
            .ok_or(SignatureError::UnknownKey)
    }
}

/// Fails every signature check without doing it, leaving the work around it.
struct SkipCrypto<'a>(Keys<'a>);

impl KeySource for SkipCrypto<'_> {
    fn resolve(&self, agent_url: &str, key_id: &str) -> Result<&Key, SignatureError> {
        self.0.resolve(agent_url, key_id)
    }

    fn verify(&self, _key: &Key, _base: &[u8], _signature: &[u8]) -> Result<(), SignatureError> {
        Err(SignatureError::InvalidSignature)
    }
}

fn run(
    target: &str,
    headers: &[Header<'_>],
    keys: &[Key],
    options: &VerifyOptions,
) -> Result<VerifiedSignature, VerifyError> {
    verify(
        Request::new("GET", target, headers),
        &Keys(keys),
        NOW,
        options,
    )
}

fn assert_fails_with(result: Result<VerifiedSignature, VerifyError>, expected: SignatureError) {
    match result {
        Err(VerifyError::NoValidSignature(failures)) => {
            assert_eq!(failures.len(), 1);
            assert_eq!(format!("{:?}", failures[0].error), format!("{expected:?}"));
        }
        other => panic!("expected {expected:?}, got {other:?}"),
    }
}

fn signature_bytes(header: &str) -> Vec<u8> {
    let (_, value) = header.split_once("=:").unwrap();
    base64::engine::general_purpose::STANDARD
        .decode(value.trim_end_matches(':'))
        .unwrap()
}

fn bench_ed25519(c: &mut Criterion) {
    let v = ed25519_vector();
    let keys = [ed25519_key(&v.jwk)];
    let headers = v.fields.headers(&[]);
    let options = VerifyOptions::default();

    assert!(run(TARGET, &headers, &keys, &options).is_ok());
    assert_fails_with(
        run(OTHER_TARGET, &headers, &keys, &options),
        SignatureError::InvalidSignature,
    );
    assert_fails_with(
        run(TARGET, &headers, &[], &options),
        SignatureError::UnknownKey,
    );

    let mut group = c.benchmark_group("ed25519");
    group.bench_function("valid", |b| {
        b.iter(|| run(black_box(TARGET), black_box(&headers), &keys, &options))
    });
    group.bench_function("bad_signature", |b| {
        b.iter(|| {
            run(
                black_box(OTHER_TARGET),
                black_box(&headers),
                &keys,
                &options,
            )
        })
    });
    group.bench_function("unknown_key", |b| {
        b.iter(|| run(black_box(TARGET), black_box(&headers), &[], &options))
    });

    let signature = signature_bytes(&v.fields.signature);
    let base = vec![b'a'; 100];
    assert!(verify_signature(&keys[0], &base, &signature).is_err());
    group.bench_function("verify_signature", |b| {
        b.iter(|| verify_signature(&keys[0], black_box(&base), black_box(&signature)))
    });
    group.finish();
}

/// Covers a padded header so the failing check hashes a base near the budget.
fn bench_ed25519_covered(c: &mut Criterion) {
    let mut v = ed25519_vector();
    v.fields.signature_input = v.fields.signature_input.replacen(
        r#""signature-agent";key="sig2")"#,
        r#""signature-agent";key="sig2" "x-pad")"#,
        1,
    );
    let keys = [ed25519_key(&v.jwk)];

    let mut group = c.benchmark_group("ed25519_bad_signature_covered");
    for kib in [1, 2, 4, 8, 16, 64] {
        let budget = kib * 1024;
        let options = VerifyOptions::default()
            .max_covered_bytes(std::num::NonZeroUsize::new(budget).unwrap());
        let pad = vec![b'a'; budget - 64];
        let extra = [("X-Pad", pad.as_slice())];
        let headers = v.fields.headers(&extra);
        assert_fails_with(
            run(TARGET, &headers, &keys, &options),
            SignatureError::InvalidSignature,
        );
        group.bench_with_input(
            BenchmarkId::from_parameter(format!("{kib}KiB")),
            &headers,
            |b, headers| b.iter(|| run(TARGET, black_box(headers), &keys, &options)),
        );
    }
    group.finish();
}

/// Header validation and signature-base construction, with a padded header
/// that the signature covers or only travels with the request.
fn bench_without_crypto(c: &mut Criterion) {
    let uncovered = ed25519_vector();
    let mut covered = ed25519_vector();
    covered.fields.signature_input = covered.fields.signature_input.replacen(
        r#""signature-agent";key="sig2")"#,
        r#""signature-agent";key="sig2" "x-pad")"#,
        1,
    );
    let keys = [ed25519_key(&covered.jwk)];
    let options = VerifyOptions::default();

    let mut group = c.benchmark_group("without_crypto");
    for kib in [1, 4, 16] {
        let pad = vec![b'a'; kib * 1024 - 64];
        let extra = [("X-Pad", pad.as_slice())];
        for (name, v) in [("covered", &covered), ("uncovered", &uncovered)] {
            let headers = v.fields.headers(&extra);
            let run = || {
                verify(
                    Request::new("GET", TARGET, black_box(&headers)),
                    &SkipCrypto(Keys(&keys)),
                    NOW,
                    &options,
                )
            };
            assert_fails_with(run(), SignatureError::InvalidSignature);
            group.bench_function(BenchmarkId::new(name, format!("{kib}KiB")), |b| b.iter(run));
        }
    }
    group.finish();
}

#[cfg(feature = "ml-dsa")]
fn bench_ml_dsa_44(c: &mut Criterion) {
    #[derive(Deserialize)]
    struct Fixture<'a> {
        public_key: &'a str,
        signature_agent: String,
        explicit_signature_input: String,
        explicit_signature: &'a str,
    }

    let fixture: Fixture<'_> =
        serde_json::from_str(include_str!("../tests/fixtures/ml-dsa-44.json")).unwrap();
    let public_key = URL_SAFE_NO_PAD.decode(fixture.public_key).unwrap();
    let keys = [Key::from_ml_dsa_44_public_key_with(
        &public_key,
        &KeyOptions::default().allow_test_keys(),
    )
    .unwrap()];
    let fields = SignatureFields {
        signature_agent: fixture.signature_agent,
        signature_input: fixture.explicit_signature_input,
        signature: format!("pq=:{}:", fixture.explicit_signature),
    };
    let headers = fields.headers(&[]);
    let options = VerifyOptions::default();

    assert!(run(TARGET, &headers, &keys, &options).is_ok());
    assert_fails_with(
        run(OTHER_TARGET, &headers, &keys, &options),
        SignatureError::InvalidSignature,
    );

    let mut group = c.benchmark_group("ml-dsa-44");
    group.bench_function("valid", |b| {
        b.iter(|| run(black_box(TARGET), black_box(&headers), &keys, &options))
    });
    group.bench_function("bad_signature", |b| {
        b.iter(|| {
            run(
                black_box(OTHER_TARGET),
                black_box(&headers),
                &keys,
                &options,
            )
        })
    });
    group.finish();
}

#[cfg(not(feature = "ml-dsa"))]
fn bench_ml_dsa_44(_: &mut Criterion) {}

fn bench_regressions(c: &mut Criterion) {
    let mut group = c.benchmark_group("regressions");
    support::workloads::each_case(|name, workload| {
        group.bench_function(name, |b| b.iter(|| workload.run()));
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_ed25519,
    bench_ed25519_covered,
    bench_without_crypto,
    bench_ml_dsa_44,
    bench_regressions
);
criterion_main!(benches);
