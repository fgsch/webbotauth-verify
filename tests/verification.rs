// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT AND BSD-3-Clause
// See LICENSE for the provenance and license terms of the Appendix E.4.1 nonces.

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::Deserialize;
use std::num::NonZeroUsize;
use webbotauth_verify::{
    Header, Key, KeyOptions, KeySource, Request, SignatureError, SignatureFailure,
    VerifiedSignature, VerifyError, VerifyOptions, agent_identifier, verify, verify_signature,
};

mod common;
use common::{Keys, jwk_key, only_failure, verify_default};

const NOW: i64 = 1735689601;
const TARGET: &str = "https://example.com/path/to/resource";
const AGENT: &str = "https://signature-agent.test";
const EDITOR_AGENT: &str =
    "https://signature-agent.test/.well-known/http-message-signatures-directory";

const ML_DSA_44_THUMBPRINT: &str = "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o";

#[derive(Clone, Deserialize)]
struct Vector {
    name: String,
    jwk: serde_json::Value,
    key_id: String,
    signature_agent: String,
    signature_input: String,
    signature: String,
    #[serde(default)]
    legacy: bool,
    expires: Option<i64>,
}

#[derive(Deserialize)]
struct MlDsa44Fixture<'a> {
    public_key: &'a str,
    signature_agent: String,
    explicit_signature_input: String,
    inferred_signature_input: String,
    explicit_signature: &'a str,
    inferred_signature: &'a str,
}

impl MlDsa44Fixture<'_> {
    fn load() -> Self {
        serde_json::from_str(include_str!("fixtures/ml-dsa-44.json")).unwrap()
    }

    fn request(&self, explicit: bool) -> Vector {
        let (input, signature) = if explicit {
            (&self.explicit_signature_input, self.explicit_signature)
        } else {
            (&self.inferred_signature_input, self.inferred_signature)
        };
        Vector {
            name: "ml-dsa-44".into(),
            jwk: serde_json::json!({"kty": "AKP", "alg": "ML-DSA-44", "pub": self.public_key}),
            key_id: ML_DSA_44_THUMBPRINT.into(),
            signature_agent: self.signature_agent.clone(),
            signature_input: input.clone(),
            signature: format!("pq=:{signature}:"),
            legacy: false,
            expires: Some(1735693200),
        }
    }

    #[cfg(feature = "ml-dsa")]
    fn key(&self) -> Key {
        let bytes = URL_SAFE_NO_PAD.decode(self.public_key).unwrap();
        Key::from_ml_dsa_44_public_key_with(&bytes, &KeyOptions::default().allow_test_keys())
            .unwrap()
    }
}

fn mixed_algorithms(mut ed: Vector, pq: &Vector) -> Vector {
    ed.signature_agent = format!("{}, {}", pq.signature_agent, ed.signature_agent);
    ed.signature_input = format!("{}, {}", pq.signature_input, ed.signature_input);
    ed.signature = format!("{}, {}", pq.signature, ed.signature);
    ed
}

fn appendix() -> Vec<Vector> {
    serde_json::from_str(include_str!("fixtures/appendix.json")).unwrap()
}

fn appendix_ml_dsa_44() -> [Vector; 2] {
    serde_json::from_str(include_str!("fixtures/appendix-ml-dsa-44.json")).unwrap()
}

fn vectors() -> Vec<Vector> {
    serde_json::from_str(include_str!("fixtures/algorithms.json")).unwrap()
}

fn vector(name: &str) -> Vector {
    vectors().into_iter().find(|v| v.name == name).unwrap()
}

fn key(v: &Vector) -> Key {
    jwk_key(&v.jwk, &KeyOptions::default().allow_test_keys()).unwrap()
}

fn raw_public_key(v: &Vector) -> [u8; 32] {
    URL_SAFE_NO_PAD
        .decode(v.jwk["x"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn check(
    v: &Vector,
    keys: &[Key],
    method: &str,
    target: &str,
    now: i64,
) -> Result<VerifiedSignature, VerifyError> {
    verify_default(Request::new(method, target, &headers(v)), keys, now)
}

fn check_with(
    v: &Vector,
    keys: &[Key],
    now: i64,
    options: &VerifyOptions,
) -> Result<VerifiedSignature, VerifyError> {
    verify(
        Request::new("GET", TARGET, &headers(v)),
        &Keys(keys),
        now,
        options,
    )
}

fn check_source(v: &Vector, source: &impl KeySource) -> Result<VerifiedSignature, VerifyError> {
    verify(
        Request::new("GET", TARGET, &headers(v)),
        source,
        NOW,
        &VerifyOptions::default(),
    )
}

struct Source {
    agent: &'static str,
    key: Key,
}

impl KeySource for Source {
    fn resolve(&self, agent_url: &str, _key_id: &str) -> Result<&Key, SignatureError> {
        if agent_url != self.agent {
            return Err(SignatureError::UnknownAgent);
        }
        Ok(&self.key)
    }
}

struct NoLookup;

impl KeySource for NoLookup {
    fn resolve(&self, _: &str, _: &str) -> Result<&Key, SignatureError> {
        panic!("rejected candidate reached key lookup");
    }
}

fn headers(v: &Vector) -> [Header<'_>; 4] {
    [
        ("Signature", v.signature.as_bytes()),
        ("Signature-Input", v.signature_input.as_bytes()),
        ("Signature-Agent", v.signature_agent.as_bytes()),
        ("X-Test", b"original".as_slice()),
    ]
}

/// Prepends `count` well-formed candidates, `bad0` first, whose signatures fail.
fn after_failing_candidates(original: &Vector, count: usize) -> Vector {
    let params = original.signature_input.strip_prefix("sig1=").unwrap();
    let mut v = original.clone();
    for index in (0..count).rev() {
        let label = format!("bad{index}");
        let own = params.replace("key=\"sig1\"", &format!("key=\"{label}\""));
        v.signature_input = format!("{label}={own}, {}", v.signature_input);
        v.signature = format!("{label}=:AA==:, {}", v.signature);
        v.signature_agent = format!("{label}=\"{AGENT}\", {}", v.signature_agent);
    }
    v
}

fn failure_labels(result: Result<VerifiedSignature, VerifyError>) -> Vec<String> {
    match result {
        Err(VerifyError::NoValidSignature(failures)) => failures
            .into_iter()
            .map(|failure| {
                assert!(
                    matches!(failure.error, SignatureError::InvalidSignature),
                    "{failure}"
                );
                failure.label
            })
            .collect(),
        other => panic!("expected candidate failures, got {other:?}"),
    }
}

fn labeled_failure(v: &Vector, keys: &[Key], now: i64) -> SignatureFailure {
    let failure = only_failure(check(v, keys, "GET", TARGET, now));
    assert_eq!(failure.label, v.signature_input.split('=').next().unwrap());
    failure
}

fn failure(v: &Vector, keys: &[Key], now: i64, expected: SignatureError) {
    let failure = labeled_failure(v, keys, now);
    assert_eq!(
        std::mem::discriminant(&failure.error),
        std::mem::discriminant(&expected),
        "{failure:?}"
    );
}

fn component_failure(v: &Vector, keys: &[Key], expected: &str) {
    let failure = labeled_failure(v, keys, NOW);
    assert!(
        matches!(
            &failure.error,
            SignatureError::Component { identifier, .. } if identifier == expected
        ),
        "expected component {expected}, got {failure}"
    );
}

fn signature_bytes(v: &Vector) -> Vec<u8> {
    STANDARD
        .decode(v.signature.split(':').nth(1).unwrap())
        .unwrap()
}

#[test]
fn appendix_e_signatures_verify_from_raw_keys() {
    let vectors = appendix();
    for (name, expected_agent) in [
        ("ed25519-current", "https://signature-agent.test/"),
        ("ed25519-legacy", "https://signature-agent.test/"),
        ("ed25519-editor-dictionary", EDITOR_AGENT),
        ("ed25519-editor-legacy", EDITOR_AGENT),
    ] {
        let v = vectors
            .iter()
            .find(|v| v.name == name)
            .unwrap_or_else(|| panic!("missing Appendix E vector: {name}"));
        let public_key = raw_public_key(v);
        let k = Key::from_ed25519_public_key_with(
            &public_key,
            &KeyOptions::default().allow_test_keys(),
        )
        .unwrap_or_else(|err| panic!("raw key for {name}: {err}"));
        assert_eq!(k.key_id(), v.key_id, "{name}");
        let result = check(v, &[k], "GET", TARGET, NOW)
            .unwrap_or_else(|err| panic!("verification failed for {name}: {err}"));
        assert_eq!(result.agent_url, expected_agent, "{name}");
    }
}

#[test]
fn appendix_e_ml_dsa_44_and_dual_signed_requests() {
    let [single, dual] = appendix_ml_dsa_44();

    // E.4.1 carries both signatures. Trust one key at a time so neither
    // signature can mask a failure of the other.
    let ed = Source {
        agent: EDITOR_AGENT,
        key: key(&dual),
    };
    let verified = check_source(&dual, &ed).unwrap();
    assert_eq!(verified.thumbprint, dual.key_id);
    assert_eq!(
        verified.nonce.as_deref(),
        Some(
            "vRV3V7yl+F3BS8h1WdrEELa7FeAgN+menADutjkZtSDmA7NFRHukLLH6hfWyhnIevlKQLRUNkmlYcKSecobKEg=="
        )
    );

    #[cfg(not(feature = "ml-dsa"))]
    assert!(matches!(
        check_source(&single, &NoLookup),
        Err(VerifyError::NoApplicableSignature)
    ));

    #[cfg(feature = "ml-dsa")]
    {
        // E.3.1 and E.4.1 use the same published ML-DSA-44 key.
        let public_key = single.jwk["pub"].as_str().unwrap();
        let bytes = URL_SAFE_NO_PAD.decode(public_key).unwrap();
        assert!(Key::from_ml_dsa_44_public_key(&bytes).is_err());
        let options = KeyOptions::default().allow_test_keys();
        let pq = Source {
            agent: EDITOR_AGENT,
            key: Key::from_ml_dsa_44_public_key_with(&bytes, &options).unwrap(),
        };
        let verified = check_source(&single, &pq).unwrap();
        assert_eq!(verified.thumbprint, single.key_id);
        let verified = check_source(&dual, &pq).unwrap();
        assert_eq!(verified.thumbprint, single.key_id);
        assert_eq!(
            verified.nonce.as_deref(),
            Some(
                "Ha5RCZFI84jYQDAhfGArFchXCVhkUxDaESuQQDtBAsvtRoUzFZDht8CTYsuFNcJ1qv+OBYHjJGL6vv3Emsvp7A=="
            )
        );
    }
}

#[test]
fn appendix_e_requests_reject_an_empty_key_source() {
    let [single, dual] = appendix_ml_dsa_44();
    if !cfg!(feature = "ml-dsa") {
        assert!(matches!(
            check(&single, &[], "GET", TARGET, NOW),
            Err(VerifyError::NoApplicableSignature)
        ));
        failure(&dual, &[], NOW, SignatureError::UnknownKey);
        return;
    }

    failure(&single, &[], NOW, SignatureError::UnknownKey);
    let error = check(&dual, &[], "GET", TARGET, NOW).unwrap_err();
    let VerifyError::NoValidSignature(failures) = error else {
        panic!("{error:?}");
    };
    assert_eq!(failures.len(), 2);
    for (failure, label) in failures.iter().zip(["sig1", "sig2"]) {
        assert_eq!(failure.label, label);
        assert!(matches!(failure.error, SignatureError::UnknownKey));
    }
}

#[test]
fn raw_public_key_still_requires_matching_identity() {
    let different = raw_public_key(&vector("unquoted-agent"));
    let options = KeyOptions::default().allow_test_keys();
    let keys = [Key::from_ed25519_public_key_with(&different, &options).unwrap()];
    for v in appendix() {
        failure(&v, &keys, NOW, SignatureError::UnknownKey);
    }
}

#[test]
fn ed25519_signature_rejects_changed_method() {
    let v = vector("ed25519");
    let result = check(&v, &[key(&v)], "GET", TARGET, NOW).unwrap();
    assert_eq!(result.agent_url, "https://signature-agent.test/");
    let error = check(&v, &[key(&v)], "POST", TARGET, NOW).unwrap_err();
    assert!(
        matches!(&error, VerifyError::NoValidSignature(f) if f.len() == 1 && matches!(f[0].error, SignatureError::InvalidSignature)),
        "{error:?}"
    );
}

#[test]
fn signed_authority_agent_and_header_are_not_rewritable() {
    let v = vector("ed25519");
    let error = check(
        &v,
        &[key(&v)],
        "GET",
        "https://attacker.example/path/to/resource",
        NOW,
    )
    .unwrap_err();
    assert!(
        matches!(&error, VerifyError::NoValidSignature(f) if matches!(f[0].error, SignatureError::InvalidSignature))
    );
    let mut changed = v.clone();
    changed.signature_agent = "sig1=\"https://other.example\"".into();
    failure(&changed, &[key(&v)], NOW, SignatureError::InvalidSignature);
    let v = vector("covered-header");
    check(&v, &[key(&v)], "GET", TARGET, NOW).unwrap();
    let headers = [
        ("signature", v.signature.as_bytes()),
        ("signature-input", v.signature_input.as_bytes()),
        ("signature-agent", v.signature_agent.as_bytes()),
        ("x-test", b"changed".as_slice()),
    ];
    let error = verify_default(Request::new("GET", TARGET, &headers), &[key(&v)], NOW).unwrap_err();
    assert!(
        matches!(&error, VerifyError::NoValidSignature(f) if matches!(f[0].error, SignatureError::InvalidSignature))
    );
    let failure = only_failure(verify_default(
        Request::new("GET", TARGET, &headers[..3]),
        &[key(&v)],
        NOW,
    ));
    assert_eq!(failure.label, "sig1");
    assert!(
        matches!(&failure.error, SignatureError::Component { identifier, .. } if identifier == r#""x-test""#),
        "{failure}"
    );
}

#[test]
fn published_legacy_signature_rejects_signature_authority_and_agent_tampering() {
    let v = appendix().into_iter().find(|v| v.legacy).unwrap();
    let label = v.signature_input.split('=').next().unwrap();
    let k = key(&v);
    let mut changed_signature = v.clone();
    let mut bytes = signature_bytes(&v);
    bytes[0] ^= 1;
    changed_signature.signature = format!("{label}=:{}:", STANDARD.encode(bytes));
    let mut changed_agent = v.clone();
    changed_agent.signature_agent = "\"https://other.example\"".into();

    // The fixture source trusts the key for any agent, so agent tampering
    // reaches cryptographic verification.
    for (name, changed, target) in [
        ("signature", &changed_signature, TARGET),
        ("authority", &v, "https://attacker.example/path/to/resource"),
        ("agent", &changed_agent, TARGET),
    ] {
        let error = check(changed, std::slice::from_ref(&k), "GET", target, NOW).expect_err(name);
        let VerifyError::NoValidSignature(failures) = error else {
            panic!("{name}: expected candidate failure, got {error:?}");
        };
        assert_eq!(failures.len(), 1, "{name}: {failures:?}");
        assert_eq!(failures[0].label, label, "{name}");
        assert!(
            matches!(failures[0].error, SignatureError::InvalidSignature),
            "{name}: {failures:?}"
        );
    }
}

#[test]
fn shared_missing_and_syntax_errors_fail_the_whole_call() {
    let v = vector("ed25519");
    let keys = [key(&v)];
    let check_headers = |headers: &[Header<'_>]| {
        verify_default(Request::new("GET", TARGET, headers), &keys, NOW).unwrap_err()
    };
    let original = [
        ("signature", v.signature.as_bytes()),
        ("signature-input", v.signature_input.as_bytes()),
        ("signature-agent", v.signature_agent.as_bytes()),
    ];
    for (index, (name, _)) in original.into_iter().enumerate() {
        let mut missing = original.to_vec();
        missing.remove(index);
        let error = check_headers(&missing);
        assert!(
            matches!(error, VerifyError::MissingHeader(header) if header.eq_ignore_ascii_case(name)),
            "{error:?}"
        );

        let mut malformed = original;
        malformed[index].1 = b"a=(";
        let error = check_headers(&malformed);
        assert!(
            matches!(error, VerifyError::MalformedHeader { header, .. } if header.eq_ignore_ascii_case(name)),
            "{error:?}"
        );
    }

    let mut both_malformed = v.clone();
    both_malformed.signature = "a=(".into();
    both_malformed.signature_input = "b=(".into();
    assert!(matches!(
        check(&both_malformed, &[], "GET", TARGET, NOW),
        Err(VerifyError::MalformedHeader {
            header: "Signature",
            ..
        })
    ));

    let mut malformed_legacy = v.clone();
    malformed_legacy.signature_agent = "\"https://signature-agent.test".into();
    assert!(matches!(
        check(&malformed_legacy, &keys, "GET", TARGET, NOW),
        Err(VerifyError::MalformedHeader { .. })
    ));
}

#[test]
fn empty_signature_dictionaries_are_malformed() {
    let v = vector("ed25519");
    let keys = [key(&v)];
    for (signature, input, field) in [
        ("", "", "Signature"),
        (" \t", v.signature_input.as_str(), "Signature"),
        (v.signature.as_str(), " \t", "Signature-Input"),
    ] {
        let mut headers = headers(&v);
        headers[0].1 = signature.as_bytes();
        headers[1].1 = input.as_bytes();
        let error = verify_default(Request::new("GET", TARGET, &headers), &keys, NOW).unwrap_err();
        assert!(
            matches!(error, VerifyError::MalformedHeader { header, .. } if header == field),
            "{error:?}"
        );
    }
}

#[test]
fn signature_fields_reject_rfc9651_only_types() {
    let v = vector("ed25519");
    let keys = [key(&v)];
    for (index, value) in [v.signature.as_str(), v.signature_input.as_str()]
        .into_iter()
        .enumerate()
    {
        for parameter in [";ext=@1700", r#";ext=%"text""#] {
            let value = format!("{value}{parameter}");
            let mut headers = headers(&v);
            let field = headers[index].0;
            headers[index].1 = value.as_bytes();
            let error =
                verify_default(Request::new("GET", TARGET, &headers), &keys, NOW).unwrap_err();
            assert!(
                matches!(error, VerifyError::MalformedHeader { header, .. } if header == field),
                "{field}{parameter}: {error:?}"
            );
        }
    }
}

#[test]
fn signature_label_sets_must_match_across_repeated_lines() {
    let v = vector("ed25519");
    let keys = Keys(&[key(&v)]);
    let options = VerifyOptions::default().max_candidates(NonZeroUsize::MIN);
    for (signature, input) in [
        (Some("orphan=:AA==:"), None),
        (None, Some(r#"orphan=();tag="other""#)),
        (
            None,
            Some(r#"orphan=();tag="web-bot-auth";alg="ml-dsa-44""#),
        ),
        (None, Some(r#"orphan=();tag="web-bot-auth";alg="ed25519""#)),
        (Some("other=:AA==:"), Some(r#"orphan=();tag="other""#)),
    ] {
        let mut headers = headers(&v).to_vec();
        headers.extend(signature.map(|value| ("signature", value.as_bytes())));
        headers.extend(input.map(|value| ("signature-input", value.as_bytes())));
        let error = verify(Request::new("GET", TARGET, &headers), &keys, NOW, &options)
            .expect_err("an otherwise valid signature must not hide an orphan label");
        assert!(
            matches!(
                error,
                VerifyError::MalformedHeader {
                    header: "Signature",
                    ..
                }
            ),
            "{error:?}"
        );
    }
}

#[test]
fn duplicate_signature_labels_on_repeated_field_lines_are_rejected() {
    let v = vector("ed25519");
    let original = headers(&v);
    let keys = [key(&v)];
    for (index, name) in ["sIgNaTuRe", "sIgNaTuRe-InPuT"].into_iter().enumerate() {
        let mut headers = original.to_vec();
        headers.push((name, original[index].1));
        let result = verify_default(Request::new("GET", TARGET, &headers), &keys, NOW);
        assert!(matches!(
            result,
            Err(VerifyError::MalformedHeader { header, reason })
                if header == original[index].0 && reason.contains("sig1")
        ));
    }
}

#[test]
fn duplicate_labels_are_rejected_even_when_the_candidate_would_be_skipped() {
    let original = vector("ed25519");
    let params = original
        .signature_input
        .strip_prefix("sig1=")
        .unwrap()
        .replace("key=\"sig1\"", "key=\"skipped\"");
    let options = VerifyOptions::default().max_candidates(NonZeroUsize::MIN);
    let keys = [key(&original)];
    for skipped in [
        "()".to_owned(),
        params.replace("tag=\"web-bot-auth\"", "tag=\"other\""),
        params.replace("alg=\"ed25519\"", "alg=\"ml-dsa-44\""),
        params,
    ] {
        let mut v = original.clone();
        v.signature_input.push_str(&format!(", skipped={skipped}"));
        v.signature.push_str(", skipped=:AA==:");
        check_with(&v, &keys, NOW, &options).unwrap();

        let mut duplicate = v.clone();
        duplicate
            .signature_input
            .push_str(&format!(", skipped={skipped}"));
        assert!(matches!(
            check_with(&duplicate, &keys, NOW, &options),
            Err(VerifyError::MalformedHeader {
                header: "Signature-Input",
                reason,
            }) if reason.contains("skipped")
        ));
        v.signature.push_str(", skipped=:AQ==:");
        assert!(matches!(
            check_with(&v, &keys, NOW, &options),
            Err(VerifyError::MalformedHeader {
                header: "Signature",
                reason,
            }) if reason.contains("skipped")
        ));
    }
}

#[test]
fn request_validation_and_negative_caller_time() {
    let v = vector("ed25519");
    for (method, target, now) in [
        ("GET", TARGET, -1),
        ("", TARGET, NOW),
        ("bad method", TARGET, NOW),
        ("GET", "/relative", NOW),
        ("GET", "https://example.com/#fragment", NOW),
        ("GET", "https://user:pw@example.com/path/to/resource", NOW),
        ("GET", "https://@example.com/path/to/resource", NOW),
        ("GET", "https://EX%41mple.com/path/to/resource", NOW),
        ("GET", "https://ex%2Eample.com/path/to/resource", NOW),
        ("GET", "https://exa|mple.com/path/to/resource", NOW),
        ("GET", "mailto:bot@example.com", NOW),
        ("GET", "https:example.com/path/to/resource", NOW),
        ("GET", "https://example.com/path?q=1#fragment", NOW),
        ("GET", "https://example.com/path to/resource", NOW),
        ("GET", "https://example.com/path\tto/resource", NOW),
        ("GET", "https://example.com/path\r\nX-Injected: 1", NOW),
        ("GET", "https://example.com/path\u{7f}", NOW),
        ("GET", "https://example.com/caf\u{e9}", NOW),
        ("GET", "https://example.com/?q=caf\u{e9}", NOW),
    ] {
        assert!(
            matches!(
                check(&v, &[key(&v)], method, target, now),
                Err(VerifyError::InvalidRequest(_))
            ),
            "{target:?}"
        );
    }
}

#[test]
fn plain_http_targets_are_refused_unless_allowed() {
    let v = vector("ed25519");
    let headers = headers(&v);
    let keys = &Keys(&[key(&v)]);
    let plain = Request::new("GET", "http://example.com/path/to/resource", &headers);
    assert!(matches!(
        verify(plain, keys, NOW, &VerifyOptions::default()),
        Err(VerifyError::InvalidRequest(_))
    ));
    let lenient = VerifyOptions::default().allow_http();
    assert!(verify(plain, keys, NOW, &lenient).is_ok());
    let secure = Request::new("GET", TARGET, &headers);
    assert!(verify(secure, keys, NOW, &VerifyOptions::default()).is_ok());
}

#[test]
fn tag_selection_is_exact_and_not_an_implicit_legacy_mode() {
    let original = vector("ed25519");
    for tag in [";tag=\"other\"", ";tag=web-bot-auth", ";tag=?1", ""] {
        let mut v = original.clone();
        v.signature_input = v.signature_input.replace(";tag=\"web-bot-auth\"", tag);
        assert!(matches!(
            check(&v, &[key(&v)], "GET", TARGET, NOW),
            Err(VerifyError::NoApplicableSignature)
        ));
    }
}

#[test]
fn matching_signature_must_be_a_parameter_free_byte_sequence() {
    let original = vector("ed25519");
    for value in ["sig1=\"not bytes\"", "sig1=(:AA==:)", "sig1=:AA==:;extra"] {
        let mut v = original.clone();
        v.signature = value.into();
        failure(&v, &[key(&v)], NOW, SignatureError::MissingSignature);
    }

    let mut v = original;
    v.signature = "sig1=(:AA==:;bad=:!:)".into();
    assert!(matches!(
        check_source(&v, &NoLookup),
        Err(VerifyError::MalformedHeader {
            header: "Signature",
            ..
        })
    ));
}

#[test]
fn keyid_and_parameter_types_are_strict() {
    let original = vector("ed25519");
    for id in [
        "arbitrary-kid",
        "AA",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
    ] {
        let mut v = original.clone();
        v.signature_input = v.signature_input.replace(&v.key_id, id);
        failure(&v, &[key(&v)], NOW, SignatureError::UnknownKey);
    }
    for replacement in [
        "",
        ";keyid=123",
        ";keyid=\"\"",
        ";keyid=\" \"",
        ";keyid=\"   \"",
    ] {
        let mut v = original.clone();
        v.signature_input = v
            .signature_input
            .replace(&format!(";keyid=\"{}\"", v.key_id), replacement);
        failure(&v, &[key(&v)], NOW, SignatureError::InvalidParameters);
    }
    for (from, to) in [
        ("created=1735689600", "created=\"1735689600\""),
        ("expires=1735693200", "expires=1735693200.0"),
        (";created=1735689600", ""),
        (";expires=1735693200", ""),
        ("alg=\"ed25519\"", "alg=ed25519"),
    ] {
        let mut v = original.clone();
        v.signature_input = v.signature_input.replace(from, to);
        failure(&v, &[key(&v)], NOW, SignatureError::InvalidParameters);
    }
    let mut v = original.clone();
    v.signature_input.push_str(";nonce=123");
    failure(&v, &[key(&v)], NOW, SignatureError::InvalidParameters);
    v = original.clone();
    v.signature_input = v
        .signature_input
        .replace(&v.key_id, &URL_SAFE_NO_PAD.encode([0_u8; 32]));
    failure(&v, &[key(&original)], NOW, SignatureError::UnknownKey);
    failure(&original, &[], NOW, SignatureError::UnknownKey);
}

#[test]
fn profile_requires_origin_and_own_agent_member_coverage() {
    let original = vector("ed25519");
    for (from, to) in [
        ("\"@authority\" ", ""),
        ("\"signature-agent\";key=\"sig1\"", "\"signature-agent\""),
        ("key=\"sig1\"", "key=\"other\""),
    ] {
        let mut v = original.clone();
        v.signature_input = v.signature_input.replace(from, to);
        failure(&v, &[key(&v)], NOW, SignatureError::MissingRequiredCoverage);
    }
    for agent in [
        "other=\"https://signature-agent.test\"",
        "sig1=\"https://signature-agent.test\";extra",
        "sig1=42",
        "sig1=(\"https://signature-agent.test\")",
        "sig1=\"http://signature-agent.test\"",
        "sig1=\"/relative\"",
    ] {
        let mut v = original.clone();
        v.signature_agent = agent.into();
        failure(&v, &[key(&v)], NOW, SignatureError::InvalidAgent);
    }
    let v = vector("target-uri");
    check(&v, &[key(&v)], "GET", TARGET, NOW).unwrap();
    let mut legacy = appendix()
        .into_iter()
        .find(|v| v.name == "ed25519-legacy")
        .unwrap();
    legacy.signature_input = legacy
        .signature_input
        .replace("\"signature-agent\"", "\"signature-agent\";key=\"sig2\"");
    failure(
        &legacy,
        &[key(&legacy)],
        NOW,
        SignatureError::MissingRequiredCoverage,
    );
}

#[test]
fn uncovered_agent_members_cannot_change_a_missing_coverage_error() {
    let mut v = vector("ed25519");
    let (_, params) = v.signature_input.split_once(')').unwrap();
    v.signature_input = format!(r#"sig1=("@authority"){params}"#);
    for size in [0, 1024] {
        let padding = "x".repeat(size);
        for extra in ["", r#", sig1="https://agent.test""#, ", sig1=42"] {
            v.signature_agent = format!(r#"spare="https://other.test/{padding}"{extra}"#);
            assert!(matches!(
                only_failure(check_source(&v, &NoLookup)).error,
                SignatureError::MissingRequiredCoverage
            ));
        }
    }
}

#[test]
fn named_agent_coverage_rejects_invalid_members_after_last_wins() {
    let mut v = vector("ed25519");
    let keys = [key(&v)];
    let own = r#""signature-agent";key="sig1""#;
    let other = r#""signature-agent";key="other""#;
    v.signature_input = v.signature_input.replace(own, &format!("{own} {other}"));
    let with_valid_member = format!(
        r#"{}, other="https://other.example", ignored="{}""#,
        v.signature_agent,
        "x".repeat(1024)
    );
    for member in [
        r#"other="https://other.example";extra"#,
        r#"other=("https://other.example");extra"#,
        r#"other=("https://other.example")"#,
        "other=42",
        r#"other="http://other.example""#,
        r#"other="/relative""#,
        r#"other="https://user@other.example/""#,
        r#"other="https://other.example/#fragment""#,
    ] {
        v.signature_agent = format!("{with_valid_member}, {member}");
        assert!(matches!(
            only_failure(check(&v, &keys, "GET", TARGET, NOW)).error,
            SignatureError::Component { identifier, .. } if identifier == other
        ));
    }
    // A valid secondary member can still be selected, but the original
    // signature does not cover the additional component.
    v.signature_agent = with_valid_member;
    failure(&v, &keys, NOW, SignatureError::InvalidSignature);

    v.signature_agent.push_str(", ignored=:!:");
    assert!(matches!(
        check(&v, &keys, "GET", TARGET, NOW),
        Err(VerifyError::MalformedHeader {
            header: "Signature-Agent",
            ..
        })
    ));
}

#[test]
fn time_endpoints_are_inclusive_without_skew() {
    // The Appendix E dictionary signatures are valid for a century.
    let exact = VerifyOptions::default().clock_skew(0).allow_any_age();
    let originals =
        std::iter::once((vector("ed25519"), 1735693200)).chain(appendix().into_iter().map(|v| {
            let expires = v.expires.unwrap();
            (v, expires)
        }));
    for (original, expires) in originals {
        for now in [1735689600, expires] {
            check_with(&original, &[key(&original)], now, &exact).unwrap();
        }
        failure_with(&original, 1735689599, &exact, SignatureError::NotYetValid);
        failure_with(&original, expires + 1, &exact, SignatureError::Expired);
        for (from, to) in [
            ("created=1735689600".to_owned(), "created=-1".to_owned()),
            (format!("expires={expires}"), "expires=-1".to_owned()),
            (
                "created=1735689600".to_owned(),
                format!("created={}", expires + 1),
            ),
        ] {
            let mut v = original.clone();
            v.signature_input = v.signature_input.replace(&from, &to);
            failure(&v, &[key(&v)], NOW, SignatureError::InvalidTimeWindow);
        }
    }
}

#[test]
fn ed25519_algorithm_can_be_explicit_or_inferred() {
    for name in ["ed25519", "ed-inferred"] {
        let v = vector(name);
        check(&v, &[key(&v)], "GET", TARGET, NOW).unwrap();
    }
    let original = vector("ed25519");
    for literal in ["ecdsa-p256-sha256", "Ed25519", ""] {
        let mut v = original.clone();
        v.signature_input = v
            .signature_input
            .replace("alg=\"ed25519\"", &format!("alg=\"{literal}\""));
        assert!(
            matches!(
                check(&v, &[], "GET", TARGET, NOW),
                Err(VerifyError::NoApplicableSignature)
            ),
            "{literal:?}"
        );
    }
}

#[cfg(feature = "ml-dsa")]
#[test]
fn ml_dsa_44_import_rejects_test_keys_by_default_and_checks_length() {
    let fixture = MlDsa44Fixture::load();
    let mut bytes = URL_SAFE_NO_PAD.decode(fixture.public_key).unwrap();
    assert_eq!(
        Key::from_ml_dsa_44_public_key(&bytes)
            .unwrap_err()
            .to_string(),
        "pub: published test key"
    );
    assert_eq!(fixture.key().key_id(), ML_DSA_44_THUMBPRINT);

    bytes.push(0);
    let options = KeyOptions::default().allow_test_keys();
    for wrong_length in [&bytes[..1311], &bytes[..]] {
        assert_eq!(
            Key::from_ml_dsa_44_public_key_with(wrong_length, &options)
                .unwrap_err()
                .to_string(),
            "pub: expected 1312 ML-DSA-44 public-key bytes"
        );
    }
}

#[cfg(feature = "ml-dsa")]
#[test]
fn ml_dsa_44_primitive_verifies_openssl_signature_over_the_exact_base() {
    let fixture = MlDsa44Fixture::load();
    let v = fixture.request(true);
    let key = fixture.key();
    let base = format!(
        "\"@method\": GET\n\"@authority\": example.com\n\"signature-agent\";key=\"pq\": \"{AGENT}\"\n\"@signature-params\": {}",
        v.signature_input.strip_prefix("pq=").unwrap()
    );
    let mut signature = signature_bytes(&v);
    verify_signature(&key, base.as_bytes(), &signature).unwrap();
    assert!(matches!(
        verify_signature(&key, format!("{base}\n").as_bytes(), &signature),
        Err(SignatureError::InvalidSignature)
    ));

    signature.push(0);
    for wrong_length in [&signature[..2419], &signature[..]] {
        assert!(matches!(
            verify_signature(&key, base.as_bytes(), wrong_length),
            Err(SignatureError::InvalidSignature)
        ));
    }
    signature.pop();
    signature[2419] = 0xff; // Last hint count exceeds the encoding's limit.
    assert!(matches!(
        verify_signature(&key, base.as_bytes(), &signature),
        Err(SignatureError::InvalidSignature)
    ));
}

#[cfg(feature = "ml-dsa")]
#[test]
fn ml_dsa_44_requests_verify_with_explicit_and_inferred_algorithms() {
    let fixture = MlDsa44Fixture::load();
    let keys = [fixture.key()];
    for explicit in [true, false] {
        let mut v = fixture.request(explicit);
        let verified = check(&v, &keys, "GET", TARGET, NOW).unwrap();
        assert_eq!(verified.agent_url, format!("{AGENT}/"));
        assert_eq!(verified.thumbprint, ML_DSA_44_THUMBPRINT);

        let failure = only_failure(check(&v, &keys, "POST", TARGET, NOW));
        assert_eq!(failure.label, "pq");
        assert!(matches!(failure.error, SignatureError::InvalidSignature));

        let mut signature = signature_bytes(&v);
        signature[0] ^= 1; // Corrupt the challenge.
        v.signature = format!("pq=:{}:", STANDARD.encode(signature));
        let failure = only_failure(check(&v, &keys, "GET", TARGET, NOW));
        assert_eq!(failure.label, "pq");
        assert!(matches!(failure.error, SignatureError::InvalidSignature));
    }
}

#[cfg(feature = "ml-dsa")]
#[test]
fn wrong_sized_explicit_ml_dsa_44_signatures_fail_before_key_lookup() {
    let mut v = MlDsa44Fixture::load().request(true);
    let bytes = [0u8; 2421];
    for length in [2419, 2421] {
        v.signature = format!("pq=:{}:", STANDARD.encode(&bytes[..length]));
        let failure = only_failure(check_source(&v, &NoLookup));
        assert_eq!(failure.label, "pq");
        assert!(matches!(failure.error, SignatureError::InvalidSignature));
    }
}

#[cfg(feature = "ml-dsa")]
#[test]
fn ml_dsa_44_candidates_cannot_use_a_resolved_ed25519_key() {
    let fixture = MlDsa44Fixture::load();
    let ed = vector("ed25519");
    let source = Hooked::new(&ed, |_, _, _| panic!("mismatched key reached verification"));
    for explicit in [true, false] {
        let mut v = fixture.request(explicit);
        v.signature_input = v.signature_input.replace(ML_DSA_44_THUMBPRINT, &ed.key_id);
        let failure = only_failure(check_source(&v, &source));
        assert_eq!(failure.label, "pq");
        if explicit {
            assert!(matches!(failure.error, SignatureError::InvalidParameters));
        } else {
            assert!(matches!(failure.error, SignatureError::InvalidSignature));
        }
    }
}

#[cfg(not(feature = "ml-dsa"))]
#[test]
fn ml_dsa_44_requests_are_rejected_without_key_lookup_when_disabled() {
    let fixture = MlDsa44Fixture::load();
    assert!(matches!(
        check_source(&fixture.request(true), &NoLookup),
        Err(VerifyError::NoApplicableSignature)
    ));
    let failure = only_failure(check_source(&fixture.request(false), &NoLookup));
    assert_eq!(failure.label, "pq");
    assert!(matches!(failure.error, SignatureError::InvalidSignature));
}

#[test]
fn ml_dsa_44_candidate_slots_depend_on_feature_but_unknown_keys_spend_no_crypto() {
    let pq = MlDsa44Fixture::load().request(true);
    let mixed = mixed_algorithms(vector("ed25519"), &pq);
    let keys = [key(&mixed)];
    let options = VerifyOptions::default();
    let verified = check_with(&mixed, &keys, NOW, &options).unwrap();
    assert_eq!(verified.thumbprint, mixed.key_id);

    let limited = check_with(
        &mixed,
        &keys,
        NOW,
        &options.max_candidates(NonZeroUsize::MIN),
    );
    #[cfg(not(feature = "ml-dsa"))]
    assert_eq!(limited.unwrap().thumbprint, mixed.key_id);
    #[cfg(feature = "ml-dsa")]
    {
        let failure = only_failure(limited);
        assert_eq!(failure.label, "pq");
        assert!(matches!(failure.error, SignatureError::UnknownKey));
    }
}

#[cfg(feature = "ml-dsa")]
#[test]
fn mixed_algorithms_follow_input_order_and_share_the_crypto_budget() {
    let fixture = MlDsa44Fixture::load();
    let pq = fixture.request(true);
    let ed = vector("ed25519");
    let keys = [fixture.key(), key(&ed)];
    let mut mixed = mixed_algorithms(ed.clone(), &pq);
    let options = VerifyOptions::default();
    let verified = check_with(&mixed, &keys, NOW, &options).unwrap();
    assert_eq!(verified.thumbprint, pq.key_id);

    let pq_first = std::mem::replace(
        &mut mixed.signature_input,
        format!("{}, {}", ed.signature_input, pq.signature_input),
    );
    let verified = check_with(&mixed, &keys, NOW, &options).unwrap();
    assert_eq!(verified.thumbprint, ed.key_id);

    let mut tampered = signature_bytes(&pq);
    tampered[0] ^= 1;
    mixed.signature_input = pq_first;
    mixed.signature = format!("pq=:{}:, {}", STANDARD.encode(tampered), ed.signature);
    let failure = only_failure(check_with(&mixed, &keys, NOW, &options));
    assert_eq!(failure.label, "pq");
    assert!(matches!(failure.error, SignatureError::InvalidSignature));
    let two = options.max_verifications(NonZeroUsize::new(2).unwrap());
    let verified = check_with(&mixed, &keys, NOW, &two).unwrap();
    assert_eq!(verified.thumbprint, ed.key_id);
}

#[test]
fn wrong_sized_ed25519_signatures_fail_before_key_lookup_and_coverage() {
    let mut v = vector("ed25519");
    let bytes = [0; 65];
    let limit = VerifyOptions::default().max_covered_bytes(NonZeroUsize::new(1).unwrap());
    for length in [0, 63, 65] {
        v.signature = format!("sig1=:{}:", STANDARD.encode(&bytes[..length]));
        failure(&v, &[], NOW, SignatureError::InvalidSignature);
        failure_with(&v, NOW, &limit, SignatureError::InvalidSignature);
    }
}

#[test]
fn uncovered_agent_members_do_not_change_key_lookup_or_coverage() {
    struct CountingSource {
        key: Key,
        lookups: std::cell::Cell<usize>,
    }

    impl KeySource for CountingSource {
        fn resolve(&self, agent_url: &str, key_id: &str) -> Result<&Key, SignatureError> {
            assert_eq!(agent_url, "https://signature-agent.test/");
            assert_eq!(key_id, self.key.key_id());
            self.lookups.set(self.lookups.get() + 1);
            Ok(&self.key)
        }
    }

    let mut v = vector("ed25519");
    let source = CountingSource {
        key: key(&v),
        lookups: std::cell::Cell::new(0),
    };
    let check_once = |v: &Vector| {
        let verified = check_source(v, &source).unwrap();
        assert_eq!(source.lookups.take(), 1);
        verified
    };
    let original = check_once(&v);
    let signed = v.signature_agent;
    for size in [0, 1024] {
        let padding = "x".repeat(size);
        v.signature_agent = format!(r#"spare="https://other.test/{padding}", {signed}"#);
        let verified = check_once(&v);
        assert_eq!(verified.agent_url, original.agent_url);
        assert_eq!(verified.covered_components, original.covered_components);
        assert_eq!(verified.covered_bytes, original.covered_bytes);
    }
}

#[test]
fn an_unknown_key_spends_a_candidate_slot_but_not_a_verification_attempt() {
    let mut v = vector("ed25519");
    let source = Index([(agent_identifier(AGENT).unwrap(), key(&v))].into());
    let signed = v.signature_input;
    let unknown = signed
        .replace("sig1", "spare")
        .replace(&v.key_id, &URL_SAFE_NO_PAD.encode([0_u8; 32]));
    let signature = v.signature.strip_prefix("sig1=").unwrap();
    v.signature = format!("{}, spare={signature}", v.signature);
    v.signature_agent = format!(r#"{}, spare="{AGENT}""#, v.signature_agent);
    v.signature_input = format!("{unknown}, {signed}");

    let one = VerifyOptions::default().max_candidates(NonZeroUsize::MIN);
    let failure = only_failure(verify(
        Request::new("GET", TARGET, &headers(&v)),
        &source,
        NOW,
        &one,
    ));
    assert_eq!(failure.label, "spare");
    assert!(matches!(failure.error, SignatureError::UnknownKey));
    assert_eq!(check_source(&v, &source).unwrap().thumbprint, v.key_id);

    v.signature_input = format!("{signed}, {unknown}");
    assert_eq!(check_source(&v, &source).unwrap().thumbprint, v.key_id);
}

#[test]
fn later_valid_candidate_survives_pre_crypto_rejections_and_unrelated_members() {
    let original = vector("ed25519");
    let params = original.signature_input.strip_prefix("sig1=").unwrap();
    let signature = original.signature.strip_prefix("sig1=").unwrap();
    let options = VerifyOptions::default();
    for earlier in [
        format!(
            "bad={}",
            params.replace("alg=\"ed25519\"", "alg=\"unknown\"")
        ),
        format!(
            "bad={}",
            params.replace(&original.key_id, &URL_SAFE_NO_PAD.encode([0_u8; 32]))
        ),
        format!(
            "bad={}",
            params.replace("tag=\"web-bot-auth\"", "tag=\"other\"")
        ),
    ] {
        let mut v = original.clone();
        v.signature_input = format!(
            "{}, {}",
            earlier.replace("key=\"sig1\"", "key=\"bad\""),
            original.signature_input
        );
        v.signature = format!("bad={signature}, {}", original.signature);
        v.signature_agent = format!(
            "bad=\"https://signature-agent.test\", {}",
            original.signature_agent
        );
        check_with(&v, &[key(&v)], NOW, &options).unwrap();
    }
    let mut v = original.clone();
    v.signature = format!("unrelated=(42), {}", v.signature);
    v.signature_agent = format!("unrelated=42;bad, unused=17, {}", v.signature_agent);
    v.signature_input = format!("unrelated=42, {}", v.signature_input);
    check(&v, &[key(&v)], "GET", TARGET, NOW).unwrap();
    v.signature.push_str(", syntax=(");
    assert!(matches!(
        check(&v, &[key(&v)], "GET", TARGET, NOW),
        Err(VerifyError::MalformedHeader { .. })
    ));
}

#[test]
fn later_legacy_candidate_reports_the_agent_after_an_earlier_failure() {
    let mut v = appendix().into_iter().find(|v| v.legacy).unwrap();
    let (_, input) = v.signature_input.split_once('=').unwrap();
    v.signature_input = format!("bad={input}, good={input}");
    let (_, signature) = v.signature.split_once('=').unwrap();
    v.signature = format!("bad=:AA==:, good={signature}");
    let keys = [key(&v)];

    let verified = check_with(&v, &keys, NOW, &VerifyOptions::default()).unwrap();
    assert_eq!(verified.agent_url, "https://signature-agent.test/");
}

#[test]
fn all_candidate_failures_are_returned_in_input_order() {
    let mut v = vector("ed25519");
    let params = v
        .signature_input
        .strip_prefix("sig1=")
        .unwrap()
        .replace("key=\"sig1\"", "key=\"second\"");
    v.signature_input = format!("{}, second={params}", v.signature_input);
    v.signature = "second=:AA==:;extra, sig1=:AA==:".into();
    let two = VerifyOptions::default().max_candidates(NonZeroUsize::new(2).unwrap());
    let error = check_with(&v, &[key(&v)], NOW, &two).unwrap_err();
    let VerifyError::NoValidSignature(f) = error else {
        panic!("{error:?}")
    };
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].label, "sig1");
    assert!(matches!(f[0].error, SignatureError::InvalidSignature));
    assert_eq!(f[1].label, "second");
    assert!(matches!(f[1].error, SignatureError::MissingSignature));
}

#[test]
fn candidate_limit_bounds_fallback_before_crypto() {
    let original = vector("ed25519");
    let keys = [key(&original)];
    let defaults = VerifyOptions::default();
    let within_limit = after_failing_candidates(&original, 7);
    check_with(&within_limit, &keys, NOW, &defaults).unwrap();

    let over_limit = after_failing_candidates(&original, 8);
    let expected: Vec<_> = (0..8).map(|index| format!("bad{index}")).collect();
    assert_eq!(
        failure_labels(check_with(&over_limit, &keys, NOW, &defaults)),
        expected
    );

    let nine = defaults.max_candidates(NonZeroUsize::new(9).unwrap());
    check_with(&over_limit, &keys, NOW, &nine).unwrap();
}

#[test]
fn crypto_limit_stops_fallback_after_a_verification_attempt() {
    let original = vector("ed25519");
    let keys = [key(&original)];
    let mut v = after_failing_candidates(&original, 1);
    v.signature_input = v.signature_input.replacen(r#""@method""#, r#""@path""#, 1);

    // The signature for sig1 has the right length but is invalid for bad0's base.
    let signature = original.signature.strip_prefix("sig1=").unwrap();
    v.signature = format!("bad0={signature}, {}", original.signature);

    let defaults = VerifyOptions::default();
    let failure = only_failure(check_with(&v, &keys, NOW, &defaults));
    assert_eq!(failure.label, "bad0");
    assert!(matches!(failure.error, SignatureError::InvalidSignature));

    let two = defaults.max_verifications(NonZeroUsize::new(2).unwrap());
    let verified = check_with(&v, &keys, NOW, &two).unwrap();
    assert_eq!(verified.nonce, None);
    assert_eq!(
        verified.covered_components,
        [
            r#""@method""#,
            r#""@authority""#,
            r#""signature-agent";key="sig1""#,
        ]
    );
}

#[test]
fn fallback_gets_a_fresh_base_and_coverage_budget() {
    let original = vector("ed25519");
    let keys = [key(&original)];
    let defaults = VerifyOptions::default();
    let expected = check_with(&original, &keys, NOW, &defaults).unwrap();
    let options = defaults.max_covered_bytes(NonZeroUsize::new(expected.covered_bytes).unwrap());

    let mut v = after_failing_candidates(&original, 1);
    let signature = original.signature.strip_prefix("sig1=").unwrap();
    v.signature = format!("bad0={signature}, {}", original.signature);
    v.signature_input = v.signature_input.replacen(
        r#""signature-agent";key="bad0")"#,
        r#""signature-agent";key="bad0" "x-test")"#,
        1,
    );

    let first = only_failure(check_with(
        &v,
        &keys,
        NOW,
        &options.max_candidates(NonZeroUsize::MIN),
    ));
    assert_eq!(first.label, "bad0");
    assert!(matches!(first.error, SignatureError::CoverageTooLarge));

    let verified = check_with(&v, &keys, NOW, &options).unwrap();
    assert_eq!(verified.covered_bytes, expected.covered_bytes);
    assert_eq!(verified.covered_components, expected.covered_components);
}

#[test]
fn candidate_limit_skips_other_tags() {
    let original = vector("ed25519");
    let one = VerifyOptions::default().max_candidates(NonZeroUsize::MIN);

    let mut other_tag = original.clone();
    let params = original.signature_input.strip_prefix("sig1=").unwrap();
    other_tag.signature_input = format!(
        "other={}, {}",
        params.replace("tag=\"web-bot-auth\"", "tag=\"other\""),
        original.signature_input
    );
    other_tag.signature.push_str(", other=:AA==:");
    check_with(&other_tag, &[key(&original)], NOW, &one).unwrap();
}

#[test]
fn max_candidates_skips_explicitly_unsupported_algorithms() {
    let explicit = vector("ed25519");
    let params = explicit.signature_input.strip_prefix("sig1=").unwrap();
    let one = VerifyOptions::default().max_candidates(NonZeroUsize::MIN);
    for algorithm in ["ML-DSA-44", "ml-dsa-65", "ml-dsa-87", "unknown"] {
        let unsupported = params
            .replace("key=\"sig1\"", "key=\"pq\"")
            .replace("alg=\"ed25519\"", &format!("alg=\"{algorithm}\""));
        for name in ["ed25519", "ed-inferred"] {
            let mut v = vector(name);
            v.signature_input = format!("pq={unsupported}, {}", v.signature_input);
            // Signature order does not select candidates; no pq agent is needed.
            v.signature = format!("{}, pq=:AA==:", v.signature);
            let verified = check_with(&v, &[key(&v)], NOW, &one).unwrap();
            assert_eq!(verified.agent_url, format!("{AGENT}/"));
        }
    }
}

#[test]
fn absent_and_malformed_algorithms_still_consume_candidate_slots() {
    let original = vector("ed25519");
    let one = VerifyOptions::default().max_candidates(NonZeroUsize::MIN);
    let two = VerifyOptions::default().max_candidates(NonZeroUsize::new(2).unwrap());
    for algorithm in ["", ";alg=ed25519", ";alg=?1", ";alg=123", ";alg=:AA==:"] {
        let mut v = after_failing_candidates(&original, 1);
        v.signature_input = v.signature_input.replacen(";alg=\"ed25519\"", algorithm, 1);
        let failure = only_failure(check_with(&v, &[key(&v)], NOW, &one));
        assert_eq!(failure.label, "bad0");
        if algorithm.is_empty() {
            assert!(matches!(failure.error, SignatureError::InvalidSignature));
        } else {
            assert!(matches!(failure.error, SignatureError::InvalidParameters));
        }
        let verified = check_with(&v, &[key(&v)], NOW, &two).unwrap();
        assert_eq!(verified.agent_url, format!("{AGENT}/"));
    }
}

#[test]
fn candidate_eligibility_uses_the_last_parameter_value() {
    let original = vector("ed25519");
    let one = VerifyOptions::default().max_candidates(NonZeroUsize::MIN);
    for (replace, parameters, skipped) in [
        (
            r#";alg="ed25519""#,
            r#";alg="ed25519";alg="ml-dsa-65""#,
            true,
        ),
        (
            r#";alg="ed25519""#,
            r#";alg="ml-dsa-65";alg="ed25519""#,
            false,
        ),
        (
            r#";tag="web-bot-auth""#,
            r#";tag="web-bot-auth";tag="other""#,
            true,
        ),
        (
            r#";tag="web-bot-auth""#,
            r#";tag="other";tag="web-bot-auth""#,
            false,
        ),
    ] {
        let mut v = after_failing_candidates(&original, 1);
        v.signature_input = v.signature_input.replacen(replace, parameters, 1);
        if skipped {
            let verified = check_with(&v, &[key(&v)], NOW, &one).unwrap();
            assert_eq!(verified.agent_url, format!("{AGENT}/"));
        } else {
            let failure = only_failure(check_with(&v, &[key(&v)], NOW, &one));
            assert_eq!(failure.label, "bad0");
            assert!(matches!(failure.error, SignatureError::InvalidSignature));
        }
    }
}

#[test]
fn repeated_signature_parameters_keep_their_original_positions() {
    let mut v = vector("ed25519");
    let keys = [key(&v)];
    v.signature_input
        .push_str(r#";alg="unknown";alg="ed25519""#);
    check(&v, &keys, "GET", TARGET, NOW).unwrap();

    v.signature_input.push_str(";alg=ed25519");
    failure(&v, &keys, NOW, SignatureError::InvalidParameters);
    v.signature_input.push_str(";tag");
    assert!(matches!(
        check(&v, &keys, "GET", TARGET, NOW),
        Err(VerifyError::NoApplicableSignature)
    ));
}

#[test]
fn signature_input_checks_duplicates_and_syntax_past_the_candidate_limit() {
    let mut v = vector("ed25519");
    let one = VerifyOptions::default().max_candidates(NonZeroUsize::MIN);
    let keys = [key(&v)];
    v.signature_input = format!("{0}, {0}", v.signature_input);
    assert!(matches!(
        check_with(&v, &keys, NOW, &one),
        Err(VerifyError::MalformedHeader { header: "Signature-Input", reason })
            if reason == "duplicate label `sig1`"
    ));

    v.signature_input.push_str(r#", bad=("@method";ext=:!:)"#);
    v.signature.push_str(", bad=:AA==:");
    assert!(matches!(
        check_with(&v, &keys, NOW, &one),
        Err(VerifyError::MalformedHeader { header: "Signature-Input", reason })
            if !reason.starts_with("duplicate label")
    ));
}

#[test]
fn skipped_algorithms_still_require_shared_syntax_and_fit_the_byte_limit() {
    let mut v = vector("ed25519");
    v.signature_input = v
        .signature_input
        .replace("alg=\"ed25519\"", "alg=\"ml-dsa-65\"");
    let one = VerifyOptions::default().max_candidates(NonZeroUsize::MIN);
    for index in 0..3 {
        let mut headers = headers(&v);
        let name = headers[index].0;
        let malformed = format!(
            "{}, malformed=(",
            std::str::from_utf8(headers[index].1).unwrap()
        );
        headers[index].1 = malformed.as_bytes();
        assert!(matches!(
            verify(Request::new("GET", TARGET, &headers), &Keys(&[]), NOW, &one),
            Err(VerifyError::MalformedHeader { header, .. }) if header == name
        ));
    }
    let used = v.signature.len() + v.signature_input.len() + v.signature_agent.len();
    v.signature_input.push_str(&" ".repeat(65_536 - used));
    assert!(matches!(
        check_with(&v, &[], NOW, &one),
        Err(VerifyError::NoApplicableSignature)
    ));
    v.signature_input.push(' ');
    assert!(matches!(
        check_with(&v, &[], NOW, &one),
        Err(VerifyError::InvalidRequest(reason))
            if reason == "signature fields exceed the byte limit"
    ));
}

#[test]
fn clock_skew_extends_both_time_endpoints() {
    let v = vector("ed25519");
    let (created, expires) = (1735689600, 1735693200);
    let skew = VerifyOptions::default().clock_skew(1).allow_any_age();
    for now in [created - 1, expires + 1] {
        check_with(&v, &[key(&v)], now, &skew).unwrap();
    }
    failure_with(&v, created - 2, &skew, SignatureError::NotYetValid);
    failure_with(&v, expires + 2, &skew, SignatureError::Expired);
}

#[test]
fn clock_skew_does_not_overflow_or_relax_window_validation() {
    let v = vector("ed25519");
    let skew = VerifyOptions::default().clock_skew(u32::MAX);
    failure_with(&v, i64::MAX, &skew, SignatureError::Expired);

    let mut inverted = v.clone();
    inverted.signature_input = inverted
        .signature_input
        .replace("created=1735689600", "created=1735693201");
    failure_with(&inverted, NOW, &skew, SignatureError::InvalidTimeWindow);
}

#[test]
fn verify_rejects_negative_caller_time() {
    let v = vector("ed25519");
    let skew = VerifyOptions::default().clock_skew(u32::MAX);
    assert!(matches!(
        check_with(&v, &[key(&v)], -1, &skew),
        Err(VerifyError::InvalidRequest(_))
    ));
}

#[test]
fn the_query_is_not_part_of_the_agent_identifier() {
    let v = vector("query-agent");
    let result = check(&v, &[key(&v)], "GET", TARGET, NOW).unwrap();
    assert_eq!(result.agent_url, "https://signature-agent.test/");
    for url in [
        AGENT,
        "https://signature-agent.test/?version=1",
        "https://%53IGNATURE-AGENT.TEST:00443/?version=2",
    ] {
        let index = Index([(agent_identifier(url).unwrap(), key(&v))].into());
        check_source(&v, &index).unwrap();
    }
}

// Signed with RFC 8032 §7.1 TEST 1. The vector mirrors Google's directory:
// keyid is the opaque JWK kid, not the thumbprint.
#[test]
fn signature_with_opaque_kid_authenticates_agent() {
    let v = vector("opaque-kid");
    let result = check(&v, &[key(&v)], "GET", TARGET, NOW).unwrap();
    assert_eq!(result.agent_url, "https://signature-agent.test/");
}

#[test]
fn verified_signature_reports_the_key_thumbprint() {
    for name in ["ed25519", "opaque-kid"] {
        let v = vector(name);
        let result = check(&v, &[key(&v)], "GET", TARGET, NOW).unwrap();
        assert_eq!(result.thumbprint, v.key_id, "{name}");
    }
}

#[test]
fn kid_does_not_replace_thumbprint_lookup() {
    let original = vector("ed25519");
    let mut v = original.clone();
    v.jwk["kid"] = "arbitrary label".into();
    let k = key(&v);
    assert_eq!(k.key_id(), original.key_id);
    check(&v, &[k], "GET", TARGET, NOW).unwrap();
    v.signature_input = v.signature_input.replace(&v.key_id, "arbitrary label");
    failure(&v, &[key(&original)], NOW, SignatureError::UnknownKey);
}

#[test]
fn unknown_metadata_does_not_prevent_verification() {
    let v = vector("metadata");
    let verified = check(&v, &[key(&v)], "GET", TARGET, NOW).unwrap();
    assert_eq!(verified.nonce.as_deref(), Some("opaque nonce"));
}

#[test]
fn non_string_components_preserve_errors_and_candidate_selection() {
    let mut v = vector("ed25519");
    v.signature_input = v.signature_input.replacen('(', "(42;flag=?1 0 ", 1);
    assert!(matches!(
        only_failure(check_source(&v, &NoLookup)).error,
        SignatureError::Component { identifier, .. } if identifier == "42;flag"
    ));

    v.signature_input.push_str(r#";tag="other""#);
    assert!(matches!(
        check_source(&v, &NoLookup),
        Err(VerifyError::NoApplicableSignature)
    ));

    v.signature_input = v.signature_input.replacen(" 0 ", " 0;bad=:!: ", 1);
    assert!(matches!(
        check_source(&v, &NoLookup),
        Err(VerifyError::MalformedHeader {
            header: "Signature-Input",
            ..
        })
    ));
}

#[test]
fn unsupported_component_classes_fail_before_cryptography() {
    let original = vector("ed25519");
    for component in [
        r#""@query-param""#,
        r#""@query-param";name=q"#,
        r#""@query-param";name="q";key="q""#,
        r#""@query-param";name="q";sf"#,
        "\"@request-target\"",
        "\"@status\"",
        "\"@signature-params\"",
        "\"@unknown\"",
        "\"@method\";sf",
        "\"@authority\";key=\"a\"",
        "\"x-test\";sf",
        "\"x-test\";bs",
        "\"x-test\";tr",
        "\"x-test\";req",
        "\"x-test\";name=\"a\"",
        "\"x-test\";key=\"a\"",
        "\"signature\";key=\"inner\"",
        "\"signature-input\";key=\"inner\"",
        "\"content-digest\";key=sha-256",
        "\"content-digest\";key=\"sha-256\";sf",
        "\"want-repr-digest\";key=\"sha-512\";tr",
        "\"x-test\";unknown",
        "\"x-test\";sf=?0",
        "\"x-test\";bs=?0",
        "\"x-test\";tr=?0",
        "\"x-test\";bs;sf",
        "\"x-test\";bs;key=\"a\"",
        "\"X-Test\"",
        "42",
        "\"@method\"",
    ] {
        let mut v = original.clone();
        v.signature_input = v
            .signature_input
            .replace("(\"@method\"", &format!("(\"@method\" {component}"));
        let failure = only_failure(check_source(&v, &NoLookup));
        assert_eq!(failure.label, "sig1");
        assert!(matches!(
            &failure.error,
            SignatureError::Component { identifier, .. } if identifier == component
        ));
    }
    for selection in [
        "\"signature-agent\";key=\"sig1\";sf",
        "\"signature-agent\";key=\"sig1\";bs",
        "\"signature-agent\";key=\"sig1\";tr",
        "\"signature-agent\";key=\"sig1\";req",
        "\"signature-agent\";key=\"sig1\";name=\"a\"",
        "\"signature-agent\";key=\"sig1\";unknown",
        "\"signature-agent\";key=1",
        "\"signature-agent\";key=?1",
    ] {
        let mut v = original.clone();
        v.signature_input = v
            .signature_input
            .replace("\"signature-agent\";key=\"sig1\"", selection);
        // A true Structured Fields parameter serializes without `=?1`.
        let identifier = selection.strip_suffix("=?1").unwrap_or(selection);
        component_failure(&v, &[key(&original)], identifier);
    }
    let mut legacy = appendix().into_iter().find(|v| v.legacy).unwrap();
    legacy.signature_input = legacy
        .signature_input
        .replace("\"signature-agent\"", "\"signature-agent\";sf");
    component_failure(&legacy, &[key(&legacy)], "\"signature-agent\";sf");
}

#[test]
fn own_agent_dictionary_and_key_parameters_use_last_occurrence() {
    let original = vector("ed25519");
    let mut v = original.clone();
    v.signature_agent = format!(
        "sig1=\"https://wrong.example\", {}",
        original.signature_agent
    );
    check(&v, &[key(&v)], "GET", TARGET, NOW).unwrap();
    v.signature_agent = format!(
        "{}, sig1=\"https://wrong.example\"",
        original.signature_agent
    );
    failure(&v, &[key(&v)], NOW, SignatureError::InvalidSignature);
    for count in [1, 300] {
        let list = format!("sig1=({});flag", "1 ".repeat(count));
        v.signature_agent = format!("{list}, {}", original.signature_agent);
        check(&v, &[key(&v)], "GET", TARGET, NOW).unwrap();
        v.signature_agent = format!("{}, {list}", original.signature_agent);
        failure(&v, &[key(&v)], NOW, SignatureError::InvalidAgent);
    }
    v = original.clone();
    v.signature_input = v
        .signature_input
        .replace("key=\"sig1\"", "key=\"other\";key=\"sig1\"");
    check(&v, &[key(&v)], "GET", TARGET, NOW).unwrap();
    v.signature_input = v
        .signature_input
        .replace("key=\"other\";key=\"sig1\"", "key=\"sig1\";key=\"other\"");
    failure(&v, &[key(&v)], NOW, SignatureError::MissingRequiredCoverage);
}

#[test]
fn unknown_signature_metadata_is_signed_not_ignored() {
    let original = vector("metadata");
    for (from, to) in [
        (";custom=\"retained\"", ""),
        ("custom=\"retained\"", "custom=\"changed\""),
        ("nonce=\"opaque nonce\"", "nonce=\"changed\""),
        (
            ";nonce=\"opaque nonce\";custom=\"retained\"",
            ";custom=\"retained\";nonce=\"opaque nonce\"",
        ),
    ] {
        let mut v = original.clone();
        v.signature_input = v.signature_input.replace(from, to);
        failure(&v, &[key(&original)], NOW, SignatureError::InvalidSignature);
    }
}

#[test]
fn signed_agent_urls_reject_userinfo_and_fragments() {
    for mut v in appendix() {
        for url in ["https://user@a.example/", "https://a.example/#f"] {
            v.signature_agent = if v.legacy {
                format!("\"{url}\"")
            } else {
                format!("sig2=\"{url}\"")
            };
            failure(&v, &[key(&v)], NOW, SignatureError::InvalidAgent);
        }
    }
}

#[test]
fn malformed_uncovered_fields_are_invalid_requests() {
    let v = vector("ed25519");
    let mut headers = headers(&v);
    headers[3] = ("X-Uncovered", b"bad\0");
    assert!(matches!(
        verify_default(Request::new("GET", TARGET, &headers), &[key(&v)], NOW),
        Err(VerifyError::InvalidRequest(_))
    ));
}

#[test]
fn authority_omits_leading_zero_default_and_empty_ports() {
    let v = vector("ed25519");
    let k = key(&v);
    for port in ["0443", ""] {
        let target = format!("https://example.com:{port}/path/to/resource");
        check(&v, std::slice::from_ref(&k), "GET", &target, NOW).unwrap();
    }
}

fn failure_with(v: &Vector, now: i64, options: &VerifyOptions, expected: SignatureError) {
    let failure = only_failure(check_with(v, &[key(v)], now, options));
    assert_eq!(
        std::mem::discriminant(&failure.error),
        std::mem::discriminant(&expected),
        "{failure:?}"
    );
}

#[test]
fn max_age_bounds_time_since_created_without_skew() {
    let v = vector("ed25519");
    let created = 1735689600;
    let age = VerifyOptions::default().max_age(60);
    check_with(&v, &[key(&v)], created + 60, &age).unwrap();
    failure_with(&v, created + 61, &age, SignatureError::TooOld);
    let skewed = age.clock_skew(5);
    failure_with(&v, created + 61, &skewed, SignatureError::TooOld);
}

#[test]
fn max_lifetime_bounds_expires_minus_created() {
    let v = vector("ed25519");
    let exact = VerifyOptions::default().max_lifetime(3600);
    check_with(&v, &[key(&v)], NOW, &exact).unwrap();
    let shorter = VerifyOptions::default().max_lifetime(3599);
    failure_with(&v, NOW, &shorter, SignatureError::LifetimeTooLong);
}

// Rewriting `expires` breaks the signature, so a candidate that passes the time
// checks fails with `InvalidSignature` instead.
fn with_expires(expires: i64) -> Vector {
    let mut v = vector("ed25519");
    v.signature_input = v
        .signature_input
        .replace("expires=1735693200", &format!("expires={expires}"));
    v
}

#[test]
fn defaults_allow_a_minute_of_skew_and_five_minutes_of_age() {
    let v = vector("ed25519");
    let created = 1735689600;
    let defaults = VerifyOptions::default();
    for now in [created - 60, created + 300] {
        check_with(&v, &[key(&v)], now, &defaults).unwrap();
    }
    failure_with(&v, created - 61, &defaults, SignatureError::NotYetValid);
    failure_with(&v, created + 301, &defaults, SignatureError::TooOld);
    let short = with_expires(created + 100);
    failure_with(
        &short,
        created + 160,
        &defaults,
        SignatureError::InvalidSignature,
    );
    failure_with(&short, created + 161, &defaults, SignatureError::Expired);
}

#[test]
fn defaults_accept_any_positive_lifetime() {
    let created = 1735689600;
    let defaults = VerifyOptions::default();
    let year = with_expires(created + 365 * 24 * 60 * 60);
    failure_with(&year, NOW, &defaults, SignatureError::InvalidSignature);
    let capped = defaults.max_lifetime(3600);
    failure_with(&year, NOW, &capped, SignatureError::LifetimeTooLong);
    let uncapped = capped.allow_any_lifetime();
    failure_with(&year, NOW, &uncapped, SignatureError::InvalidSignature);

    let zero = with_expires(created);
    failure_with(&zero, created, &defaults, SignatureError::InvalidTimeWindow);
    let lenient = defaults.allow_zero_lifetime();
    failure_with(&zero, created, &lenient, SignatureError::InvalidSignature);
    let strict = lenient.require_positive_lifetime();
    failure_with(&zero, created, &strict, SignatureError::InvalidTimeWindow);
}

#[test]
fn without_a_maximum_age_expires_bounds_validity() {
    let v = vector("ed25519");
    let expires = 1735693200;
    let any_age = VerifyOptions::default().allow_any_age();
    check_with(&v, &[key(&v)], expires + 60, &any_age).unwrap();
    failure_with(&v, expires + 61, &any_age, SignatureError::Expired);
}

#[test]
fn policy_limits_apply_before_cryptography() {
    let mut v = vector("ed25519");
    let mut signature = signature_bytes(&v);
    signature[0] ^= 1;
    v.signature = format!("sig1=:{}:", STANDARD.encode(signature));
    let created = 1735689600;
    let age = VerifyOptions::default().max_age(0);
    failure_with(&v, created + 1, &age, SignatureError::TooOld);
    let lifetime = VerifyOptions::default().max_lifetime(1);
    failure_with(&v, NOW, &lifetime, SignatureError::LifetimeTooLong);
    let bytes = VerifyOptions::default().max_covered_bytes(NonZeroUsize::new(1).unwrap());
    failure_with(&v, NOW, &bytes, SignatureError::CoverageTooLarge);
}

#[test]
fn max_covered_bytes_counts_component_values() {
    // "GET", "example.com" and the serialized "https://signature-agent.test" member.
    let v = vector("ed25519");
    let covered = 3 + 11 + 30;
    let exact = VerifyOptions::default().max_covered_bytes(NonZeroUsize::new(covered).unwrap());
    check_with(&v, &[key(&v)], NOW, &exact).unwrap();
    let under = VerifyOptions::default().max_covered_bytes(NonZeroUsize::new(covered - 1).unwrap());
    failure_with(&v, NOW, &under, SignatureError::CoverageTooLarge);
}

#[test]
fn a_verified_signature_reports_the_covered_bytes_the_budget_counts() {
    for name in ["ed25519", "covered-header", "target-uri"] {
        let v = vector(name);
        let keys = [key(&v)];
        let covered = check_with(&v, &keys, NOW, &VerifyOptions::default())
            .unwrap()
            .covered_bytes;
        let budget =
            |bytes| VerifyOptions::default().max_covered_bytes(NonZeroUsize::new(bytes).unwrap());
        check_with(&v, &keys, NOW, &budget(covered)).unwrap();
        failure_with(
            &v,
            NOW,
            &budget(covered - 1),
            SignatureError::CoverageTooLarge,
        );
    }
}

#[test]
fn a_verified_signature_reports_the_covered_component_identifiers() {
    for (name, expected) in [
        (
            "ed25519",
            vec![
                r#""@method""#,
                r#""@authority""#,
                r#""signature-agent";key="sig1""#,
            ],
        ),
        (
            "target-uri",
            vec![r#""@target-uri""#, r#""signature-agent";key="sig1""#],
        ),
        (
            "covered-header",
            vec![
                r#""@authority""#,
                r#""signature-agent";key="sig1""#,
                r#""x-test""#,
            ],
        ),
    ] {
        let v = vector(name);
        let verified = check_with(&v, &[key(&v)], NOW, &VerifyOptions::default()).unwrap();
        assert_eq!(verified.covered_components, expected, "{name}");
    }
}

#[test]
fn default_covered_value_limit_is_inclusive_and_overridable() {
    let v = vector("covered-header");
    let keys = [key(&v)];
    let defaults = VerifyOptions::default();
    check_with(&v, &keys, NOW, &defaults).unwrap();

    let limit = 16 * 1024;
    let header_at_limit = limit - b"example.com".len() - br#""https://signature-agent.test""#.len();
    let tampered = vec![b'x'; header_at_limit + 1];
    let check_header = |value: &[u8], options: &VerifyOptions| {
        let mut headers = headers(&v);
        headers[3] = ("X-Test", value);
        let request = Request::new("GET", TARGET, &headers);
        only_failure(verify(request, &Keys(&keys), NOW, options)).error
    };

    assert!(matches!(
        check_header(&tampered[..header_at_limit], &defaults),
        SignatureError::InvalidSignature
    ));
    assert!(matches!(
        check_header(&tampered, &defaults),
        SignatureError::CoverageTooLarge
    ));
    let raised = defaults.max_covered_bytes(NonZeroUsize::new(limit + 1).unwrap());
    assert!(matches!(
        check_header(&tampered, &raised),
        SignatureError::InvalidSignature
    ));
}

#[test]
fn default_signature_field_budget_bounds_valid_repeated_candidates() {
    let v = appendix().into_iter().find(|v| v.legacy).unwrap();
    let input = v.signature_input.split_once('=').unwrap().1;
    let signature = v.signature.split_once('=').unwrap().1;
    // Legacy coverage does not include the label, and padding is trimmed, so
    // all four candidates retain valid signatures on separate 1 KiB field lines.
    let fields: Vec<_> = (0..4)
        .map(|index| {
            let input = format!("sig{index}={input}");
            let signature = format!("sig{index}={signature}");
            (format!("{input:<1024}"), format!("{signature:<1024}"))
        })
        .collect();
    let mut headers = vec![("Signature-Agent", v.signature_agent.as_bytes())];
    for (input, signature) in &fields {
        headers.push(("Signature-Input", input.as_bytes()));
        headers.push(("Signature", signature.as_bytes()));
    }
    let keys = [key(&v)];
    let request = Request::new("GET", TARGET, &headers);
    verify_default(request, &keys, NOW).unwrap();

    // Each extra pair of field lines adds two comma-space separators.
    let bytes =
        headers.iter().map(|(_, value)| value.len()).sum::<usize>() + 4 * (fields.len() - 1);
    let limit = 65_536;
    let exact_agent = format!("{}{}", v.signature_agent, " ".repeat(limit - bytes));
    headers[0].1 = exact_agent.as_bytes();
    verify_default(Request::new("GET", TARGET, &headers), &keys, NOW).unwrap();

    let over_agent = format!("{exact_agent} ");
    headers[0].1 = over_agent.as_bytes();
    let request = Request::new("GET", TARGET, &headers);
    assert!(matches!(
        verify_default(request, &keys, NOW),
        Err(VerifyError::InvalidRequest(_)),
    ));
}

#[test]
fn signature_field_budget_counts_raw_repeated_values_and_separators() {
    let v = vector("ed25519");
    let [signature, input, agent, covered] = headers(&v);
    let other = ("sIgNaTuRe-InPuT", b"other=()".as_slice());
    let used = signature.1.len() + input.1.len() + agent.1.len() + other.1.len() + 4;
    let exact = format!("{:<1$}", " \tother=:AA==:", 65_536 - used);
    let over = format!("{exact} ");
    let keys = [key(&v)];
    // Count both line separators, but not the unrelated covered field.
    let mut headers = [
        ("sIgNaTuRe", exact.as_bytes()),
        signature,
        input,
        other,
        agent,
        covered,
    ];
    verify_default(Request::new("GET", TARGET, &headers), &keys, NOW).unwrap();
    headers[0].1 = over.as_bytes();
    assert!(matches!(
        verify_default(Request::new("GET", TARGET, &headers), &keys, NOW),
        Err(VerifyError::InvalidRequest(_)),
    ));
}

#[test]
fn signature_field_budget_rejects_before_structured_field_parsing() {
    let mut v = vector("ed25519");
    v.signature.push_str(", malformed=(");
    assert!(matches!(
        check_with(&v, &[], NOW, &VerifyOptions::default()),
        Err(VerifyError::MalformedHeader {
            header: "Signature",
            ..
        }),
    ));
    v.signature.push_str(&" ".repeat(65_536));
    v.signature.push('\0');
    assert!(matches!(
        check_with(&v, &[], NOW, &VerifyOptions::default()),
        Err(VerifyError::InvalidRequest(reason))
            if reason == "signature fields exceed the byte limit",
    ));
}

#[test]
fn repeated_component_identifiers_are_rejected() {
    let mut original = vector("ed25519");
    let query = r#""@query-param";name="q""#;
    original.signature_input = original.signature_input.replace(r#""@method""#, query);
    let keys = [key(&original)];
    let extras = [
        r#" "x-a""#,
        r#" "x-b""#,
        r#" "x-c""#,
        r#" "x-d""#,
        r#" "x-e""#,
    ];
    for padding in [0, 4, 5] {
        let padding = extras[..padding].concat();
        for identifier in [r#""@authority""#, r#""signature-agent";key="sig1""#, query] {
            let mut v = original.clone();
            v.signature_input = v.signature_input.replacen(
                identifier,
                &format!("{identifier}{padding} {identifier}"),
                1,
            );
            let failure = labeled_failure(&v, &keys, NOW);
            assert!(matches!(
                &failure.error,
                SignatureError::Component { identifier: actual, reason }
                    if actual == identifier && reason == "duplicate component identifier"
            ));
        }
    }
}

#[test]
fn unquoted_agent_is_malformed_by_default() {
    let v = vector("unquoted-agent");
    assert!(matches!(
        check(&v, &[key(&v)], "GET", TARGET, NOW),
        Err(VerifyError::MalformedHeader {
            header: "Signature-Agent",
            ..
        })
    ));
}

#[test]
fn long_agent_queries_reach_key_lookup_in_all_header_forms() {
    let url = format!("{AGENT}?{}", "a".repeat(8000));
    let mut current = vector("ed25519");
    let mut legacy = appendix().into_iter().find(|v| v.legacy).unwrap();
    current.signature_agent = format!(r#"sig1="{url}""#);
    legacy.signature_agent = format!(r#""{url}""#);
    for v in [&current, &legacy] {
        assert!(matches!(
            only_failure(check_with(v, &[], NOW, &VerifyOptions::default())).error,
            SignatureError::UnknownKey
        ));
    }
}

#[test]
fn a_source_decides_which_urls_a_key_is_trusted_for() {
    let v = vector("ed25519");
    let source = Source {
        agent: "https://signature-agent.test/",
        key: key(&v),
    };
    let result = check_source(&v, &source).unwrap();
    assert_eq!(result.agent_url, "https://signature-agent.test/");
}

#[test]
fn an_unknown_agent_is_reported_as_such() {
    let v = vector("ed25519");
    let source = Source {
        agent: "https://other.test/",
        key: key(&v),
    };
    assert!(matches!(
        only_failure(check_source(&v, &source)).error,
        SignatureError::UnknownAgent
    ));
}

#[test]
fn a_source_must_return_the_key_that_signed_the_request() {
    let v = vector("ed25519");
    let mut source = Source {
        agent: "https://signature-agent.test/",
        key: key(&vector("unquoted-agent")),
    };
    assert!(matches!(
        only_failure(check_source(&v, &source)).error,
        SignatureError::UnknownKey
    ));

    source.key = source.key.with_kid(&v.key_id).unwrap();
    assert!(matches!(
        only_failure(check_source(&v, &source)).error,
        SignatureError::InvalidSignature
    ));
}

#[test]
fn a_raw_key_can_carry_a_kid() {
    let mut v = vector("opaque-kid");
    let bytes = raw_public_key(&v);
    let options = KeyOptions::default().allow_test_keys();
    let raw = Key::from_ed25519_public_key_with(&bytes, &options).unwrap();
    failure(
        &v,
        std::slice::from_ref(&raw),
        NOW,
        SignatureError::UnknownKey,
    );
    let labeled = raw.clone().with_kid("tEsT01").unwrap();
    check(&v, &[labeled], "GET", TARGET, NOW).unwrap();
    for id in ["", " ", " \t\r\n\u{2003}"] {
        assert!(raw.clone().with_kid(id).is_err());
    }

    let padded = [raw.with_kid(" tEsT01 ").unwrap()];
    failure(&v, &padded, NOW, SignatureError::UnknownKey);
    v.signature_input = v
        .signature_input
        .replace(";keyid=\"tEsT01\"", ";keyid=\" tEsT01 \"");
    failure(&v, &padded, NOW, SignatureError::InvalidSignature);
}

#[test]
fn an_origin_only_request_verifies_signatures_that_do_not_cover_the_path() {
    let v = vector("ed25519");
    let headers = headers(&v);
    let request = Request::without_path("GET", "https://example.com", &headers);
    assert!(verify_default(request, &[key(&v)], NOW).is_ok());
}

#[test]
fn an_origin_only_request_rejects_path_components_before_key_lookup() {
    let original = vector("ed25519");
    for component in [
        r#""@target-uri""#,
        r#""@path""#,
        r#""@query""#,
        r#""@query-param";name="q""#,
    ] {
        let mut v = original.clone();
        v.signature_input = v
            .signature_input
            .replace("\"@authority\"", &format!("\"@authority\" {component}"));
        let headers = headers(&v);
        let request = Request::without_path("GET", "https://example.com", &headers);
        let failure = only_failure(verify(request, &NoLookup, NOW, &VerifyOptions::default()));
        assert!(matches!(
            failure.error,
            SignatureError::Component { identifier, .. } if identifier == component
        ));
    }
}

#[test]
fn an_origin_only_request_must_not_carry_a_path_or_query() {
    let v = vector("ed25519");
    let headers = headers(&v);
    for origin in ["https://example.com/", TARGET, "https://example.com?q"] {
        assert!(matches!(
            verify_default(
                Request::without_path("GET", origin, &headers),
                &[key(&v)],
                NOW
            ),
            Err(VerifyError::InvalidRequest(_))
        ));
    }
}

struct Index(std::collections::HashMap<String, Key>);

impl KeySource for Index {
    fn resolve(&self, agent_url: &str, key_id: &str) -> Result<&Key, SignatureError> {
        let key = self.0.get(agent_url).ok_or(SignatureError::UnknownAgent)?;
        key.matches_key_id(key_id)
            .then_some(key)
            .ok_or(SignatureError::UnknownKey)
    }
}

type Check = fn(&Key, &[u8], &[u8]) -> Result<(), SignatureError>;
/// Key ID, signature base and signature of one signature check.
type CheckCall = (String, Vec<u8>, Vec<u8>);

struct Hooked {
    key: Key,
    check: Check,
    calls: std::cell::RefCell<Vec<CheckCall>>,
}

impl Hooked {
    fn new(v: &Vector, check: Check) -> Self {
        Self {
            key: key(v),
            check,
            calls: Default::default(),
        }
    }
}

impl KeySource for Hooked {
    fn resolve(&self, _agent_url: &str, _key_id: &str) -> Result<&Key, SignatureError> {
        Ok(&self.key)
    }

    fn verify(&self, key: &Key, base: &[u8], signature: &[u8]) -> Result<(), SignatureError> {
        self.calls
            .borrow_mut()
            .push((key.key_id().to_owned(), base.to_vec(), signature.to_vec()));
        (self.check)(key, base, signature)
    }
}

#[test]
fn a_source_checks_the_signature_over_the_signed_base() {
    let v = vector("ed25519");
    let source = Hooked::new(&v, verify_signature);
    check_source(&v, &source).unwrap();
    let calls = source.calls.take();
    let [(key_id, base, signature)] = calls.as_slice() else {
        panic!("expected one signature check, got {}", calls.len());
    };
    assert_eq!(key_id, &v.key_id);
    assert_eq!(signature.as_slice(), signature_bytes(&v));
    let key = &source.key;
    assert!(verify_signature(key, base, signature).is_ok());
    let mut altered = base.clone();
    altered.push(b'\n');
    assert!(matches!(
        verify_signature(key, &altered, signature),
        Err(SignatureError::InvalidSignature)
    ));
    let mut longer = signature.clone();
    longer.push(0);
    for wrong_length in [&signature[..signature.len() - 1], &longer] {
        assert!(matches!(
            verify_signature(key, base, wrong_length),
            Err(SignatureError::InvalidSignature)
        ));
    }
}

#[test]
fn a_source_decides_the_signature_check() {
    let v = vector("ed25519");
    let refusing = Hooked::new(&v, |_, _, _| Err(SignatureError::InvalidSignature));
    assert!(matches!(
        only_failure(check_source(&v, &refusing)).error,
        SignatureError::InvalidSignature
    ));

    let mut forged = v.clone();
    let mut chars: Vec<char> = forged.signature.chars().collect();
    chars[6] = if chars[6] == 'A' { 'B' } else { 'A' };
    forged.signature = chars.into_iter().collect();
    let accepting = Hooked::new(&forged, |_, _, _| Ok(()));
    check_source(&forged, &accepting).unwrap();
}

#[test]
fn policy_is_checked_before_the_signature() {
    let v = vector("ed25519");
    let source = Hooked::new(&v, verify_signature);
    let stale = verify(
        Request::new("GET", TARGET, &headers(&v)),
        &source,
        NOW + 120,
        &VerifyOptions::default().max_age(60),
    );
    assert!(matches!(only_failure(stale).error, SignatureError::TooOld));
    assert!(source.calls.borrow().is_empty());
}
