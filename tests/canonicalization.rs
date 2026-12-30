// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT

use serde::Deserialize;
use std::num::NonZeroUsize;
use webbotauth_verify::{
    Header, Key, KeyOptions, Request, SignatureError, VerifyError, VerifyOptions, verify,
};

mod common;
use common::{Keys, jwk_key, only_failure};

#[derive(Deserialize)]
struct Fixtures {
    jwk: serde_json::Value,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    expected: String,
    label: String,
}

impl Case {
    fn headers(&self) -> impl Iterator<Item = Header<'_>> {
        self.headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes()))
    }
}

fn fixtures() -> (Key, Vec<Case>) {
    let fixtures: Fixtures = serde_json::from_str(include_str!("fixtures/canonicalization.json"))
        .expect("valid immutable fixture JSON");
    let key = jwk_key(&fixtures.jwk, &KeyOptions::default().allow_test_keys())
        .expect("public Ed25519 fixture");
    (key, fixtures.cases)
}

fn fixture(name: &str) -> (Key, Case) {
    let (key, cases) = fixtures();
    let case = cases
        .into_iter()
        .find(|case| case.name == name)
        .unwrap_or_else(|| panic!("missing canonicalization fixture: {name}"));
    (key, case)
}

// Signatures were generated independently with Node.js crypto and the
// RFC 9421 B.1.4 Ed25519 test key.
// The *_without_target_uri cases use a literal base:
// authority example.com, agent "https://agent.test", method get,
// path /a/../%2f, query ?b=2&a=%2f, scheme https, then @signature-params.
// No @target-uri or trailing newline is included. Negative twins reuse the
// positive signature, changing only path escape case or query parameter order.
// The digest-key fixture uses the same test key and a literal base with the
// selected digest and preference values, not their dictionary keys.
// The whatwg_* and malformed_percent_query cases put characters RFC 3986 does
// not allow in the path and query, as WHATWG URL clients send them; their bases
// carry those bytes as received.
#[test]
fn independently_signed_core_canonicalization() {
    let (key, cases) = fixtures();
    for case in cases {
        let headers: Vec<_> = case.headers().collect();
        let result = verify(
            Request::new(&case.method, &case.uri, &headers),
            &Keys(std::slice::from_ref(&key)),
            150,
            &VerifyOptions::default().allow_http(),
        );
        if case.expected == "ok" {
            result.unwrap_or_else(|error| panic!("{}: {error:?}", case.name));
            continue;
        }
        let error = result.expect_err(&format!("{} must reject", case.name));
        match (&*case.expected, error) {
            ("InvalidRequest", VerifyError::InvalidRequest(_)) => {}
            ("NoApplicableSignature", VerifyError::NoApplicableSignature) => {}
            (expected, VerifyError::MalformedHeader { header, .. })
                if expected.strip_prefix("MalformedHeader:") == Some(header) => {}
            (expected, VerifyError::NoValidSignature(failures)) => {
                assert_eq!(failures.len(), 1, "{}: {failures:?}", case.name);
                assert_eq!(failures[0].label, case.label, "{}", case.name);
                assert!(
                    match (expected, &failures[0].error) {
                        (expected, SignatureError::Component { identifier, .. }) => {
                            expected.strip_prefix("Component:") == Some(identifier.as_str())
                        }
                        ("InvalidSignature", SignatureError::InvalidSignature) => true,
                        _ => false,
                    },
                    "{}: expected {expected}, got {:?}",
                    case.name,
                    failures[0].error
                );
            }
            (expected, actual) => panic!("{}: expected {expected}, got {actual:?}", case.name),
        }
    }
}

#[test]
fn query_parameters_authenticate_only_unique_selected_values() {
    let (key, case) = fixture("query_parameters");
    let keys = Keys(std::slice::from_ref(&key));
    let headers: Vec<_> = case.headers().collect();
    let check = |uri: &str, limit| {
        verify(
            Request::new(&case.method, uri, &headers),
            &keys,
            150,
            &VerifyOptions::default().max_covered_bytes(NonZeroUsize::new(limit).unwrap()),
        )
    };
    // The second signed parameter is empty; only the first contributes bytes.
    let covered =
        "example.com".len() + r#""https://agent.test""#.len() + "x%20y%2B%C3%A9%21%7E*".len();
    for uri in [
        case.uri.as_str(),
        "https://example.com/?ignore=b&empty%20value&%71=x%20y%2B%c3%a9%21%7e%2a&ignore=c",
        "https://example.com/?a+b=1&empty+value=&oth%65r=2&%71=x+y%2B%C3%A9%21~*&z+w=3",
    ] {
        let result = check(uri, covered).unwrap();
        assert_eq!(
            result.covered_components,
            [
                r#""@authority""#,
                r#""signature-agent";key="sig1""#,
                r#""@query-param";name="q""#,
                r#""@query-param";name="empty%20value""#,
            ]
        );
        assert!(matches!(
            only_failure(check(uri, covered - 1)).error,
            SignatureError::CoverageTooLarge
        ));
    }
    // Only the first '=' separates the name from the value. The signed
    // empty parameter now contains a literal '=' and exceeds the exact limit.
    let extra = case.uri.replace("empty+value=", "empty+value==");
    assert!(matches!(
        only_failure(check(&extra, covered)).error,
        SignatureError::CoverageTooLarge
    ));
    let oversized = format!(
        "https://example.com/?q={}&empty+value=",
        "%41".repeat(covered)
    );
    assert!(matches!(
        only_failure(check(&oversized, covered)).error,
        SignatureError::CoverageTooLarge
    ));
    // Ambiguity takes precedence over the size of the first occurrence.
    let duplicate = format!("{oversized}&%71=another");
    for uri in [
        "https://example.com/",
        "https://example.com/?empty+value=",
        "https://example.com/?q=first&%71=second&empty+value=",
        "https://example.com/?q=first&q=first&empty+value=",
        &duplicate,
    ] {
        assert!(matches!(
            only_failure(check(uri, covered)).error,
            SignatureError::Component { identifier, .. } if identifier == r#""@query-param";name="q""#
        ));
    }
    assert!(matches!(
        only_failure(check(
            "https://example.com/?q=changed&empty+value=",
            covered
        ))
        .error,
        SignatureError::InvalidSignature
    ));
}

#[test]
fn equivalent_encodings_make_a_selected_query_name_ambiguous() {
    let (key, mut case) = fixture("query_parameters");
    case.uri.push_str("&other+name=1&empty%20value=2");
    let headers: Vec<_> = case.headers().collect();
    let request = Request::new(&case.method, &case.uri, &headers);
    let failure = only_failure(common::verify_default(request, &[key], 150));
    assert!(matches!(
        failure.error,
        SignatureError::Component { identifier, reason }
            if identifier == r#""@query-param";name="empty%20value""#
                && reason.contains("more than once")
    ));
}

#[test]
fn query_selection_keeps_names_needed_by_later_candidates() {
    let (key, mut case) = fixture("query_parameters");
    for (name, value) in &mut case.headers {
        let first = if name == "signature-input" {
            let (_, metadata) = value.split_once(");").unwrap();
            format!(
                r#"bad=("@authority" "signature-agent";key="bad" "@query-param";name="ignore" "@query-param";name="a" "@query-param";name="b");{metadata}"#
            )
        } else {
            value.replacen("sig1=", "bad=", 1)
        };
        value.insert_str(0, &format!("{first}, "));
    }
    // The first candidate's selected name is ambiguous. The two names used
    // only by the second candidate must still be available in the same index.
    case.uri.push_str("&&a=1&b=2&%69gnore=second");
    let headers: Vec<_> = case.headers().collect();
    let request = Request::new(&case.method, &case.uri, &headers);
    let keys = Keys(std::slice::from_ref(&key));
    let options = VerifyOptions::default();
    let one = options.max_candidates(NonZeroUsize::MIN);
    assert!(matches!(
        only_failure(verify(request, &keys, 150, &one)).error,
        SignatureError::Component { identifier, reason }
            if identifier == r#""@query-param";name="ignore""# && reason.contains("more than once")
    ));
    verify(request, &keys, 150, &options).unwrap();
}

#[test]
fn repeated_fields_are_signed_in_wire_order_at_the_normalized_limit() {
    let (key, mut case) = fixture("repeated_trim_obsfold");
    let (_, value) = case
        .headers
        .iter_mut()
        .find(|(name, _)| name == "X-Test")
        .unwrap();
    // Interior folds become a space; folds at either edge disappear.
    *value = " \t\r\n\t\r\n alpha \t\r\n\t beta \r\n\t\r\n\t".into();
    let mut headers: Vec<_> = case.headers().collect();
    let mut lines = headers
        .iter()
        .enumerate()
        .filter_map(|(i, (name, _))| name.eq_ignore_ascii_case("x-test").then_some(i));
    let (first, second) = (lines.next().unwrap(), lines.next().unwrap());
    headers.insert(second, ("X-Test2", b"\x80"));
    let request = Request::new(&case.method, &case.uri, &headers);
    let keys = &Keys(std::slice::from_ref(&key));
    let covered =
        b"example.com".len() + br#""https://agent.test""#.len() + b"alpha beta, gamma".len();
    let options =
        |bytes| VerifyOptions::default().max_covered_bytes(NonZeroUsize::new(bytes).unwrap());
    verify(request, keys, 150, &options(covered))
        .expect("the exact normalized coverage limit permits the signed field value");
    assert!(matches!(
        only_failure(verify(request, keys, 150, &options(covered - 1))).error,
        SignatureError::CoverageTooLarge
    ));

    headers.swap(first, second + 1);
    let swapped = Request::new(&case.method, &case.uri, &headers);
    let failure = only_failure(verify(swapped, keys, 150, &options(covered)));
    assert_eq!(failure.label, case.label);
    assert!(matches!(failure.error, SignatureError::InvalidSignature));

    headers.push(("x-tEST", b"\x80"));
    let non_ascii = Request::new(&case.method, &case.uri, &headers);
    assert!(matches!(
        only_failure(verify(non_ascii, keys, 150, &options(covered - 1))).error,
        SignatureError::Component { identifier, reason }
            if identifier == r#""x-test""# && reason.contains("ASCII")
    ));
}

#[test]
fn digest_dictionary_selection_authenticates_and_meters_only_selected_values() {
    let (key, case) = fixture("digest_dictionary_members");
    let keys = Keys(std::slice::from_ref(&key));
    let mut headers: Vec<_> = case.headers().collect();
    let unselected = format!(r#"decoy="{}""#, "x".repeat(1024));
    headers.push(("content-digest", unselected.as_bytes()));
    let verify_at_limit = |headers: &[(&str, &[u8])], limit: usize| {
        verify(
            Request::new(&case.method, &case.uri, headers),
            &keys,
            150,
            &VerifyOptions::default().max_covered_bytes(NonZeroUsize::new(limit).unwrap()),
        )
    };
    // Authority, agent, the two Content-Digest values, Repr-Digest, and
    // the two single-digit preferences, counting the signed ";flag".
    let covered = 11 + 20 + (46 + 5) + 90 + 46 + 1 + 1;
    let result = verify_at_limit(&headers, covered).unwrap();
    assert_eq!(
        result.covered_components,
        [
            r#""@authority""#,
            r#""signature-agent";key="sig1""#,
            r#""content-digest";key="sha-256""#,
            r#""content-digest";key="sha-512""#,
            r#""repr-digest";key="sha-256""#,
            r#""want-content-digest";key="sha-256""#,
            r#""want-repr-digest";key="sha-512""#,
        ]
    );
    assert!(matches!(
        only_failure(verify_at_limit(&headers, covered - 1)).error,
        SignatureError::CoverageTooLarge
    ));

    // The last occurrence of a dictionary member determines its value.
    for (name, key, value) in [
        ("content-digest", "sha-256", "5"),
        ("repr-digest", "sha-256", "(1 2)"),
        ("want-content-digest", "sha-256", "11"),
        ("want-repr-digest", "sha-512", "-1"),
        ("want-repr-digest", "sha-512", "?1"),
    ] {
        let member = format!("{key}={value}");
        let mut invalid = headers.clone();
        invalid.push((name, member.as_bytes()));
        let error = only_failure(verify_at_limit(&invalid, covered + member.len())).error;
        assert!(
            matches!(&error, SignatureError::Component { identifier, .. }
                if *identifier == format!(r#""{name}";key="{key}""#)),
            "{name}: {member}: {error}"
        );
    }

    // Both endpoints are valid preferences. Changing the signed value
    // should reach the signature check.
    for value in ["sha-256=0", "sha-256=10"] {
        let mut changed = headers.clone();
        changed.push(("want-content-digest", value.as_bytes()));
        assert!(matches!(
            only_failure(verify_at_limit(&changed, covered + 1)).error,
            SignatureError::InvalidSignature
        ));
    }

    let first = headers
        .iter()
        .position(|(name, _)| *name == "Content-Digest")
        .unwrap();
    let signed_member = case.headers[first]
        .1
        .strip_prefix("  sha-256=:AA==:, ignored=:AQ==:, \r\n\t")
        .unwrap();
    // Type checks apply only to the selected member's final value.
    let changed = format!("sha-256=5, sha-256=(1 2);flag, ignored=?1, {signed_member}");
    headers[first].1 = changed.as_bytes();
    verify_at_limit(&headers, covered).unwrap();

    let repr = headers
        .iter()
        .position(|(name, _)| *name == "repr-digest")
        .unwrap();
    let original = headers[repr].1;
    headers[repr].1 = b"sha-256=:BA==:";
    assert!(matches!(
        only_failure(verify_at_limit(&headers, covered)).error,
        SignatureError::InvalidSignature
    ));
    headers[repr].1 = b"sha-512=:BA==:";
    assert!(matches!(
        only_failure(verify_at_limit(&headers, covered)).error,
        SignatureError::Component { identifier, .. }
            if identifier == r#""repr-digest";key="sha-256""#
    ));
    headers[repr].1 = original;
    headers[first].1 = b"ignored=(";
    assert!(matches!(
        only_failure(verify_at_limit(&headers, covered)).error,
        SignatureError::Component { identifier, .. }
            if identifier == r#""content-digest";key="sha-256""#
    ));
}

#[test]
fn rfc9651_parameters_are_valid_on_ignored_agent_members_but_not_digest_members() {
    let (key, case) = fixture("digest_dictionary_members");
    let check = |field: &str, member: &str| {
        let mut headers: Vec<_> = case.headers().collect();
        headers.push((field, member.as_bytes()));
        let request = Request::new(&case.method, &case.uri, &headers);
        common::verify_default(request, std::slice::from_ref(&key), 150)
    };

    // Exercise both small and large dictionaries without changing any signed value.
    for size in [0, 1024] {
        let padding = "x".repeat(size);
        for ext in ["@42", r#"%"text""#] {
            let params = format!(r#";pad="{padding}";ext={ext}"#);
            let agent = format!(r#"spare="https://other.test"{params}"#);
            let verified = check("signature-agent", &agent).unwrap();
            assert_eq!(verified.agent_url, "https://agent.test/");

            for (field, value, selector) in [
                ("content-digest", ":AQ==:", "sha-256"),
                ("repr-digest", ":AQ==:", "sha-256"),
                ("want-content-digest", "5", "sha-256"),
                ("want-repr-digest", "5", "sha-512"),
            ] {
                let member = format!("spare={value}{params}");
                let error = only_failure(check(field, &member)).error;
                assert!(
                    matches!(&error, SignatureError::Component { identifier, .. }
                        if *identifier == format!(r#""{field}";key="{selector}""#)),
                    "{field} with {ext}, padding {size}: {error}"
                );
            }
        }
    }
}

#[test]
fn digest_selection_keeps_members_needed_by_later_candidates() {
    let (key, case) = fixture("digest_dictionary_members");
    let value = |field| {
        case.headers
            .iter()
            .find(|(name, _)| name == field)
            .unwrap()
            .1
            .as_str()
    };
    let signature_input = value("signature-input");
    let (_, parameters) = signature_input.split_once(");").unwrap();
    let inputs = format!(
        concat!(
            r#"bad=("@authority" "signature-agent";key="bad" "#,
            r#""content-digest";key="ignored" "content-digest";key="one" "#,
            r#""content-digest";key="two" "not-present");{parameters}, {signature_input}"#
        ),
        parameters = parameters,
        signature_input = signature_input,
    );
    let signature = value("signature");
    let signatures = format!("bad={}, {signature}", signature.split_once('=').unwrap().1);
    let agents = format!(
        r#"bad="https://agent.test", {}, decoy="{}""#,
        value("signature-agent"),
        "x".repeat(1024)
    );
    let mut headers: Vec<_> = case
        .headers()
        .map(|(name, value)| {
            let value = match name {
                "signature-input" => inputs.as_bytes(),
                "signature" => signatures.as_bytes(),
                "signature-agent" => agents.as_bytes(),
                _ => value,
            };
            (name, value)
        })
        .collect();
    let other_digests = format!(r#"one=:AQ==:, two=:Ag==:, decoy="{}""#, "x".repeat(1024));
    headers.push(("content-digest", other_digests.as_bytes()));
    let request = Request::new(&case.method, &case.uri, &headers);
    let keys = Keys(std::slice::from_ref(&key));
    let options = VerifyOptions::default();

    let one = options.max_candidates(NonZeroUsize::MIN);
    let failure = only_failure(verify(request, &keys, 150, &one));
    assert_eq!(failure.label, "bad");
    assert!(matches!(
        failure.error,
        SignatureError::Component { identifier, .. } if identifier == r#""not-present""#
    ));
    let verified = verify(request, &keys, 150, &options).unwrap();
    assert_eq!(verified.agent_url, "https://agent.test/");
}
