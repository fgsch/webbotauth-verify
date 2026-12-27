// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT AND BSD-3-Clause
// See LICENSE for the provenance and license terms of the embedded RFC keys.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;
use webbotauth_verify::{Key, KeyOptions, agent_identifier};

const X: &str = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs";
const ID: &str = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";

fn public_key() -> [u8; 32] {
    URL_SAFE_NO_PAD.decode(X).unwrap().try_into().unwrap()
}

#[test]
fn a_public_key_is_named_by_its_rfc_7638_thumbprint() {
    let options = KeyOptions::default().allow_test_keys();
    let key = Key::from_ed25519_public_key_with(&public_key(), &options).unwrap();
    assert_eq!(key.key_id(), ID);
    assert_eq!(key.with_kid("label").unwrap().key_id(), ID);
}

#[test]
fn ed25519_public_keys_require_exactly_32_bytes() {
    let bytes = public_key();
    let mut longer = [0; 33];
    longer[..32].copy_from_slice(&bytes);
    let options = KeyOptions::default().allow_test_keys();
    for wrong_length in [&bytes[..31], &longer] {
        assert!(Key::from_ed25519_public_key_with(wrong_length, &options).is_err());
    }
}

#[test]
fn non_canonical_point_encodings_are_rejected_at_load() {
    // y = p + 3 decodes to the same non-small-order point as canonical y = 3.
    let mut canonical_y = [0; 32];
    canonical_y[0] = 3;
    Key::from_ed25519_public_key(&canonical_y).unwrap();

    let mut y_above_p = [0xff; 32];
    y_above_p[0] = 0xf0;
    y_above_p[31] = 0x7f;
    // Set the sign bit of x = 0 on the identity point.
    let mut negative_zero = [0; 32];
    negative_zero[0] = 1;
    negative_zero[31] = 0x80;
    for bytes in [y_above_p, negative_zero] {
        let error = Key::from_ed25519_public_key(&bytes).expect_err("non-canonical point");
        assert!(
            error.to_string().contains("non-canonical"),
            "{bytes:02x?}: {error}"
        );
    }
}

#[test]
fn small_order_points_are_rejected_at_load() {
    let mut identity = [0; 32];
    identity[0] = 1;
    for bytes in [[0; 32], identity] {
        assert!(
            Key::from_ed25519_public_key(&bytes).is_err(),
            "{bytes:02x?}"
        );
    }
}

#[test]
fn kid_must_not_be_empty() {
    let options = KeyOptions::default().allow_test_keys();
    let key = Key::from_ed25519_public_key_with(&public_key(), &options).unwrap();
    assert!(key.with_kid("").is_err());
}

#[test]
fn agent_urls_must_be_absolute_https() {
    for url in [
        "http://example.com",
        "https:///keys",
        "/keys",
        "https://",
        "https://example.com/%GG",
    ] {
        assert!(agent_identifier(url).is_err(), "{url}");
    }
}

#[test]
fn agent_urls_reject_userinfo_and_fragments() {
    for url in [
        "https://user@a.example/",
        "https://@a.example/",
        "https://a.example/#f",
        "https://a.example/#",
    ] {
        assert!(agent_identifier(url).is_err(), "{url}");
    }
}

#[test]
fn agent_identifier_normalizes_and_drops_the_query() {
    for (url, identifier) in [
        ("https://A.Example", "https://a.example/"),
        ("https://%41.Example/JWKS", "https://a.example/JWKS"),
        (
            "https://A%c3%a9%42%2f.Example:008443/JWKS",
            "https://a%C3%A9b%2F.example:8443/JWKS",
        ),
        ("https://[2001:DB8::A]:000/", "https://[2001:db8::a]:0/"),
        ("https://a.example:/keys", "https://a.example/keys"),
        (
            "https://a.example:00065536/keys",
            "https://a.example:65536/keys",
        ),
        (
            "https://a.example:00443/keys?token=private",
            "https://a.example/keys",
        ),
        (
            "https://a.example:8443/%7Ekeys",
            "https://a.example:8443/~keys",
        ),
    ] {
        assert_eq!(agent_identifier(url).unwrap(), identifier, "{url}");
    }
    assert!(agent_identifier("http://a.example/").is_err());
}

#[test]
fn agent_identifier_normalizes_dot_segments_without_collapsing_slashes() {
    let origin = "https://a.example";
    for (path, expected) in [
        ("/a/b/../c/./d", "/a/c/d"),
        ("/a/.", "/a/"),
        ("/a/b/..", "/a/"),
        ("/../../a/..", "/"),
        ("/a//../b", "/a/b"),
        ("/a/..//b", "//b"),
        ("/a//.", "/a//"),
        ("/a/%2e/b", "/a/b"),
        ("/a/.%2E/b", "/b"),
        ("/a/%2E./b", "/b"),
        ("/a/%2e%2E", "/"),
        ("/a/%2f/%7e%2E/%252e/%2e%2E.", "/a/%2F/~./%252e/..."),
    ] {
        assert_eq!(
            agent_identifier(&format!("{origin}{path}")).unwrap(),
            format!("{origin}{expected}"),
            "{path}",
        );
    }
}

#[test]
fn long_agent_paths_normalize() {
    let path = "/directory".repeat(800);
    let url = format!("https://A.Example:443{path}/%2e?version=2");
    let expected = format!("https://a.example{path}/");
    assert_eq!(agent_identifier(&url).unwrap(), expected);
}

// RFC 9421 B.1.4, RFC 8032 sections 7.1 to 7.3, then two retired fixture keys.
const TEST_KEYS: [&str; 10] = [
    "26b40b8f93fff3d897112f7ebc582b232dbd72517d082fe83cfb30ddce43d1bb",
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
    "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
    "0f1d1274943b91415889152e893d80e93275a1fc0b65fd71b4b0dda10ad7d772",
    "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
    "75def89fbec1a031d4c47a1279320db225745ef7fa140dab66bfd45b0b365ed6",
    "83e830bf648fdf5398226f2fa160b66b1034b00364350a51a0f59e4ffd3d84eb",
];

fn hex_key(hex: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn assert_test_key_requires_opt_in(bytes: &[u8], name: &str) {
    let error = Key::from_ed25519_public_key(bytes).expect_err(name);
    assert_eq!(error.to_string(), "x: published test key", "{name}");
    let allow = KeyOptions::default().allow_test_keys();
    Key::from_ed25519_public_key_with(bytes, &allow).expect(name);
}

#[test]
fn published_test_keys_are_rejected_unless_allowed() {
    for hex in TEST_KEYS {
        assert_test_key_requires_opt_in(&hex_key(hex), hex);
    }
}

#[test]
fn ed25519_signing_fixtures_require_test_key_opt_in() {
    let algorithms: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/algorithms.json")).unwrap();
    let appendix: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/appendix.json")).unwrap();
    let canonicalization: Value =
        serde_json::from_str(include_str!("fixtures/canonicalization.json")).unwrap();

    for fixture in algorithms
        .into_iter()
        .chain(appendix)
        .chain([canonicalization])
    {
        let name = fixture["name"].as_str().unwrap_or("canonicalization");
        let x = fixture["jwk"]["x"].as_str().expect(name);
        assert_test_key_requires_opt_in(&URL_SAFE_NO_PAD.decode(x).expect(name), name);
    }
}
