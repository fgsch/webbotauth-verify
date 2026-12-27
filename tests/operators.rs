// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT

//! Published operator directories.
//!
//! Offline snapshots in `fixtures/operators`:
//!
//! - `openai-directory.json`:
//!   <https://chatgpt.com/.well-known/http-message-signatures-directory>
//! - `google-directory.json`:
//!   <https://agent.bot.goog/.well-known/http-message-signatures-directory>
//!
//! Both snapshots were checked against their live directories on 2026-12-28.
use serde::Deserialize;
mod common;
use common::jwk_key;
use webbotauth_verify::{Key, KeyOptions};

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<serde_json::Value>,
}

/// A directory's Ed25519 keys. Entries the crate does not support are skipped,
/// as RFC 7517 section 5 recommends.
fn keys(directory: &str) -> Vec<Key> {
    let jwks: Jwks = serde_json::from_str(directory).unwrap();
    let options = KeyOptions::default();
    jwks.keys
        .iter()
        .filter_map(|jwk| jwk_key(jwk, &options))
        .collect()
}

#[test]
fn openai_directory_kids_are_thumbprints() {
    let keys = keys(include_str!("fixtures/operators/openai-directory.json"));
    assert_eq!(keys.len(), 4);
    for key in &keys {
        assert_eq!(key.kid(), Some(key.key_id()));
    }
}

#[test]
fn google_directory_loads_with_opaque_kids() {
    let keys = keys(include_str!("fixtures/operators/google-directory.json"));
    let kids: Vec<_> = keys.iter().map(|key| key.kid().unwrap()).collect();
    assert_eq!(kids, ["mhxuPw", "cYSMkA", "bUCe2A", "DYiMjA", "Ggh50g"]);
    for key in &keys {
        assert_ne!(key.kid(), Some(key.key_id()));
    }
}
