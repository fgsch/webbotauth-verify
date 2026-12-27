// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT

use std::fmt::Write;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::Value;
use webbotauth_verify::{Header, Key, KeyOptions};

pub(crate) const NOW: i64 = 1735689601;
pub(crate) const TARGET: &str = "https://example.com/path/to/resource";

#[derive(Deserialize)]
pub(crate) struct Vector {
    pub name: String,
    pub jwk: Value,
    #[serde(flatten)]
    pub fields: SignatureFields,
}

#[derive(Default, Deserialize)]
pub(crate) struct SignatureFields {
    pub signature_agent: String,
    pub signature_input: String,
    pub signature: String,
}

impl SignatureFields {
    pub(crate) fn headers<'a>(&'a self, extra: &'a [Header<'a>]) -> Vec<Header<'a>> {
        [
            ("Signature", self.signature.as_bytes()),
            ("Signature-Input", self.signature_input.as_bytes()),
            ("Signature-Agent", self.signature_agent.as_bytes()),
        ]
        .into_iter()
        .chain(extra.iter().copied())
        .collect()
    }

    pub(crate) fn candidate(&self) -> (&str, &str, &str, &str) {
        let (label, signature) = self.signature.split_once('=').unwrap();
        let (_, input) = self.signature_input.split_once('=').unwrap();
        let (_, agent) = self.signature_agent.split_once('=').unwrap();
        (label, signature, input, agent)
    }

    pub(crate) fn push(&mut self, label: &str, signature: &str, input: &str, agent: Option<&str>) {
        push_member(&mut self.signature, label, signature);
        push_member(&mut self.signature_input, label, input);
        if let Some(agent) = agent {
            push_member(&mut self.signature_agent, label, agent);
        }
    }
}

fn push_member(field: &mut String, label: &str, value: &str) {
    if !field.is_empty() {
        field.push_str(", ");
    }
    write!(field, "{label}={value}").unwrap();
}

pub(crate) fn ed25519_vector() -> Vector {
    serde_json::from_str::<Vec<Vector>>(include_str!("../../tests/fixtures/appendix.json"))
        .unwrap()
        .into_iter()
        .find(|v| v.name == "ed25519-current")
        .unwrap()
}

pub(crate) fn ed25519_key(jwk: &Value) -> Key {
    let x = URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap();
    Key::from_ed25519_public_key_with(&x, &KeyOptions::default().allow_test_keys()).unwrap()
}

#[derive(Deserialize)]
pub(crate) struct Canonicalization {
    pub jwk: Value,
    cases: Vec<SignedRequest>,
}

impl Canonicalization {
    pub(crate) fn load() -> Self {
        serde_json::from_str(include_str!("../../tests/fixtures/canonicalization.json")).unwrap()
    }

    pub(crate) fn case(&self, name: &str) -> &SignedRequest {
        self.cases.iter().find(|case| case.name == name).unwrap()
    }
}

#[derive(Deserialize)]
pub(crate) struct SignedRequest {
    name: String,
    pub method: String,
    pub uri: String,
    pub headers: Vec<(String, String)>,
}

impl SignedRequest {
    pub(crate) fn headers(&self) -> impl Iterator<Item = Header<'_>> {
        self.headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes()))
    }
}
