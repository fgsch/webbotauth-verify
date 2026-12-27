// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use webbotauth_verify::{
    Key, KeyOptions, KeySource, Request, SignatureError, SignatureFailure, VerifiedSignature,
    VerifyError, VerifyOptions, verify,
};

/// Trusts every key for any agent, as a single-agent fixture would. Returns
/// the key whose thumbprint is `key_id`, or else the first key, which the
/// verifier still has to find named by `key_id` (its `kid`).
#[allow(dead_code)]
pub struct Keys<'a>(pub &'a [Key]);

impl KeySource for Keys<'_> {
    fn resolve(&self, _agent_url: &str, key_id: &str) -> Result<&Key, SignatureError> {
        self.0
            .iter()
            .find(|key| key.key_id() == key_id)
            .or(self.0.first())
            .ok_or(SignatureError::UnknownKey)
    }
}

#[allow(dead_code)]
pub fn verify_default(
    request: Request<'_>,
    keys: &[Key],
    now: i64,
) -> Result<VerifiedSignature, VerifyError> {
    verify(request, &Keys(keys), now, &VerifyOptions::default())
}

#[allow(dead_code)]
pub fn only_failure(result: Result<VerifiedSignature, VerifyError>) -> SignatureFailure {
    match result {
        Err(VerifyError::NoValidSignature(mut failures)) if failures.len() == 1 => {
            failures.pop().unwrap()
        }
        other => panic!("expected one candidate failure, got {other:?}"),
    }
}

/// Prepares an Ed25519 JWK from its `x` and `kid`, as a caller reading a
/// directory would; `None` for another key type or an unusable key.
pub fn jwk_key(jwk: &serde_json::Value, options: &KeyOptions) -> Option<Key> {
    if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" {
        return None;
    }
    let x = URL_SAFE_NO_PAD.decode(jwk["x"].as_str()?).ok()?;
    let key = Key::from_ed25519_public_key_with(&x, options).ok()?;
    match jwk["kid"].as_str() {
        Some(kid) => key.with_kid(kid).ok(),
        None => Some(key),
    }
}
