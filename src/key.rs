// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT AND BSD-3-Clause
// See LICENSE for the provenance and license terms of the embedded RFC keys.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::VerifyingKey;
use iri_string::{build::Builder, components::AuthorityComponents, types::UriStr};
use sha2::{Digest, Sha256};
use std::borrow::Cow;

use crate::SignatureError;

/// A prepared public key for HTTP message signature verification.
///
/// The Web Bot Auth draft requires a `keyid` to be a
/// [SHA-256 JWK thumbprint](https://www.rfc-editor.org/rfc/rfc7638.html).
/// For directories that use opaque labels, the verifier also accepts a JWK
/// `kid` explicitly set with [`Key::with_kid`]. A `kid` is meaningful only
/// within the directory that published it.
///
/// `Debug` exposes only the key thumbprint.
#[derive(Clone)]
pub struct Key {
    pub(crate) material: KeyMaterial,
    thumbprint: String,
    kid: Option<String>,
}

#[derive(Clone)]
pub(crate) enum KeyMaterial {
    Ed25519(VerifyingKey),
    #[cfg(feature = "ml-dsa")]
    MlDsa44(ml_dsa::VerifyingKey<ml_dsa::MlDsa44>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureAlgorithm {
    Ed25519,
    #[cfg(feature = "ml-dsa")]
    MlDsa44,
}

impl SignatureAlgorithm {
    pub(crate) fn from_http_identifier(value: &str) -> Option<Self> {
        match value {
            "ed25519" => Some(Self::Ed25519),
            #[cfg(feature = "ml-dsa")]
            "ml-dsa-44" => Some(Self::MlDsa44),
            _ => None,
        }
    }

    pub(crate) fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44 => 2420,
        }
    }

    pub(crate) fn supports_signature_len(len: usize) -> bool {
        [
            Self::Ed25519,
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44,
        ]
        .into_iter()
        .any(|algorithm| len == algorithm.signature_len())
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key")
            .field("key_id", &self.thumbprint)
            .finish_non_exhaustive()
    }
}

/// Options for preparing a key from raw public-key bytes.
#[must_use]
#[derive(Clone, Copy, Debug, Default)]
pub struct KeyOptions {
    allow_test_keys: bool,
}

impl KeyOptions {
    /// Accepts blocked test keys whose private keys are public.
    ///
    /// The default blocks the Ed25519 examples in RFC 9421 Appendix B.1.4
    /// and RFC 8032 sections 7.1–7.3 (including the key reused in RFC 8037),
    /// as well as publicly derivable keys used by earlier fixtures. With
    /// `ml-dsa`, it also blocks known ML-DSA-44 test keys.
    /// Enable this only for test vectors, never in production.
    pub fn allow_test_keys(self) -> Self {
        Self {
            allow_test_keys: true,
        }
    }
}

// Unpadded base64url `x` values.
const TEST_KEYS: [&str; 10] = [
    // RFC 9421 B.1.4.
    "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs",
    // RFC 8032 sections 7.1 to 7.3.
    "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    "PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw",
    "_FHNjmIYoaONpH7QAjDwWAgW7RO6MwOsXeuRFUiQgCU",
    "J4EX_BRMcjQPZ9DyMW6Dhs7_vyskKMnFH-98WX8dQm4",
    "7Bcrk61eVjv0kyxw4SRQNMNUZ-8u_U1k6_gZaDRn4r8",
    "Dx0SdJQ7kUFYiRUuiT2A6TJ1ofwLZf1xtLDdoQrX13I",
    "38lCXk-Wj38MKfAlnPX5rtaFHCu0rYv7hgz-4KskgpI",
    // The fixtures were re-signed with RFC keys. Keep blocking the original
    // public keys because their private keys are publicly derivable.
    "dd74n77BoDHUxHoSeTINsiV0Xvf6FA2rZr_UWws2XtY", // Former opaque-kid fixture.
    "g-gwv2SP31OYIm8voWC2axA0sANkNQpRoPWeT_09hOs", // Former path/query and digest fixtures.
];

// RFC 9964 A.1, Cloudflare Web Bot Auth #219, and C2SP httpsig-pq v1.0.1.
#[cfg(feature = "ml-dsa")]
const ML_DSA_44_TEST_THUMBPRINTS: [&str; 3] = [
    "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o",
    "XqS8KAWB0Sc42bmWeKxan98eQKcHS4DVOHGc_kr_68E",
    "vuvZ0cSeZkrEAk59kaY-8kLu82ywbfLJ84NIAZWlwmE",
];

/// An invalid public key, `kid` or agent URL.
#[derive(Debug)]
pub struct KeyError(String);

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for KeyError {}

fn error(message: impl Into<String>) -> KeyError {
    KeyError(message.into())
}

/// Selects a trusted key for a signature by agent URL and key ID.
///
/// Index keys by the pair, not by `keyid` alone. Returning a key asserts that
/// the source trusts it for `agent_url`; the verifier does not establish that
/// association itself. The returned key must still match `key_id`, the
/// signature's `keyid`, according to [`Key::matches_key_id`].
///
/// # Discovery and trust
///
/// The crate does not fetch or parse JWK Sets. The caller manages discovery,
/// directory validation and cache freshness, including key rotation and
/// withdrawal. When parsing a directory, validate the JWK metadata and
/// decode the raw public key from `x` for Ed25519 or `pub` for ML-DSA-44.
/// Apply response-size, key-count, and network safeguards from the
/// [Web Bot Auth draft](https://webbotauth.github.io/draft-ietf-webbotauth-httpsig-protocol/draft-ietf-webbotauth-httpsig-protocol.html#section-6.7).
/// Do not automatically follow redirects when fetching a directory
/// ([Web Bot Auth draft §5.5](https://webbotauth.github.io/draft-ietf-webbotauth-httpsig-protocol/draft-ietf-webbotauth-httpsig-protocol.html#section-5.5)).
/// To attribute a request to an agent URL using redistributed keys, you
/// must validate an unexpired [directory-response proof](https://webbotauth.github.io/draft-ietf-webbotauth-httpsig-protocol/draft-ietf-webbotauth-httpsig-protocol.html#section-5.5.3)
/// for the key. The crate does not check that proof.
///
/// Use the query-free URL returned by [`agent_identifier`] for both directory
/// fetches and key lookups. Preserve the original `Signature-Agent` value,
/// including any query, for signature verification.
pub trait KeySource {
    /// Resolves the trusted key for the agent identifier and signature key ID.
    ///
    /// Both arguments come from the request and are not authenticated at
    /// lookup time. The agent URL is normalized, but that does not make it
    /// trusted.
    ///
    /// For a candidate that reaches lookup, the verifier calls this once,
    /// before building its signature base. Missing, invalid, or over-budget
    /// covered values may still reject the candidate after a successful
    /// lookup. If lookup fails, the verifier does not build the base.
    ///
    /// # Errors
    ///
    /// Return [`SignatureError::UnknownAgent`] if this source has no trusted
    /// keys for the agent, or [`SignatureError::UnknownKey`] if it knows the
    /// agent but has no trusted key matching `key_id`.
    fn resolve(&self, agent_url: &str, key_id: &str) -> Result<&Key, SignatureError>;

    /// Checks the decoded `signature` bytes over `base` with the resolved `key`,
    /// after all candidate checks, including the signature length, have passed.
    /// The default is [`verify_signature`](crate::verify_signature).
    ///
    /// The result decides the candidate, so returning `Ok` without the check
    /// accepts the signature. Override only to put a cache in front of
    /// `verify_signature`, keyed on all three inputs and holding only triples
    /// it accepted.
    /// Freshness, coverage, and key lookup still run for every request.
    ///
    /// # Errors
    ///
    /// The default returns [`SignatureError::InvalidSignature`] if verification
    /// fails. Overrides must also return an error when the check fails.
    fn verify(&self, key: &Key, base: &[u8], signature: &[u8]) -> Result<(), SignatureError> {
        crate::verify_signature(key, base, signature)
    }
}

impl Key {
    /// Prepares an Ed25519 key from raw public-key bytes, not a private seed.
    ///
    /// Computes the RFC 7638 thumbprint from the canonical key encoding.
    /// See [`Self::matches_key_id`] for matching a signature's `keyid`.
    ///
    /// # Errors
    ///
    /// Rejects any length other than 32 bytes, invalid or non-canonical point
    /// encodings, small-order points, and blocked test keys. The point must use the canonical
    /// [RFC 8032 encoding](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.3):
    /// `y < p`, with the sign bit cleared if `x` is zero.
    pub fn from_ed25519_public_key(public_key: &[u8]) -> Result<Self, KeyError> {
        Self::from_ed25519_public_key_with(public_key, &KeyOptions::default())
    }

    /// [`Self::from_ed25519_public_key`] with caller-chosen [`KeyOptions`].
    ///
    /// # Errors
    ///
    /// Like [`Self::from_ed25519_public_key`], except that [`KeyOptions::allow_test_keys`]
    /// permits the blocked published test keys.
    pub fn from_ed25519_public_key_with(
        public_key: &[u8],
        options: &KeyOptions,
    ) -> Result<Self, KeyError> {
        let public_key: &[u8; 32] = public_key
            .try_into()
            .map_err(|_| error("x: expected 32 Ed25519 public-key bytes"))?;
        let mut x = [0u8; 43];
        URL_SAFE_NO_PAD
            .encode_slice(public_key, &mut x)
            .expect("32 public-key bytes fit 43 base64url bytes");
        let x = x.as_slice();
        let verifying_key = prepare_verifying_key(public_key)?;
        if !options.allow_test_keys && TEST_KEYS.iter().any(|key| key.as_bytes() == x) {
            return Err(error("x: published test key"));
        }
        // Feed the exact RFC 7638 lexical member stream without a JSON allocation.
        let mut hash = Sha256::new();
        hash.update(b"{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"");
        hash.update(x);
        hash.update(b"\"}");
        Ok(Self {
            material: KeyMaterial::Ed25519(verifying_key),
            thumbprint: URL_SAFE_NO_PAD.encode(hash.finalize()),
            kid: None,
        })
    }

    /// Prepares an ML-DSA-44 key from raw FIPS 204 public-key bytes, not a private seed.
    ///
    /// Available with the `ml-dsa` feature. Computes the
    /// [RFC 9964 §6](https://www.rfc-editor.org/rfc/rfc9964.html#section-6) JWK thumbprint.
    ///
    /// # Errors
    ///
    /// Rejects any length other than 1312 bytes and known published test keys.
    #[cfg(feature = "ml-dsa")]
    pub fn from_ml_dsa_44_public_key(public_key: &[u8]) -> Result<Self, KeyError> {
        Self::from_ml_dsa_44_public_key_with(public_key, &KeyOptions::default())
    }

    /// [`Self::from_ml_dsa_44_public_key`] with caller-chosen [`KeyOptions`].
    ///
    /// # Errors
    ///
    /// Like [`Self::from_ml_dsa_44_public_key`], except that [`KeyOptions::allow_test_keys`]
    /// permits the blocked published test keys.
    #[cfg(feature = "ml-dsa")]
    pub fn from_ml_dsa_44_public_key_with(
        public_key: &[u8],
        options: &KeyOptions,
    ) -> Result<Self, KeyError> {
        let encoded: &ml_dsa::EncodedVerifyingKey<ml_dsa::MlDsa44> = public_key
            .try_into()
            .map_err(|_| error("pub: expected 1312 ML-DSA-44 public-key bytes"))?;
        let mut public = [0u8; 1750];
        URL_SAFE_NO_PAD
            .encode_slice(public_key, &mut public)
            .expect("1312 public-key bytes fit 1750 base64url bytes");
        let mut hash = Sha256::new();
        hash.update(b"{\"alg\":\"ML-DSA-44\",\"kty\":\"AKP\",\"pub\":\"");
        hash.update(public);
        hash.update(b"\"}");
        let thumbprint = URL_SAFE_NO_PAD.encode(hash.finalize());
        if !options.allow_test_keys && ML_DSA_44_TEST_THUMBPRINTS.contains(&thumbprint.as_str()) {
            return Err(error("pub: published test key"));
        }
        Ok(Self {
            material: KeyMaterial::MlDsa44(ml_dsa::VerifyingKey::decode(encoded)),
            thumbprint,
            kid: None,
        })
    }

    /// Sets the JWK `kid` of a key prepared from raw bytes. As with a JWK's own
    /// `kid`, it is matched against `keyid`, and the caller must keep it from
    /// naming another key it trusts for the same URL.
    ///
    /// # Errors
    ///
    /// Returns [`KeyError`] if `kid` is empty or contains only whitespace.
    pub fn with_kid(mut self, kid: &str) -> Result<Self, KeyError> {
        if kid.trim().is_empty() {
            return Err(error("kid: must not be blank"));
        }
        self.kid = Some(kid.to_owned());
        Ok(self)
    }

    /// SHA-256 RFC 7638 thumbprint, never the JWK `kid` label.
    pub fn key_id(&self) -> &str {
        &self.thumbprint
    }

    /// The JWK `kid` set by [`Self::with_kid`], if any.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// Whether `key_id` exactly matches the thumbprint or the JWK `kid`.
    /// This does not establish trust for any agent URL.
    pub fn matches_key_id(&self, key_id: &str) -> bool {
        self.thumbprint == key_id || self.kid() == Some(key_id)
    }

    pub(crate) fn algorithm(&self) -> SignatureAlgorithm {
        match &self.material {
            KeyMaterial::Ed25519(_) => SignatureAlgorithm::Ed25519,
            #[cfg(feature = "ml-dsa")]
            KeyMaterial::MlDsa44(_) => SignatureAlgorithm::MlDsa44,
        }
    }
}

/// RFC 8032 section 5.1.3: decoding fails for y >= p, or x = 0 with its sign
/// bit set. A point re-encodes to its input only when the input is canonical,
/// so one key cannot carry two thumbprints.
fn prepare_verifying_key(public_key: &[u8; 32]) -> Result<VerifyingKey, KeyError> {
    let point = CompressedEdwardsY(*public_key)
        .decompress()
        .ok_or_else(|| error("x: not an Ed25519 curve point"))?;
    let verifying_key = VerifyingKey::from(point);
    if verifying_key.as_bytes() != public_key {
        return Err(error("x: non-canonical Ed25519 point encoding"));
    }
    if verifying_key.is_weak() {
        return Err(error("x: small-order Ed25519 point"));
    }
    Ok(verifying_key)
}

/// Normalizes a `Signature-Agent` URL for [`KeySource::resolve`] and
/// [`crate::VerifiedSignature::agent_url`].
///
/// Uses RFC 3986 normalization, folds ASCII letters in the host, removes the
/// query and any default or empty HTTPS port, and removes leading zeros from
/// other ports. An empty path becomes `/`. The path still distinguishes
/// agents. For example, `https://agent.example/keys?v=1` and
/// `https://agent.example/keys?v=2` have the same identifier. Normalizing the
/// identifier never rewrites the signed header value.
///
/// # Errors
///
/// Fails unless `url` is absolute HTTPS with a host and no userinfo or fragment.
pub fn agent_identifier(url: &str) -> Result<String, KeyError> {
    let uri = UriStr::new(url).map_err(|e| error(e.to_string()))?;
    let authority = validate_agent_uri(uri).map_err(error)?;
    // Give iri-string a dot-free path so it can normalize the remaining syntax
    // without repeatedly scanning the path to resolve dot segments.
    let path = path_without_dot_segments(uri.path_str());
    let mut builder = Builder::from(uri);
    builder.normalize();
    builder.path(&path);
    builder.unset_query();
    if let Some(port) = authority.port() {
        match (port, port.trim_start_matches('0')) {
            ("", _) | (_, "443") => builder.unset_port(),
            (_, "") => builder.port("0"),
            (_, digits) => builder.port(digits),
        }
    }
    let built = builder
        .build::<UriStr>()
        .map_err(|e| error(e.to_string()))?;
    let mut identifier = built.to_string();
    if authority.host().contains('%') {
        // iri-string skips host case folding if any escape encodes a
        // non-ASCII byte. Fold the remaining literal letters after percent
        // normalization, leaving escape hex digits and the path untouched.
        let host_port = &mut identifier["https://".len()..];
        let path_start = host_port.find('/').expect("normalized URI has a path");
        let mut rest = &mut host_port[..path_start];
        while let Some(percent) = rest.find('%') {
            let (literal, escaped) = rest.split_at_mut(percent);
            literal.make_ascii_lowercase();
            rest = &mut escaped[3..];
        }
        rest.make_ascii_lowercase();
    }
    Ok(identifier)
}

pub(crate) fn is_agent_url(url: &str) -> bool {
    UriStr::new(url).is_ok_and(|uri| validate_agent_uri(uri).is_ok())
}

fn validate_agent_uri(uri: &UriStr) -> Result<AuthorityComponents<'_>, &'static str> {
    if !uri.scheme_str().eq_ignore_ascii_case("https") {
        return Err("agent URL must use HTTPS");
    }
    let authority = uri
        .authority_components()
        .filter(|a| !a.host().is_empty())
        .ok_or("agent URL must have a nonempty authority host")?;
    if authority.userinfo().is_some() || uri.fragment_str().is_some() {
        return Err("agent URL must not contain userinfo or a fragment");
    }
    Ok(authority)
}

// RFC 3986 §§5.2.4 and 6.2.2, for the empty or slash-prefixed path of a URI
// with an authority. Preserve empty segments and treat encoded dots as dots.
fn path_without_dot_segments(path: &str) -> Cow<'_, str> {
    if path.is_empty() {
        return Cow::Borrowed("/");
    }
    let mut segments = path[1..].split('/').peekable();
    let mut prefix_len = 0;
    let mut output: Option<String> = None;
    while let Some(segment) = segments.next() {
        let rest = strip_path_dot(segment);
        let parent = rest.is_some_and(|rest| strip_path_dot(rest) == Some(""));
        if parent || rest == Some("") {
            let output = output.get_or_insert_with(|| path[..prefix_len].to_owned());
            if parent && let Some(slash) = output.rfind('/') {
                // Each backward search removes the bytes it scans.
                output.truncate(slash);
            }
            if segments.peek().is_none() {
                output.push('/');
            }
        } else if let Some(output) = &mut output {
            output.push('/');
            output.push_str(segment);
        } else {
            prefix_len += 1 + segment.len();
        }
    }
    output.map_or(Cow::Borrowed(path), Cow::Owned)
}

fn strip_path_dot(segment: &str) -> Option<&str> {
    match segment.as_bytes() {
        [b'.', ..] => Some(&segment[1..]),
        [b'%', b'2', b'e' | b'E', ..] => Some(&segment[3..]),
        _ => None,
    }
}
