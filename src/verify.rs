// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT

use std::borrow::Cow;
use std::num::NonZeroUsize;

use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::Signature;
use sfv::{BareItem, FieldType, InnerList, Item, ListEntry, Parameters};

use crate::fields::SharedFields;
use crate::key::{KeyMaterial, KeySource, SignatureAlgorithm};
use crate::message::{self, CandidateInput, Component, Message};
use crate::{Key, Request, SignatureError, SignatureFailure, VerifiedSignature, VerifyError};

/// Limits on [`verify()`].
///
/// By default, the target URI must be HTTPS, at most eight eligible candidates
/// and one cryptographic verification are attempted, and canonical covered
/// component values may total at most 16 KiB. Timestamps get 60 seconds of
/// clock skew, a signature is accepted for at most five minutes after
/// `created`, and `expires` must be after `created`. The lifetime
/// `expires - created` is not limited: the maximum age already bounds replay.
#[must_use]
#[derive(Clone, Copy, Debug)]
pub struct VerifyOptions {
    max_candidates: usize,
    max_verifications: usize,
    clock_skew: u32,
    max_age: Option<u32>,
    max_lifetime: Option<u32>,
    positive_lifetime: bool,
    max_covered_bytes: usize,
    https_only: bool,
}

const DEFAULT_CLOCK_SKEW: u32 = 60;
const DEFAULT_MAX_AGE: u32 = 5 * 60;
const DEFAULT_MAX_COVERED_BYTES: usize = 16 * 1024;

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            max_candidates: 8,
            max_verifications: 1,
            clock_skew: DEFAULT_CLOCK_SKEW,
            max_age: Some(DEFAULT_MAX_AGE),
            max_lifetime: None,
            positive_lifetime: true,
            max_covered_bytes: DEFAULT_MAX_COVERED_BYTES,
            https_only: true,
        }
    }
}

impl VerifyOptions {
    /// Checks at most this many eligible candidates in `Signature-Input` order.
    ///
    /// Eligible entries are Inner Lists with the String tag `"web-bot-auth"`.
    /// Supported String `alg` values are `"ed25519"` and, with the `ml-dsa`
    /// feature, `"ml-dsa-44"`. Other Strings (including JOSE spellings) are
    /// skipped. An absent `alg` leaves the algorithm to the resolved key; a
    /// non-String `alg` consumes a slot and fails validation. Every retained
    /// candidate consumes a slot, even if its key is unknown. An unknown key
    /// does not spend a verification attempt, but a valid signature beyond
    /// the candidate limit is never tried.
    ///
    /// The default is eight. This bounds key lookups but not Structured Fields
    /// parsing. [`Self::max_verifications`] can stop the scan sooner.
    pub fn max_candidates(mut self, max_candidates: NonZeroUsize) -> Self {
        self.max_candidates = max_candidates.get();
        self
    }

    /// Caps calls to [`KeySource::verify`]; the default is one.
    ///
    /// Candidates rejected before that call don't spend this budget. Once the
    /// limit is reached, no later candidate is tried, even if verification failed.
    pub fn max_verifications(mut self, max_verifications: NonZeroUsize) -> Self {
        self.max_verifications = max_verifications.get();
        self
    }

    /// Accepts `created` up to this many seconds after `now`, and `expires` up
    /// to this many seconds before it. The endpoints are inclusive. Skew does
    /// not allow a negative `created` or an inverted window, and does not
    /// extend the age or lifetime limits. The default is 60 seconds.
    pub fn clock_skew(mut self, seconds: u32) -> Self {
        self.clock_skew = seconds;
        self
    }

    /// Rejects a candidate with [`SignatureError::TooOld`] when `now - created`
    /// exceeds this many seconds. Clock skew does not extend it. The default
    /// is five minutes.
    pub fn max_age(mut self, seconds: u32) -> Self {
        self.max_age = Some(seconds);
        self
    }

    /// Disables the maximum age measured from `created`.
    ///
    /// `expires` still applies with the configured [`Self::clock_skew`], and
    /// any configured [`Self::max_lifetime`] remains in effect.
    pub fn allow_any_age(mut self) -> Self {
        self.max_age = None;
        self
    }

    /// Rejects a candidate with [`SignatureError::LifetimeTooLong`] when
    /// `expires - created` exceeds this many seconds. There is no limit by
    /// default. The [Web Bot Auth draft](https://webbotauth.github.io/draft-ietf-webbotauth-httpsig-protocol/draft-ietf-webbotauth-httpsig-protocol.html#generating-http-message-signature)
    /// only *recommends* that `expires` be no more than 24 hours after
    /// `created`, and the maximum age already bounds replay from `created`.
    pub fn max_lifetime(mut self, seconds: u32) -> Self {
        self.max_lifetime = Some(seconds);
        self
    }

    /// Disables the maximum lifetime (`expires - created`), the default.
    ///
    /// Zero-length windows are still rejected unless [`Self::allow_zero_lifetime`]
    /// was selected. The maximum age from `created` is unchanged.
    pub fn allow_any_lifetime(mut self) -> Self {
        self.max_lifetime = None;
        self
    }

    /// Rejects `created == expires` with [`SignatureError::InvalidTimeWindow`],
    /// the default.
    pub fn require_positive_lifetime(mut self) -> Self {
        self.positive_lifetime = true;
        self
    }

    /// Accepts `created == expires`.
    pub fn allow_zero_lifetime(mut self) -> Self {
        self.positive_lifetime = false;
        self
    }

    /// Rejects a candidate with [`SignatureError::CoverageTooLarge`] if its
    /// canonical covered component values exceed this many bytes.
    /// The default is 16 KiB. The limit excludes component identifiers and
    /// `@signature-params` and does not bound header parsing.
    pub fn max_covered_bytes(mut self, bytes: NonZeroUsize) -> Self {
        self.max_covered_bytes = bytes.get();
        self
    }

    /// Accepts `http` target URIs in addition to `https`, but no other schemes.
    /// Only the caller sees the transport; the verifier checks the URI scheme.
    pub fn allow_http(mut self) -> Self {
        self.https_only = false;
        self
    }
}

/// Verifies the first valid Web Bot Auth signature in `Signature-Input` order.
///
/// The caller supplies `now` in Unix seconds and trusted keys via [`KeySource`].
/// The signature must have a nonnegative `created` and an `expires` no earlier
/// than `created`, and by default later. With no skew, `created <= now <= expires`
/// is inclusive.
/// A failed candidate does not prevent a later one from verifying unless the
/// [`VerifyOptions::max_candidates`] or [`VerifyOptions::max_verifications`]
/// limit was reached. See [`VerifiedSignature`] for what a successful result
/// establishes.
///
/// To require ML-DSA-44 for an agent, supply only trusted ML-DSA-44 keys for it.
/// Enabling `ml-dsa` alone neither requires nor prefers ML-DSA-44.
///
/// # Required fields
///
/// `Signature` and `Signature-Input` are Structured Fields dictionaries.
/// [RFC 9421 §4](https://www.rfc-editor.org/rfc/rfc9421.html#section-4) requires
/// unique labels within each field and identical label sets across the two
/// fields, including repeated lines and ignored entries. Mismatched sets are
/// reported as [`VerifyError::MalformedHeader`] for `Signature`.
///
/// A candidate's `Signature-Input` member must have `tag="web-bot-auth"`,
/// integer `created` and `expires` parameters, and a nonblank String `keyid`.
/// The `alg` parameter is optional. If present, it must be a supported
/// String identifier that matches the resolved key's algorithm.
/// The optional `nonce` parameter must be a String. On success it is
/// returned as [`VerifiedSignature::nonce`].
///
/// `Signature-Agent` is also required. In dictionary form, the candidate must
/// cover `"signature-agent";key="<own label>"`, whose value must be a
/// parameter-free HTTPS String Item. The legacy form is a parameter-free
/// quoted HTTPS URL, which the candidate covers as plain `"signature-agent"`.
/// An opening quote selects the legacy parser; an unquoted URL is not valid.
/// Dictionary members not covered by any signature are ignored.
/// Both forms require unparameterized `@authority` or `@target-uri`.
///
/// This verifier does not support intermediary relabeling of dictionary-form
/// signatures: the label must match the signed `Signature-Agent` member key.
///
/// # Supported coverage
///
/// - Derived components: unparameterized `@method`, `@target-uri`, `@authority`,
///   `@scheme`, `@path`, and `@query`. `@target-uri` uses the supplied URI
///   verbatim. `@authority` lowercases the host, keeps IPv6 brackets, omits
///   the scheme's default port, and preserves the spelling of non-default
///   ports. An empty path is `/`; an empty or absent query is `?`.
///   [`Request::without_path`] cannot supply `@target-uri`, `@path`, `@query`,
///   or `@query-param`.
/// - `@query-param` takes a String `name` and covers one query value. The
///   verifier form-decodes the query name and value, then percent-encodes
///   both. The `name` parameter must match the resulting encoded name exactly.
///   For example, `?empty+value=` is selected by `"@query-param";name="empty%20value"`.
///   An empty value is valid; a missing or repeated selected name fails the
///   candidate.
/// - Ordinary fields: lowercase names and plain ASCII values. Canonicalization
///   trims SP/HTAB, unfolds obsolete HTTP/1.1 line folding to one space per
///   fold, and joins repeated values with `, `.
/// - A String `key` selects one member of `signature-agent` or of the
///   [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) fields
///   `content-digest`, `repr-digest`, `want-content-digest`, and
///   `want-repr-digest`. Repeated digest field lines are combined before
///   selection. Selected digests must be Byte Sequences and selected
///   preferences must be Integers from 0 to 10 inclusive. Only the selected
///   member value and its parameters are serialized and counted toward the
///   covered-byte limit. Malformed dictionaries and missing or invalid
///   selected members fail the candidate. Unselected members need only
///   satisfy the dictionary syntax.
///
/// Structured Fields use last-occurrence semantics except for `Signature` and
/// `Signature-Input` labels. Unknown signature metadata parameters remain in
/// the signed base, and duplicate component identifiers are rejected.
///
/// Other derived components and parameters (including `sf`, `bs`, `tr`, and
/// `req`), keyed `Signature` and `Signature-Input` coverage, trailers, binary
/// field wrapping, and signature chaining are unsupported. Unsupported or
/// inapplicable components fail the candidate with [`SignatureError::Component`];
/// they are never silently omitted.
///
/// # Header size limit
///
/// The combined raw value bytes of `Signature`, `Signature-Input`, and
/// `Signature-Agent` are capped at 64 KiB, including two separator bytes per
/// extra line of the same field. The cap is applied before Structured Fields
/// parsing. Parsing checks the syntax of skipped entries, including their
/// encoded signature bytes. The caller must still enforce size limits on
/// request headers overall.
///
/// # Errors
///
/// Returns [`VerifyError::InvalidRequest`] for invalid request context, a
/// negative `now`, or signature fields over the byte limit.
/// [`VerifyError::MissingHeader`] and [`VerifyError::MalformedHeader`] report
/// missing and malformed shared fields.
///
/// Returns [`VerifyError::NoApplicableSignature`] if there are no eligible
/// candidates, or [`VerifyError::NoValidSignature`] with candidate failures
/// in input order if none verify.
pub fn verify<K: KeySource + ?Sized>(
    request: Request<'_>,
    keys: &K,
    now: i64,
    options: &VerifyOptions,
) -> Result<VerifiedSignature, VerifyError> {
    if now < 0 {
        return Err(VerifyError::InvalidRequest(
            "now must be nonnegative Unix seconds".into(),
        ));
    }
    let message = Message::new(request)?;
    if options.https_only && !message.is_https() {
        return Err(VerifyError::InvalidRequest(
            "target URI must be HTTPS".into(),
        ));
    }
    let (inputs, shared) = SharedFields::parse(request, options.max_candidates)?;
    let mut remaining_verifications = options.max_verifications;
    let mut failures = Vec::new();
    let mut base = Vec::new();
    let mut inputs = inputs.into_iter();
    while let Some((label, entry)) = inputs.next() {
        let ListEntry::InnerList(mut input) = entry else {
            unreachable!("only candidate inputs are retained");
        };
        let prepared = prepare_candidate(
            label.as_str(),
            &input,
            &shared,
            &message,
            keys,
            now,
            options,
        );
        let result = prepared.and_then(|candidate| {
            let covered_bytes = message.signature_base(
                &mut base,
                &candidate.covered,
                &CandidateInput {
                    input: &input,
                    agent: &shared.agent,
                    label: label.as_str(),
                    later_inputs: &inputs,
                },
                options.max_covered_bytes,
            )?;
            drop(candidate.covered);
            remaining_verifications -= 1;
            keys.verify(candidate.key, &base, candidate.signature)?;
            Ok((candidate.agent_url, candidate.key.key_id(), covered_bytes))
        });
        match result {
            Err(error) => failures.push(SignatureFailure {
                label: label.into(),
                error,
            }),
            Ok((agent_url, thumbprint, covered_bytes)) => {
                drop(base);
                let agent_url = match agent_url {
                    Cow::Owned(identifier) => identifier,
                    Cow::Borrowed(_) => shared.agent.into_cached_identifier(),
                };
                let nonce = match input.params.swap_remove("nonce") {
                    Some(BareItem::String(nonce)) => Some(nonce.into()),
                    Some(_) => unreachable!("Metadata::parse validated the nonce type"),
                    None => None,
                };
                return Ok(VerifiedSignature {
                    agent_url,
                    thumbprint: thumbprint.to_owned(),
                    nonce,
                    covered_components: input.items.iter().map(Item::serialize).collect(),
                    covered_bytes,
                });
            }
        }
        if remaining_verifications == 0 {
            break;
        }
    }
    if failures.is_empty() {
        Err(VerifyError::NoApplicableSignature)
    } else {
        Err(VerifyError::NoValidSignature(failures))
    }
}

struct Metadata<'a> {
    key_id: &'a str,
    algorithm: Option<SignatureAlgorithm>,
}

impl<'a> Metadata<'a> {
    fn parse(
        input: &'a InnerList,
        now: i64,
        options: &VerifyOptions,
    ) -> Result<Self, SignatureError> {
        let skew = options.clock_skew;
        let params = &input.params;
        let created = params
            .get("created")
            .and_then(BareItem::as_integer)
            .map(i64::from)
            .ok_or(SignatureError::InvalidParameters)?;
        let expires = params
            .get("expires")
            .and_then(BareItem::as_integer)
            .map(i64::from)
            .ok_or(SignatureError::InvalidParameters)?;
        let key_id = params
            .get("keyid")
            .and_then(BareItem::as_string)
            .map(sfv::StringRef::as_str)
            .filter(|key_id| !key_id.trim().is_empty())
            .ok_or(SignatureError::InvalidParameters)?;
        let algorithm = optional_string(params, "alg")?
            .map(|value| {
                SignatureAlgorithm::from_http_identifier(value)
                    .ok_or(SignatureError::InvalidParameters)
            })
            .transpose()?;
        optional_string(params, "nonce")?;
        if created < 0 || created > expires || (options.positive_lifetime && created == expires) {
            return Err(SignatureError::InvalidTimeWindow);
        }
        if options
            .max_lifetime
            .is_some_and(|max| expires - created > i64::from(max))
        {
            return Err(SignatureError::LifetimeTooLong);
        }
        if now.saturating_add(i64::from(skew)) < created {
            return Err(SignatureError::NotYetValid);
        }
        if now - i64::from(skew) > expires {
            return Err(SignatureError::Expired);
        }
        if options
            .max_age
            .is_some_and(|max| now - created > i64::from(max))
        {
            return Err(SignatureError::TooOld);
        }
        Ok(Self { key_id, algorithm })
    }
}

fn optional_string<'a>(
    params: &'a Parameters,
    name: &str,
) -> Result<Option<&'a str>, SignatureError> {
    params
        .get(name)
        .map(|value| {
            value
                .as_string()
                .map(sfv::StringRef::as_str)
                .ok_or(SignatureError::InvalidParameters)
        })
        .transpose()
}

struct PreparedCandidate<'a, 'k> {
    agent_url: Cow<'a, str>,
    key: &'k Key,
    covered: Vec<Component<'a>>,
    signature: &'a [u8],
}

fn prepare_candidate<'a, 'k>(
    label: &str,
    input: &'a InnerList,
    shared: &'a SharedFields,
    message: &Message<'_>,
    keys: &'k (impl KeySource + ?Sized),
    now: i64,
    options: &VerifyOptions,
) -> Result<PreparedCandidate<'a, 'k>, SignatureError> {
    let signature_bytes = match shared.signatures.get(label) {
        Some(ListEntry::Item(Item {
            bare_item: BareItem::ByteSequence(bytes),
            params,
        })) if params.is_empty() => bytes,
        _ => return Err(SignatureError::MissingSignature),
    };
    let metadata = Metadata::parse(input, now, options)?;
    let covered = message::components(input)?;
    require_profile_coverage(label, &covered, shared.agent.is_legacy())?;
    let normalized = shared.agent.identifier(label)?;

    let signature_len = signature_bytes.len();
    let valid_len = match metadata.algorithm {
        Some(algorithm) => signature_len == algorithm.signature_len(),
        None => SignatureAlgorithm::supports_signature_len(signature_len),
    };
    if !valid_len {
        return Err(SignatureError::InvalidSignature);
    }

    message.check_path_coverage(&covered)?;

    let key = keys.resolve(&normalized, metadata.key_id)?;
    if !key.matches_key_id(metadata.key_id) {
        return Err(SignatureError::UnknownKey);
    }
    let algorithm = key.algorithm();
    if metadata
        .algorithm
        .is_some_and(|declared| declared != algorithm)
    {
        return Err(SignatureError::InvalidParameters);
    }
    if signature_len != algorithm.signature_len() {
        return Err(SignatureError::InvalidSignature);
    }
    Ok(PreparedCandidate {
        agent_url: normalized,
        key,
        covered,
        signature: signature_bytes,
    })
}

fn require_profile_coverage(
    label: &str,
    covered: &[Component<'_>],
    legacy: bool,
) -> Result<(), SignatureError> {
    let mut authority = false;
    let mut agent = false;
    for component in covered {
        match component.name {
            "@authority" | "@target-uri" => authority = true,
            "signature-agent" => agent |= component.selector == (!legacy).then_some(label),
            _ => {}
        }
        if authority && agent {
            return Ok(());
        }
    }
    Err(SignatureError::MissingRequiredCoverage)
}

/// Checks `signature` over the exact signature `base`, using the prepared
/// `key` to determine the algorithm. [`verify()`] performs this check once
/// a candidate passes every policy check, unless the key source overrides it.
///
/// Ed25519 verification rejects small-order keys and `R` and non-canonical
/// encodings. ML-DSA-44 verification uses pure ML-DSA with an empty context.
///
/// # Errors
///
/// Returns [`SignatureError::InvalidSignature`] for an invalid length,
/// invalid encoding, or failed signature check.
pub fn verify_signature(key: &Key, base: &[u8], signature: &[u8]) -> Result<(), SignatureError> {
    match &key.material {
        KeyMaterial::Ed25519(key) => {
            let signature = decode_signature(signature)?;
            key.verify_strict(base, &signature)
                .map_err(|_| SignatureError::InvalidSignature)
        }
        #[cfg(feature = "ml-dsa")]
        KeyMaterial::MlDsa44(key) => {
            let encoded: &ml_dsa::EncodedSignature<ml_dsa::MlDsa44> = signature
                .try_into()
                .map_err(|_| SignatureError::InvalidSignature)?;
            let signature =
                ml_dsa::Signature::decode(encoded).ok_or(SignatureError::InvalidSignature)?;
            key.verify_with_context(base, &[], &signature)
                .then_some(())
                .ok_or(SignatureError::InvalidSignature)
        }
    }
}

fn decode_signature(signature: &[u8]) -> Result<Signature, SignatureError> {
    let signature = signature
        .try_into()
        .map_err(|_| SignatureError::InvalidSignature)?;
    let signature = Signature::from_bytes(signature);
    // Cargo feature unification can enable Dalek's relaxed scalar decoding.
    if bool::from(Scalar::from_canonical_bytes(*signature.s_bytes()).is_none()) {
        return Err(SignatureError::InvalidSignature);
    }
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_scalar_must_be_below_the_subgroup_order() {
        // RFC 8032 §5.1: the subgroup order is 2^252 plus this offset.
        const ORDER_OFFSET: u128 = 27_742_317_777_372_353_535_851_937_790_883_648_493;
        let mut bytes = [0u8; 64];
        bytes[32..48].copy_from_slice(&ORDER_OFFSET.to_le_bytes());
        bytes[63] = 1 << 4;

        assert!(matches!(
            decode_signature(&bytes),
            Err(SignatureError::InvalidSignature)
        ));

        bytes[32] -= 1;
        let signature = decode_signature(&bytes).unwrap();
        assert_eq!(signature.s_bytes(), &bytes[32..]);
    }
}
