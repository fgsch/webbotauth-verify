// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT

#![doc = include_str!("../README.md")]

mod fields;
mod key;
mod message;
mod verify;

pub use key::{Key, KeyError, KeyOptions, KeySource, agent_identifier};
pub use verify::{VerifyOptions, verify, verify_signature};

/// A field name and its original field-value bytes, excluding the name,
/// colon, and terminating CRLF. Pass headers in wire order.
pub type Header<'a> = (&'a str, &'a [u8]);

/// The message context for verifying one HTTP request.
///
/// Supply the externally effective absolute HTTP(S) URI, with the path and
/// query exactly as received. The scheme and authority must be valid RFC 3986
/// syntax; userinfo and percent-encoded hosts are rejected. The path and query
/// must be visible ASCII without a fragment. They are not checked against
/// RFC 3986, since WHATWG URL clients send characters such as `|` and `[`
/// unencoded. Only `@query-param` decodes the query. The HTTP method is
/// case-sensitive.
///
/// Reconstruct the external URI only from trusted context, especially behind
/// a proxy. The verifier derives URI components from the supplied URI, not
/// from `Forwarded` or `X-Forwarded-*`. When a signature covers those headers,
/// the verifier processes them like any other covered field.
/// The URI's scheme stands in for the transport seen by the caller.
///
/// Pass header lines in wire order with their original bytes, keeping repeated
/// lines separate except as noted below. Names are matched case-insensitively.
/// For HTTP/2 and HTTP/3, omit pseudo-headers such as `:method` and
/// `:authority` from `headers`. The verifier rejects them.
///
/// Pass at most one `Cookie` field to the verifier. For HTTP/1.1, pass a
/// single field unchanged. [RFC 6265 §5.4](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.4)
/// limits what clients send; it does not require servers to reject repeated
/// fields. Handle repeated HTTP/1.1 fields according to your server's policy
/// before verification.
///
/// If your HTTP server or framework exposes split `Cookie` values on HTTP/2
/// or HTTP/3, join them in wire order with `; ` and pass them as one field,
/// as specified by
/// [RFC 9113 §8.2.3](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.3)
/// and [RFC 9114 §4.2.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.1).
///
/// The caller's HTTP parser must enforce the field rules for its HTTP version;
/// accepting obsolete folding during canonicalization does not make it valid
/// on HTTP versions that forbid it.
///
/// Use [`Request::without_path`] when only the scheme and authority are known.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub method: &'a str,
    pub target_uri: &'a str,
    pub headers: &'a [Header<'a>],
    path_known: bool,
}

impl<'a> Request<'a> {
    /// Borrows a request whose complete effective target URI is known.
    pub fn new(method: &'a str, target_uri: &'a str, headers: &'a [Header<'a>]) -> Self {
        Self {
            method,
            target_uri,
            headers,
            path_known: true,
        }
    }

    /// For a caller that knows only `scheme://authority`. `origin` must have no
    /// path or query. A candidate covering `@target-uri`, `@path`, `@query`,
    /// or `@query-param` fails with [`SignatureError::Component`] before key
    /// lookup rather than being checked against a guessed path or query.
    pub fn without_path(method: &'a str, origin: &'a str, headers: &'a [Header<'a>]) -> Self {
        Self {
            path_known: false,
            ..Self::new(method, origin, headers)
        }
    }
}

/// The agent authenticated by the first signature that verified.
///
/// Only that signature's covered components were authenticated. This result
/// does not authorize the request, validate its body, or prevent replay.
/// Covering `Content-Digest` authenticates the field or selected member; the
/// application must independently check the digest against the body.
/// The verifier does not establish delegation, consent, or inner-signature
/// validity.
///
/// # Application-required coverage
///
/// [`verify()`] checks the Web Bot Auth profile's minimum coverage, not an
/// endpoint's additional requirements. If an endpoint needs stronger
/// coverage, the **same signature** must meet its policy and verify.
/// Check [`Self::covered_components`] rather than searching `Signature-Input`:
/// another signature on the same request may cover different components.
#[derive(Debug)]
#[non_exhaustive]
pub struct VerifiedSignature {
    /// Authenticated URL in the form returned by [`agent_identifier`].
    pub agent_url: String,
    /// RFC 7638 thumbprint of the key that verified the signature, as
    /// returned by [`Key::key_id`], even when the signature's `keyid` named
    /// the key by its JWK `kid`.
    pub thumbprint: String,
    /// The verified signature's `nonce` parameter, or `None` if omitted.
    /// The verifier does not check for reuse. Different signatures on the
    /// same request can have different nonces.
    pub nonce: Option<String>,
    /// The verifying signature's component identifiers in signed order.
    /// Each string includes the double quotes around the name and any
    /// parameters in canonical RFC 9421 form, for example `"@method"`,
    /// `"content-type"`, or `"content-digest";key="sha-256"`.
    pub covered_components: Vec<String>,
    /// Covered component value bytes of the signature that verified, as
    /// counted against [`VerifyOptions::max_covered_bytes`]: the smallest
    /// limit this signature would still pass.
    pub covered_bytes: usize,
}

/// Why [`verify()`] could not authenticate the request.
///
/// Only [`Self::NoValidSignature`] reports failures for individual signatures.
/// The other variants describe the request or its shared signature fields.
#[derive(Debug)]
pub enum VerifyError {
    /// The request context is invalid, `now` is negative, or the combined
    /// signature fields exceed 64 KiB. The string describes the problem.
    InvalidRequest(String),
    /// The named header (`Signature`, `Signature-Input`, or `Signature-Agent`)
    /// is absent.
    MissingHeader(&'static str),
    /// A required signature field is malformed. This includes duplicate
    /// labels in `Signature` or `Signature-Input` and mismatched label sets.
    MalformedHeader {
        /// The field that failed validation, or `Signature` for a label set mismatch.
        header: &'static str,
        /// Why the field was rejected.
        reason: String,
    },
    /// No `Signature-Input` entry was eligible for Web Bot Auth verification.
    /// For example, all entries used other tags or unsupported algorithms.
    NoApplicableSignature,
    /// At least one candidate was checked, but none verified. Failures appear
    /// in `Signature-Input` order. Candidates skipped because of
    /// [`VerifyOptions`] limits are not listed.
    NoValidSignature(Vec<SignatureFailure>),
}

/// One rejected candidate in [`VerifyError::NoValidSignature`].
#[derive(Debug)]
pub struct SignatureFailure {
    /// The label shared by `Signature-Input` and `Signature`, not an agent identity.
    pub label: String,
    /// Why the verifier rejected this candidate.
    pub error: SignatureError,
}

/// Why the verifier rejected a signature candidate.
///
/// A candidate can fail before cryptographic verification. [`verify()`] may
/// still accept a later candidate within the configured [`VerifyOptions`] limits.
#[derive(Debug)]
#[non_exhaustive]
pub enum SignatureError {
    /// The matching `Signature` member is not a parameter-free Byte Sequence.
    MissingSignature,
    /// A required parameter is missing, a parameter has the wrong type,
    /// `keyid` is blank, or `alg` disagrees with the resolved key.
    InvalidParameters,
    /// The candidate's `Signature-Agent` value is missing or is not a
    /// parameter-free string containing a valid HTTPS agent URL.
    InvalidAgent,
    /// The signature must cover its own `Signature-Agent` member (or the
    /// legacy field) and either `@authority` or `@target-uri`.
    MissingRequiredCoverage,
    /// `created` is negative, `expires` precedes `created`, or the timestamps
    /// are equal without [`VerifyOptions::allow_zero_lifetime`].
    InvalidTimeWindow,
    /// `expires - created` exceeds [`VerifyOptions::max_lifetime`].
    LifetimeTooLong,
    /// `created` is later than `now` plus the allowed [clock skew](VerifyOptions::clock_skew).
    NotYetValid,
    /// `expires` is earlier than `now` minus the allowed [clock skew](VerifyOptions::clock_skew).
    Expired,
    /// `now - created` exceeds [`VerifyOptions::max_age`], even if the
    /// signature has not expired.
    TooOld,
    /// No trusted key for the agent matches `keyid`, or the key returned by
    /// [`KeySource::resolve`] does not match it.
    UnknownKey,
    /// The key source has no trusted keys for the asserted agent URL.
    UnknownAgent,
    /// A covered component is invalid, repeated, unsupported, or cannot be
    /// derived from the request.
    Component {
        /// The serialized `Signature-Input` item, including its parameters.
        identifier: String,
        /// Why the verifier could not use this component.
        reason: String,
    },
    /// The total size of the canonical component values exceeds
    /// [`VerifyOptions::max_covered_bytes`].
    CoverageTooLarge,
    /// The signature has an invalid length or encoding, or it does not
    /// verify against the signature base with the resolved key.
    InvalidSignature,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRequest(reason) => write!(f, "invalid request: {reason}"),
            Self::MissingHeader(header) => write!(f, "missing {header} header"),
            Self::MalformedHeader { header, reason } => write!(f, "malformed {header}: {reason}"),
            Self::NoApplicableSignature => f.write_str("no Web Bot Auth signature"),
            Self::NoValidSignature(failures) => {
                f.write_str("no valid Web Bot Auth signature")?;
                for failure in failures {
                    write!(f, "; {failure}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::fmt::Display for SignatureFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.label, self.error)
    }
}

impl std::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::MissingSignature => "missing or invalid matching signature member",
            Self::InvalidParameters => "invalid signature parameters",
            Self::InvalidAgent => "invalid signature agent",
            Self::MissingRequiredCoverage => "missing required profile coverage",
            Self::InvalidTimeWindow => "invalid signature time window",
            Self::LifetimeTooLong => "signature lifetime exceeds the limit",
            Self::NotYetValid => "signature is not yet valid",
            Self::Expired => "signature has expired",
            Self::TooOld => "signature was created too long ago",
            Self::UnknownKey => "unknown key ID",
            Self::UnknownAgent => "no keys for the agent URL",
            Self::Component { identifier, reason } => {
                return write!(f, "component {identifier}: {reason}");
            }
            Self::CoverageTooLarge => "covered component values exceed the limit",
            Self::InvalidSignature => "cryptographic signature verification failed",
        };
        f.write_str(message)
    }
}

impl std::error::Error for VerifyError {}
impl std::error::Error for SignatureFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}
impl std::error::Error for SignatureError {}
