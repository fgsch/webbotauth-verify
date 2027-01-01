// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT

use std::{cell::OnceCell, fmt::Write, hint::black_box, num::NonZeroUsize};

use webbotauth_verify::{
    Header, Key, KeySource, Request, SignatureError, SignatureFailure, VerifiedSignature,
    VerifyError, VerifyOptions, verify, verify_signature,
};

use super::fixtures::{
    Canonicalization, NOW, SignatureFields, SignedRequest, TARGET, ed25519_key, ed25519_vector,
};

struct CachedCheck {
    thumbprint: String,
    base: Vec<u8>,
    signature: Box<[u8]>,
}

struct Source<'a> {
    agent: &'static str,
    key: Option<&'a Key>,
    cache: Option<OnceCell<CachedCheck>>,
}

impl KeySource for Source<'_> {
    fn resolve(&self, agent_url: &str, key_id: &str) -> Result<&Key, SignatureError> {
        if agent_url != self.agent {
            return Err(SignatureError::UnknownAgent);
        }
        self.key
            .filter(|key| key.matches_key_id(key_id))
            .ok_or(SignatureError::UnknownKey)
    }

    fn verify(&self, key: &Key, base: &[u8], signature: &[u8]) -> Result<(), SignatureError> {
        let Some(cache) = &self.cache else {
            return verify_signature(key, base, signature);
        };
        if let Some(hit) = cache.get() {
            assert!(
                hit.thumbprint == key.key_id()
                    && hit.base == base
                    && hit.signature.as_ref() == signature
            );
            return Ok(());
        }
        verify_signature(key, base, signature)?;
        cache.get_or_init(|| CachedCheck {
            thumbprint: key.key_id().to_owned(),
            base: base.to_vec(),
            signature: signature.into(),
        });
        Ok(())
    }
}

pub(crate) struct Workload<'a> {
    request: Request<'a>,
    source: Source<'a>,
    now: i64,
    options: VerifyOptions,
}

impl<'a> Workload<'a> {
    fn new(request: Request<'a>, key: Option<&'a Key>, agent: &'static str, now: i64) -> Self {
        Self {
            request,
            source: Source {
                agent,
                key,
                cache: None,
            },
            now,
            options: VerifyOptions::default(),
        }
    }

    fn appendix(headers: &'a [Header<'a>], key: Option<&'a Key>) -> Self {
        Self::new(
            Request::new("GET", TARGET, headers),
            key,
            "https://signature-agent.test/",
            NOW,
        )
    }

    fn canonical(case: &'a SignedRequest, headers: &'a [Header<'a>], key: &'a Key) -> Self {
        Self::new(
            Request::new(&case.method, &case.uri, headers),
            Some(key),
            "https://agent.test/",
            150,
        )
    }

    fn cached(mut self) -> Self {
        self.source.cache = Some(OnceCell::new());
        self
    }

    pub(crate) fn run(&self) -> Result<VerifiedSignature, VerifyError> {
        self.run_with(&self.options)
    }

    fn run_with(&self, options: &VerifyOptions) -> Result<VerifiedSignature, VerifyError> {
        verify(black_box(self.request), &self.source, self.now, options)
    }

    fn expect_failures(
        &self,
        options: VerifyOptions,
        count: usize,
        mut check: impl FnMut(usize, &SignatureFailure),
    ) {
        let Err(VerifyError::NoValidSignature(failures)) = self.run_with(&options) else {
            panic!("expected {count} candidate failures");
        };
        assert_eq!(failures.len(), count);
        for (index, failure) in failures.iter().enumerate() {
            check(index, failure);
        }
    }
}

type Visit<'a> = dyn FnMut(&str, &Workload<'_>) + 'a;

fn valid(visit: &mut Visit<'_>, name: &str, workload: Workload<'_>, components: usize) {
    let result = workload
        .run()
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    assert_eq!(result.covered_components.len(), components, "{name}");
    visit(name, &workload);
}

fn nonzero(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).unwrap()
}

pub(crate) fn each_case(mut visit: impl FnMut(&str, &Workload<'_>)) {
    let signed = ed25519_vector();
    let key = ed25519_key(&signed.jwk);
    let headers = signed.fields.headers(&[]);
    valid(
        &mut visit,
        "controls/valid",
        Workload::appendix(&headers, Some(&key)),
        2,
    );
    valid(
        &mut visit,
        "controls/cache_hit",
        Workload::appendix(&headers, Some(&key)).cached(),
        2,
    );
    input_candidates(&mut visit, &signed.fields, &key);
    component_lists(&mut visit, &signed.fields);
    base_fallback(&mut visit, &signed.fields, &key);

    let canonical = Canonicalization::load();
    let canonical_key = ed25519_key(&canonical.jwk);
    query_parameters(
        &mut visit,
        canonical.case("query_parameters"),
        &canonical_key,
    );
    let names = mixed_header_names();
    header_counts(&mut visit, &canonical, &canonical_key, &names);
    lookup_fallback(&mut visit, &signed.fields, &key, &names);
    dictionaries(
        &mut visit,
        &signed.fields,
        &key,
        canonical.case("digest_dictionary_members"),
        &canonical_key,
    );
}

fn input_candidates(visit: &mut Visit<'_>, signed: &SignatureFields, key: &Key) {
    let (label, signature, input, agent) = signed.candidate();
    let prefix = input.strip_suffix(r#";tag="web-bot-auth""#).unwrap();
    let [other, extra, two_extra, three_extra] = ["", ";ext", ";ext;ext2", ";ext;ext2;ext3"]
        .map(|params| format!(r#"{prefix}{params};tag="other""#));
    for (name, leading, ignored, count) in [
        ("capped", false, input, 160),
        ("other_tag", true, other.as_str(), 1),
        ("other_tag", true, other.as_str(), 8),
        ("other_tag", true, other.as_str(), 160),
        ("other_tag_extra_param", true, extra.as_str(), 160),
        ("other_tag_2_extra_params", true, two_extra.as_str(), 160),
        ("other_tag_3_extra_params", true, three_extra.as_str(), 160),
    ] {
        let mut fields = SignatureFields::default();
        if !leading {
            fields.push(label, signature, input, Some(agent));
        }
        for index in 0..count {
            fields.push(&format!("extra{index}"), ":AA==:", ignored, None);
        }
        if leading {
            fields.push(label, signature, input, Some(agent));
        }
        let headers = fields.headers(&[]);
        let mut workload = Workload::appendix(&headers, Some(key));
        workload.options = workload.options.max_candidates(NonZeroUsize::MIN);
        valid(
            visit,
            &format!("signature_input/{name}/{count}"),
            workload,
            2,
        );
    }
}

fn component_lists(visit: &mut Visit<'_>, signed: &SignatureFields) {
    for count in [2, 8, 9, 16, 32, 64, 65, 128, 129, 256] {
        let mut components = String::new();
        for index in 2..count {
            write!(components, " \"x-aux-{index:02}\"").unwrap();
        }
        let input = signed
            .signature_input
            .replacen(')', &format!("{components})"), 1);
        let headers = [
            ("Signature", signed.signature.as_bytes()),
            ("Signature-Input", input.as_bytes()),
            ("Signature-Agent", signed.signature_agent.as_bytes()),
        ];
        let workload = Workload::appendix(&headers, None);
        workload.expect_failures(workload.options, 1, |_, failure| {
            assert!(matches!(failure.error, SignatureError::UnknownKey));
        });
        visit(&format!("components/unknown_key/{count}"), &workload);
    }

    let (label, signature, input, agent) = signed.candidate();
    let (covered, params) = input.split_once(");").unwrap();
    let covered = covered.strip_prefix('(').unwrap();
    let mut rejected = |case: &str, count: usize, input: &str, expected: &str| {
        let mut fields = SignatureFields::default();
        fields.push(label, signature, input, Some(agent));
        let headers = fields.headers(&[]);
        let workload = Workload::appendix(&headers, None);
        workload.expect_failures(workload.options, 1, |_, failure| {
            assert!(matches!(
                &failure.error,
                SignatureError::Component { identifier, .. } if identifier == expected
            ));
        });
        visit(&format!("components/{case}/{count}"), &workload);
    };
    let (head, tail) = covered.split_once(' ').unwrap();
    for count in [16, 64, 65, 128, 4096] {
        let input = format!("({}0);{params}", "0 ".repeat(count - 1));
        rejected("invalid_first", count, &input, "0");

        // Unsupported Strings leave the list intact. Reject before and after
        // duplicate detection switches from a linear scan to a hash set.
        let unknown = r#""@unknown""#;
        let mut suffix = String::new();
        for index in 3..count {
            write!(suffix, " \"x-aux-{index}\"").unwrap();
        }
        write!(suffix, ");{params}").unwrap();
        let first = format!("({unknown} {covered}{suffix}");
        rejected("unsupported_first", count, &first, unknown);
        let second = format!("({head} {unknown} {tail}{suffix}");
        rejected("unsupported_second", count, &second, unknown);
        let mut tenth = format!("({covered}");
        for index in 3..=count {
            if index == 10 {
                write!(tenth, " {unknown}").unwrap();
            } else {
                write!(tenth, " \"x-aux-{index}\"").unwrap();
            }
        }
        write!(tenth, ");{params}").unwrap();
        rejected("unsupported_tenth", count, &tenth, unknown);
    }
}

fn base_fallback(visit: &mut Visit<'_>, signed: &SignatureFields, key: &Key) {
    let pad = vec![b'p'; 8 * 1024];
    let over = vec![b'q'; 8 * 1024];
    let extra = [("X-Pad", pad.as_slice()), ("X-Over", over.as_slice())];
    let (label, signature, input, agent) = signed.candidate();
    let own = format!(r#"key="{label}""#);
    for (name, over_budget) in [("over_budget", true), ("bad_signature", false)] {
        let covered = if over_budget {
            r#" "x-pad" "x-over")"#
        } else {
            r#" "x-pad")"#
        };
        for misses in [1, 7] {
            let mut fields = SignatureFields::default();
            for index in 0..misses {
                let bad = format!("bad{index}");
                let input = input
                    .replacen(&own, &format!(r#"key="{bad}""#), 1)
                    .replacen(')', covered, 1);
                fields.push(&bad, signature, &input, Some(agent));
            }
            fields.push(label, signature, input, Some(agent));
            let headers = fields.headers(if over_budget { &extra } else { &extra[..1] });
            let mut workload = Workload::appendix(&headers, Some(key));
            workload.options = workload.options.max_covered_bytes(nonzero(12 * 1024));
            if !over_budget {
                workload.options = workload.options.max_verifications(nonzero(misses + 1));
            }
            workload.expect_failures(
                workload.options.max_candidates(nonzero(misses)),
                misses,
                |i, failure| {
                    assert_eq!(failure.label, format!("bad{i}"));
                    assert!(match failure.error {
                        SignatureError::CoverageTooLarge => over_budget,
                        SignatureError::InvalidSignature => !over_budget,
                        _ => false,
                    });
                },
            );
            valid(
                visit,
                &format!("base_fallback/{name}/{misses}"),
                workload,
                2,
            );
        }
    }
}

fn mixed_header_names() -> Vec<String> {
    let stems = [
        "x-extra",
        "Accept",
        "cache",
        "User-Agent",
        "Forwarded",
        "Sec",
        "X-Client",
        "content",
        "referer",
        "Priority",
        "TrAcE",
    ];
    (0..192)
        .map(|i| format!("{}-aux-{:03}", stems[(i * 7) % stems.len()], (i * 59) % 193))
        .collect()
}

fn ordinary(names: &[String]) -> impl Iterator<Item = Header<'_>> {
    names
        .iter()
        .map(|name| (name.as_str(), b"example-value".as_slice()))
}

fn query_parameters(visit: &mut Visit<'_>, case: &SignedRequest, key: &Key) {
    let mut headers: Vec<_> = case.headers().collect();
    for (name, prefix, extra) in [
        ("0", "other", 0),
        ("256", "other", 256),
        ("encoded_names/256", "other%20", 256),
        ("plus_names/256", "other+", 256),
        ("escaped_unreserved_names/256", "oth%65r", 256),
    ] {
        let mut uri = case.uri.clone();
        for i in 0..extra {
            write!(uri, "&{prefix}{i}=unused%20value").unwrap();
        }
        let mut workload = Workload::canonical(case, &headers, key);
        workload.request.target_uri = &uri;
        valid(visit, &format!("query_parameters/{name}"), workload, 4);
    }

    let uri = format!("https://example.com/?q={}&empty+value=", "%41".repeat(4096));
    let mut workload = Workload::canonical(case, &headers, key);
    workload.request.target_uri = &uri;
    workload.options = workload.options.max_covered_bytes(nonzero(1024));
    workload.expect_failures(workload.options, 1, |_, failure| {
        assert!(matches!(failure.error, SignatureError::CoverageTooLarge));
    });
    visit("query_parameters/over_budget", &workload);

    // The first candidate verifies, so only the unused candidate needs `later`.
    let later: Vec<_> = case
        .headers
        .iter()
        .map(|(name, value)| {
            let value = value
                .replace("sig1", "later")
                .replace(r#"name="q""#, r#"name="later""#);
            (name.as_str(), value)
        })
        .collect();
    headers.extend(later.iter().map(|(name, value)| (*name, value.as_bytes())));
    let uri = format!("{}&later={}", case.uri, "%41".repeat(4096));
    let mut workload = Workload::canonical(case, &headers, key);
    workload.request.target_uri = &uri;
    valid(visit, "query_parameters/unused_fallback", workload, 4);
}

fn header_counts(visit: &mut Visit<'_>, canonical: &Canonicalization, key: &Key, names: &[String]) {
    for (name, fixture, components, extras) in [
        ("one", "repeated_trim_obsfold", 3, &[0, 48, 192][..]),
        ("four", "digest_dictionary_members", 7, &[48, 192][..]),
        ("derived", "path_query_without_target_uri", 6, &[192][..]),
    ] {
        let case = canonical.case(fixture);
        for &extra in extras {
            let split = case.headers.len().min(4);
            let headers: Vec<_> = case
                .headers()
                .take(split)
                .chain(ordinary(&names[..extra]))
                .chain(case.headers().skip(split))
                .collect();
            valid(
                visit,
                &format!("header_lookup/{name}/{extra}"),
                Workload::canonical(case, &headers, key),
                components,
            );
        }
    }
}

fn lookup_fallback(visit: &mut Visit<'_>, signed: &SignatureFields, key: &Key, names: &[String]) {
    let similar: Vec<_> = (0..192).map(|i| format!("x-proxy-meta-{i:03}")).collect();
    let (label, signature, input, agent) = signed.candidate();
    let own = format!(r#"key="{label}""#);
    for (profile, names, absent) in [
        ("mixed", names, "x-absent"),
        ("similar", &similar[..], "x-proxy-meta"),
    ] {
        for misses in [8, 64] {
            for (pattern, distinct) in [("same", false), ("distinct", true)] {
                let identifier =
                    |i| format!("\"{absent}-{:03}\"", if distinct { i + 500 } else { 500 });
                let mut fields = SignatureFields::default();
                for i in 0..misses {
                    let label = format!("s{i}");
                    let input = input
                        .replacen(&own, &format!(r#"key="{label}""#), 1)
                        .replacen(')', &format!(" {})", identifier(i)), 1);
                    fields.push(&label, signature, &input, Some(agent));
                }
                let extra: Vec<_> = ordinary(names).collect();
                let headers = fields.headers(&extra);
                let mut workload = Workload::appendix(&headers, Some(key));
                workload.options = workload.options.max_candidates(nonzero(misses));
                workload.expect_failures(workload.options, misses, |i, failure| {
                    assert_eq!(failure.label, format!("s{i}"));
                    assert!(matches!(&failure.error, SignatureError::Component { identifier: actual, reason }
                        if *actual == identifier(i) && reason == "covered field is absent"));
                });
                visit(
                    &format!("lookup_fallback/{profile}/{pattern}/{misses}"),
                    &workload,
                );
            }
        }
    }
}

fn dictionaries(
    visit: &mut Visit<'_>,
    signed: &SignatureFields,
    key: &Key,
    digest: &SignedRequest,
    digest_key: &Key,
) {
    let headers: Vec<_> = digest.headers().collect();
    valid(
        visit,
        "dictionaries/digest/0",
        Workload::canonical(digest, &headers, digest_key),
        7,
    );
    valid(
        visit,
        "dictionaries/digest/cache_hit",
        Workload::canonical(digest, &headers, digest_key).cached(),
        7,
    );
    for extra in [32, 256] {
        let mut agents = String::new();
        let mut digests = String::new();
        for i in 0..extra {
            if i != 0 {
                agents.push_str(", ");
                digests.push_str(", ");
            }
            write!(
                agents,
                "other{i}=\"https://agent-{i}.example/keys\";note=\"test value\""
            )
            .unwrap();
            write!(digests, "other{i}=:aGVsbG8gd29ybGQ=:;note=\"test value\"").unwrap();
        }
        let extra_headers = [("Signature-Agent", agents.as_bytes())];
        let agent_headers = signed.headers(&extra_headers);
        valid(
            visit,
            &format!("dictionaries/agent/{extra}"),
            Workload::appendix(&agent_headers, Some(key)),
            2,
        );
        let digest_headers: Vec<_> = digest
            .headers()
            .chain([("Content-Digest", digests.as_bytes())])
            .collect();
        valid(
            visit,
            &format!("dictionaries/digest/{extra}"),
            Workload::canonical(digest, &digest_headers, digest_key),
            7,
        );
    }
}
