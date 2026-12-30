// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT

use std::{borrow::Cow, cell::OnceCell, collections::HashSet, fmt};

use base64::{display::Base64Display, engine::general_purpose::STANDARD};
use sfv::{
    BareItem, Dictionary, InnerList, Item, KeyRef, ListEntry, Parameters, Parser, Version,
    visitor::{DictionaryVisitor, EntryVisitor, InnerListVisitor, ItemVisitor},
};

use crate::key::{SignatureAlgorithm, agent_identifier, is_agent_url};
use crate::{Header, Request, SignatureError, VerifyError};

mod collect;

pub(crate) fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn validate_value(value: &[u8]) -> Result<(), String> {
    // Without a line break the check is per byte; fold rather than
    // short-circuit so the compiler can vectorize it.
    if value
        .iter()
        .fold(true, |valid, &byte| valid & is_plain_value_byte(byte))
    {
        return Ok(());
    }
    let mut index = 0;
    while index < value.len() {
        match value[index] {
            b'\r' => {
                if value.get(index + 1) != Some(&b'\n')
                    || !value.get(index + 2).is_some_and(|byte| is_ows(*byte))
                {
                    return Err("field value contains an invalid line break".into());
                }
                index += 3;
            }
            byte if is_plain_value_byte(byte) => index += 1,
            _ => return Err("field value contains an invalid control byte".into()),
        }
    }
    Ok(())
}

fn is_plain_value_byte(byte: u8) -> bool {
    matches!(byte, b'\t' | 0x20..=0x7e | 0x80..=0xff)
}

fn is_ows(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

fn trim_ows_range(value: &[u8]) -> std::ops::Range<usize> {
    let start = value
        .iter()
        .position(|byte| !is_ows(*byte))
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| !is_ows(*byte))
        .map_or(start, |index| index + 1);
    start..end
}

// Edge folds are OWS; every fold between nonempty chunks contributes one SP.
pub(crate) fn clean_chunks(value: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let folded = value.contains(&b'\r');
    let unfolded = Some(&value[trim_ows_range(value)])
        .filter(|chunk| !folded && !chunk.is_empty())
        .map(|chunk| (0, chunk));
    let mut chunks = if folded { value } else { &[] }.split(|byte| *byte == b'\r');
    let mut started = false;
    unfolded.into_iter().chain(std::iter::from_fn(move || {
        let mut spaces = 0;
        for chunk in chunks.by_ref() {
            let chunk = if let Some(after_fold) = chunk.strip_prefix(b"\n") {
                spaces += 1;
                after_fold
            } else {
                chunk
            };
            let chunk = &chunk[trim_ows_range(chunk)];
            if !chunk.is_empty() {
                let spaces = if started { spaces } else { 0 };
                started = true;
                return Some((spaces, chunk));
            }
        }
        None
    }))
}

pub(crate) fn join_field_line<'a>(combined: &mut Option<Cow<'a, [u8]>>, value: &'a [u8]) {
    let mut chunks = clean_chunks(value);
    let combined = if let Some(previous) = combined {
        previous.to_mut().extend_from_slice(b", ");
        previous
    } else {
        let first = chunks.next().map_or(&[][..], |(_, chunk)| chunk);
        combined.insert(Cow::Borrowed(first))
    };
    for (spaces, chunk) in chunks {
        let combined = combined.to_mut();
        combined.extend(std::iter::repeat_n(b' ', spaces));
        combined.extend_from_slice(chunk);
    }
}

// Field values have already been validated by Message::new.
fn combined_signature_fields<'a>(
    headers: &[Header<'a>],
) -> [Option<Cow<'a, [u8]>>; SIGNATURE_FIELDS.len()] {
    let mut values = [None, None, None];
    for &(name, value) in headers {
        let Some(index) = signature_field_index(name) else {
            continue;
        };
        join_field_line(&mut values[index], value);
    }
    values
}

// RFC 9651 serialization into a fallible sink. sfv's serializer takes a String
// buffer, which cannot enforce the covered-byte limit before growing.
pub(crate) fn write_inner(output: &mut impl fmt::Write, inner: &InnerList) -> fmt::Result {
    output.write_char('(')?;
    for (index, item) in inner.items.iter().enumerate() {
        if index != 0 {
            output.write_char(' ')?;
        }
        write_item(output, item)?;
    }
    output.write_char(')')?;
    write_parameters(output, &inner.params)
}

pub(crate) fn write_item(output: &mut impl fmt::Write, item: &Item) -> fmt::Result {
    write_bare_item(output, &item.bare_item)?;
    write_parameters(output, &item.params)
}

pub(crate) fn write_entry(output: &mut impl fmt::Write, entry: &ListEntry) -> fmt::Result {
    match entry {
        ListEntry::Item(item) => write_item(output, item),
        ListEntry::InnerList(inner) => write_inner(output, inner),
    }
}

fn write_parameters(output: &mut impl fmt::Write, params: &Parameters) -> fmt::Result {
    for (name, value) in params {
        output.write_char(';')?;
        output.write_str(name.as_str())?;
        if !matches!(value, BareItem::Boolean(true)) {
            output.write_char('=')?;
            write_bare_item(output, value)?;
        }
    }
    Ok(())
}

fn write_bare_item(output: &mut impl fmt::Write, value: &BareItem) -> fmt::Result {
    match value {
        BareItem::Integer(value) => write!(output, "{value}"),
        BareItem::Decimal(value) => write!(output, "{value}"),
        BareItem::Date(value) => write!(output, "{value}"),
        BareItem::Boolean(value) => output.write_str(if *value { "?1" } else { "?0" }),
        BareItem::Token(value) => output.write_str(value.as_str()),
        BareItem::ByteSequence(value) => {
            write!(output, ":{}:", Base64Display::new(value, &STANDARD))
        }
        BareItem::String(value) => {
            output.write_char('"')?;
            let text = value.as_str();
            let mut start = 0;
            for (index, _) in text.match_indices(['\\', '"']) {
                output.write_str(&text[start..index])?;
                output.write_char('\\')?;
                start = index;
            }
            output.write_str(&text[start..])?;
            output.write_char('"')
        }
        BareItem::DisplayString(value) => {
            output.write_str(r#"%""#)?;
            for byte in value.bytes() {
                match byte {
                    b'%' | b'"' | 0..=31 | 127..=255 => write!(output, "%{byte:02x}")?,
                    _ => output.write_char(char::from(byte))?,
                }
            }
            output.write_char('"')
        }
    }
}

const SIGNATURE_FIELDS: [&str; 3] = ["Signature", "Signature-Input", "Signature-Agent"];

fn signature_field_index(name: &str) -> Option<usize> {
    SIGNATURE_FIELDS
        .iter()
        .position(|field| name.eq_ignore_ascii_case(field))
}

/// The combined raw value bytes of the signature fields, separators included.
const MAX_SIGNATURE_FIELD_BYTES: usize = 65_536;

pub(crate) fn validate_headers(headers: &[Header<'_>]) -> Result<(), VerifyError> {
    let mut remaining = MAX_SIGNATURE_FIELD_BYTES;
    let mut seen = [false; SIGNATURE_FIELDS.len()];
    for &(name, value) in headers {
        if !is_token(name) {
            return Err(VerifyError::InvalidRequest(
                "field name must be a nonempty HTTP token".into(),
            ));
        }
        if let Some(index) = signature_field_index(name) {
            let separator = if seen[index] { 2 } else { 0 };
            remaining = remaining
                .checked_sub(value.len())
                .and_then(|bytes| bytes.checked_sub(separator))
                .ok_or_else(|| {
                    VerifyError::InvalidRequest("signature fields exceed the byte limit".into())
                })?;
            seen[index] = true;
        }
        validate_value(value).map_err(|reason| {
            VerifyError::InvalidRequest(format!("invalid {name} field value: {reason}"))
        })?;
    }
    Ok(())
}

fn is_candidate(input: &InnerList) -> bool {
    let string_parameter = |name| {
        input
            .params
            .get(name)
            .and_then(BareItem::as_string)
            .map(sfv::StringRef::as_str)
    };
    // Absent or non-String algorithms still go through candidate validation.
    string_parameter("tag") == Some("web-bot-auth")
        && string_parameter("alg")
            .is_none_or(|alg| SignatureAlgorithm::from_http_identifier(alg).is_some())
}

enum Retain {
    Ignore,
    Candidate,
    Signature,
}

type SignatureMembers<'de> = (Dictionary, HashSet<&'de KeyRef>);

struct SignatureDictionaryVisitor<'de, F> {
    retain: F,
    dictionary: Dictionary,
    skipped_labels: HashSet<&'de KeyRef>,
    first_duplicate: Option<&'de KeyRef>,
}

impl<'de, F: Fn(&KeyRef, usize) -> Retain> DictionaryVisitor<'de>
    for SignatureDictionaryVisitor<'de, F>
{
    type Out = Result<SignatureMembers<'de>, &'de KeyRef>;

    fn entry(&mut self, label: &'de KeyRef) -> impl EntryVisitor<'de> {
        let retain = (self.retain)(label, self.dictionary.len());
        let duplicate = self.dictionary.contains_key(label)
            || match retain {
                Retain::Ignore => !self.skipped_labels.insert(label),
                _ => self.skipped_labels.contains(label),
            };
        if duplicate {
            self.first_duplicate.get_or_insert(label);
        }
        (!duplicate && !matches!(retain, Retain::Ignore)).then_some(SignatureEntry {
            label,
            dictionary: &mut self.dictionary,
            skipped_labels: &mut self.skipped_labels,
            is_input: matches!(retain, Retain::Candidate),
        })
    }

    fn finish(self) -> Self::Out {
        // A duplicate does not stop the parser from validating the rest of the field.
        self.first_duplicate
            .map_or(Ok((self.dictionary, self.skipped_labels)), Err)
    }
}

struct SignatureEntry<'a, 'de> {
    label: &'de KeyRef,
    dictionary: &'a mut Dictionary,
    skipped_labels: &'a mut HashSet<&'de KeyRef>,
    is_input: bool,
}

impl SignatureEntry<'_, '_> {
    fn insert(self, entry: impl Into<ListEntry>) {
        self.dictionary.insert(self.label.to_owned(), entry.into());
    }
}

impl<'de> EntryVisitor<'de> for SignatureEntry<'_, 'de> {
    fn item(self) -> impl ItemVisitor<'de> {
        if self.is_input {
            self.skipped_labels.insert(self.label);
            None
        } else {
            Some(collect::item(|item| self.insert(item)))
        }
    }

    fn inner_list(self) -> impl InnerListVisitor<'de> {
        if !self.is_input {
            // Keep the Signature label for matching, but only an Item can verify.
            self.insert(InnerList::default());
            return None;
        }
        Some(collect::signature_input(move |input| {
            if is_candidate(&input) {
                self.insert(input);
            } else {
                self.skipped_labels.insert(self.label);
            }
        }))
    }
}

fn parse_signature_dictionary<'a>(
    value: &'a [u8],
    header: &'static str,
    retain: impl Fn(&KeyRef, usize) -> Retain,
) -> Result<SignatureMembers<'a>, VerifyError> {
    // RFC 9421 §§4.1–4.2 define both signature fields using RFC 8941.
    let (dictionary, skipped_labels) = Parser::new(value)
        .with_version(Version::Rfc8941)
        .parse_dictionary_with_visitor(SignatureDictionaryVisitor {
            retain,
            dictionary: Dictionary::new(),
            skipped_labels: HashSet::new(),
            first_duplicate: None,
        })
        .map_err(|error| malformed(header, error.to_string()))?
        .map_err(|label| malformed(header, format!("duplicate label `{label}`")))?;
    if dictionary.is_empty() && skipped_labels.is_empty() {
        return Err(malformed(header, "expected at least one signature".into()));
    }
    Ok((dictionary, skipped_labels))
}

// Avoid a heap allocation for the usual handful of selectors.
pub(crate) fn name_filter<'a>(mut names: impl Iterator<Item = &'a str>) -> impl Fn(&str) -> bool {
    let inline: [_; 4] = std::array::from_fn(|_| names.next());
    let set: Option<HashSet<_>> = names.next().map(|next| {
        inline
            .into_iter()
            .flatten()
            .chain(std::iter::once(next))
            .chain(names)
            .collect()
    });
    move |name| match &set {
        Some(set) => set.contains(name),
        None => inline.contains(&Some(name)),
    }
}

// Parse small dictionaries eagerly to avoid building a key filter.
const MAX_EAGER_DICTIONARY_BYTES: usize = 512;

#[inline]
pub(crate) fn parse_dictionary<'key, I: Iterator<Item = &'key str>>(
    value: &[u8],
    version: Version,
    keys: impl FnOnce() -> I,
) -> Result<Dictionary, sfv::Error> {
    let parser = Parser::new(value).with_version(version);
    if value.len() <= MAX_EAGER_DICTIONARY_BYTES {
        collect::selected_dictionary(parser, |_| true)
    } else {
        collect::selected_dictionary(parser, name_filter(keys()))
    }
}

pub(crate) fn selector_parameter(component: &str) -> &'static str {
    match component {
        "@query-param" => "name",
        _ => "key",
    }
}

pub(crate) fn component_selectors<'a>(
    input: &'a InnerList,
    component: &str,
) -> impl Iterator<Item = &'a str> {
    let parameter = selector_parameter(component);
    input.items.iter().filter_map(move |item| {
        if item.bare_item.as_string()?.as_str() != component {
            return None;
        }
        item.params
            .get(parameter)?
            .as_string()
            .map(sfv::StringRef::as_str)
    })
}

pub(crate) struct SharedFields {
    pub signatures: Dictionary,
    pub agent: AgentField,
}

impl SharedFields {
    pub(crate) fn parse(
        request: Request<'_>,
        max_candidates: usize,
    ) -> Result<(Dictionary, Self), VerifyError> {
        let [signature_name, input_name, agent_name] = SIGNATURE_FIELDS;
        let [signature, input, agent] = combined_signature_fields(request.headers);
        let signature = signature.ok_or(VerifyError::MissingHeader(signature_name))?;
        let input = input.ok_or(VerifyError::MissingHeader(input_name))?;
        let agent = agent.ok_or(VerifyError::MissingHeader(agent_name))?;
        let inputs = parse_signature_dictionary(&input, input_name, |_, retained| {
            if retained < max_candidates {
                Retain::Candidate
            } else {
                Retain::Ignore
            }
        });
        // Report Signature header errors before Signature-Input header errors.
        let (signatures, skipped_signatures) =
            parse_signature_dictionary(&signature, signature_name, |label, _| {
                if inputs
                    .as_ref()
                    .is_ok_and(|(inputs, _)| inputs.contains_key(label))
                {
                    Retain::Signature
                } else {
                    Retain::Ignore
                }
            })?;
        let (inputs, skipped_inputs) = inputs?;
        // Retained signature labels already belong to `inputs`. Compare both
        // partitions so filters and candidate limits cannot hide an orphan.
        if signatures.len() != inputs.len() || skipped_inputs != skipped_signatures {
            return Err(malformed(
                signature_name,
                format!("labels must match {input_name}"),
            ));
        }
        let agent = if agent.first() == Some(&b'"') {
            AgentField::Legacy {
                item: Parser::new(&agent)
                    .parse()
                    .map_err(|error| malformed(agent_name, error.to_string()))?,
                identifier: OnceCell::new(),
            }
        } else {
            let dictionary = parse_dictionary(&agent, Version::Rfc9651, || {
                inputs.iter().flat_map(|(label, entry)| {
                    let ListEntry::InnerList(input) = entry else {
                        unreachable!("only candidate inputs are retained");
                    };
                    let own = label.as_str();
                    std::iter::once(own).chain(
                        component_selectors(input, "signature-agent")
                            .filter(move |&key| key != own),
                    )
                })
            });
            AgentField::Dictionary(
                dictionary.map_err(|error| malformed(agent_name, error.to_string()))?,
            )
        };
        Ok((inputs, Self { signatures, agent }))
    }
}

fn malformed(header: &'static str, reason: String) -> VerifyError {
    VerifyError::MalformedHeader { header, reason }
}

pub(crate) enum AgentField {
    Dictionary(Dictionary),
    Legacy {
        item: Item,
        identifier: OnceCell<Option<String>>,
    },
}

fn agent_url(item: &Item) -> Option<&str> {
    if !item.params.is_empty() {
        return None;
    }
    item.bare_item.as_string().map(sfv::StringRef::as_str)
}

impl AgentField {
    fn member(&self, label: &str) -> Option<(&Item, &str)> {
        let Self::Dictionary(dictionary) = self else {
            return None;
        };
        // The profile ignores parameterized members after Structured Fields
        // has resolved duplicate labels.
        let ListEntry::Item(item) = dictionary.get(label)? else {
            return None;
        };
        Some((item, agent_url(item)?))
    }

    /// `own_label` has already passed URL validation in `identifier`.
    pub(crate) fn covered_member(&self, label: &str, own_label: &str) -> Option<&Item> {
        let (item, url) = self.member(label)?;
        (label == own_label || is_agent_url(url)).then_some(item)
    }

    pub(crate) fn identifier(&self, label: &str) -> Result<Cow<'_, str>, SignatureError> {
        let normalize = |url: &str| agent_identifier(url).ok();
        let identifier = match self {
            Self::Dictionary(_) => self
                .member(label)
                .and_then(|(_, url)| normalize(url))
                .map(Cow::Owned),
            Self::Legacy { item, identifier } => identifier
                .get_or_init(|| agent_url(item).and_then(normalize))
                .as_deref()
                .map(Cow::Borrowed),
        };
        identifier.ok_or(SignatureError::InvalidAgent)
    }

    pub(crate) fn into_cached_identifier(self) -> String {
        match self {
            Self::Legacy { identifier, .. } => identifier
                .into_inner()
                .flatten()
                .expect("borrowed legacy identifier was initialized"),
            Self::Dictionary(_) => unreachable!("dictionary identifiers are owned"),
        }
    }

    pub(crate) fn is_legacy(&self) -> bool {
        matches!(self, Self::Legacy { .. })
    }
}
