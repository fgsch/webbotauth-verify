// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT

use std::{
    borrow::Cow,
    cell::OnceCell,
    cmp::Ordering,
    collections::{HashMap, HashSet},
    fmt,
};

use iri_string::types::UriStr;
use sfv::{BareItem, Dictionary, FieldType, InnerList, Item, ListEntry};

use crate::fields::{self, AgentField};
use crate::{Request, SignatureError, VerifyError};

// RFC 9530 defines these fields as RFC 8941 dictionaries.
const DIGEST_DICTIONARIES: [&str; 4] = [
    "content-digest",
    "repr-digest",
    "want-content-digest",
    "want-repr-digest",
];

// Keep the raw suffix, including '=' when present, until the value is covered.
// None marks a name that occurs more than once.
type QueryParameters<'a> = HashMap<Cow<'a, str>, Option<&'a str>>;

pub(crate) struct Message<'a> {
    request: Request<'a>,
    /// The target URI's scheme and authority.
    origin: &'a UriStr,
    path: &'a str,
    query: &'a str,
    query_parameters: OnceCell<QueryParameters<'a>>,
    header_order: OnceCell<Vec<usize>>,
    digest_dictionaries: [OnceCell<Result<Dictionary, sfv::Error>>; DIGEST_DICTIONARIES.len()],
}

pub(crate) struct CandidateInput<'a> {
    pub input: &'a InnerList,
    pub label: &'a str,
    pub agent: &'a AgentField,
    pub later_inputs: &'a <Dictionary as IntoIterator>::IntoIter,
}

impl CandidateInput<'_> {
    // The index is shared by all candidates that might still need it.
    fn selectors(&self, component: &str) -> impl Iterator<Item = &str> {
        let later = self
            .later_inputs
            .as_slice()
            .values()
            .filter_map(|entry| match entry {
                ListEntry::InnerList(input) => Some(input),
                ListEntry::Item(_) => None,
            });
        std::iter::once(self.input)
            .chain(later)
            .flat_map(move |input| fields::component_selectors(input, component))
    }
}

pub(crate) struct Component<'a> {
    /// Dictionary member key or encoded query parameter name.
    pub selector: Option<&'a str>,
    pub name: &'a str,
    item: &'a Item,
}

impl Component<'_> {
    fn error(&self, reason: impl Into<String>) -> SignatureError {
        SignatureError::Component {
            identifier: self.item.serialize(),
            reason: reason.into(),
        }
    }
}

const MAX_LINEAR_COMPONENTS: usize = 8;
const MAX_INITIAL_COMPONENT_CAPACITY: usize = 128;

pub(crate) fn components(input: &InnerList) -> Result<Vec<Component<'_>>, SignatureError> {
    let count = input.items.len();
    let mut components: Vec<Component<'_>> = Vec::with_capacity(count.min(MAX_LINEAR_COMPONENTS));
    let mut seen = None;
    for item in &input.items {
        let name = item
            .bare_item
            .as_string()
            .ok_or_else(|| SignatureError::Component {
                identifier: item.serialize(),
                reason: "component name must be a String".into(),
            })?
            .as_str();
        let mut component = Component {
            selector: None,
            name,
            item,
        };
        if name.starts_with('@') {
            match name {
                "@query-param" => {
                    component.selector = item
                        .params
                        .get(fields::selector_parameter(name))
                        .and_then(BareItem::as_string)
                        .map(sfv::StringRef::as_str);
                    if item.params.len() != 1 || component.selector.is_none() {
                        return Err(
                            component.error("@query-param requires a String name parameter")
                        );
                    }
                }
                "@method" | "@target-uri" | "@authority" | "@scheme" | "@path" | "@query" => {
                    if !item.params.is_empty() {
                        return Err(component.error("derived component does not accept parameters"));
                    }
                }
                _ => return Err(component.error("unsupported derived component")),
            }
        } else {
            if !fields::is_token(name) || name.bytes().any(|byte| byte.is_ascii_uppercase()) {
                return Err(component.error("field component must be a lowercase HTTP token"));
            }
            for (parameter, value) in &item.params {
                if parameter.as_str() != fields::selector_parameter(name) {
                    return Err(component.error("unsupported field component parameter"));
                }
                if name != "signature-agent" && !DIGEST_DICTIONARIES.contains(&name) {
                    return Err(
                        component.error("key selection requires a supported dictionary field")
                    );
                }
                let key = value
                    .as_string()
                    .ok_or_else(|| component.error("key parameter must be a String"))?;
                component.selector = Some(key.as_str());
            }
        }
        let identifier = (component.name, component.selector);
        let duplicate = if components.len() < MAX_LINEAR_COMPONENTS {
            components
                .iter()
                .any(|previous| (previous.name, previous.selector) == identifier)
        } else {
            // Index the accepted prefix once. Bound the reservation, not the
            // list length: longer lists grow normally beyond this capacity.
            let seen = seen.get_or_insert_with(|| {
                let capacity = count.min(MAX_INITIAL_COMPONENT_CAPACITY);
                components.reserve_exact(capacity - components.len());
                let mut seen = HashSet::with_capacity(capacity);
                seen.extend(components.iter().map(|c| (c.name, c.selector)));
                seen
            });
            !seen.insert(identifier)
        };
        if duplicate {
            return Err(component.error("duplicate component identifier"));
        }
        components.push(component);
    }
    Ok(components)
}

struct SignatureBase<'a> {
    bytes: &'a mut Vec<u8>,
    remaining: usize,
}

impl SignatureBase<'_> {
    fn extend(&mut self, bytes: impl ExactSizeIterator<Item = u8>) -> Result<(), SignatureError> {
        self.remaining = self
            .remaining
            .checked_sub(bytes.len())
            .ok_or(SignatureError::CoverageTooLarge)?;
        self.bytes.extend(bytes);
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), SignatureError> {
        self.extend(bytes.iter().copied())
    }

    fn write_query_value(&mut self, suffix: &str) -> Result<(), SignatureError> {
        // Exclude the leading '='. Even maximal shrinkage (%41 -> A) cannot
        // fit more than three input bytes per remaining canonical byte.
        if suffix.len().saturating_sub(1) > self.remaining.saturating_mul(3) {
            return Err(SignatureError::CoverageTooLarge);
        }
        // The suffix parses as a pair with an empty name. A bare parameter
        // has no suffix and signs the same value as `name=`.
        let (_, value) = form_urlencoded::parse(suffix.as_bytes())
            .next()
            .unwrap_or_default();
        for part in query_parts(value.as_bytes()) {
            self.write(part.as_bytes())?;
        }
        Ok(())
    }
}

impl fmt::Write for SignatureBase<'_> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        self.write(value.as_bytes()).map_err(|_| fmt::Error)
    }
}

// RFC 9421 §2.2.8 emits %20 rather than '+' for decoded spaces.
fn query_parts(value: &[u8]) -> impl Iterator<Item = &str> {
    form_urlencoded::byte_serialize(value).map(|part| if part == "+" { "%20" } else { part })
}

fn unescaped_query_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'*' | b'-' | b'.' | b'_')
}

// None means the original name is already canonical.
fn normalized_query_name<'s>(raw: &str, scratch: &'s mut String) -> Option<&'s str> {
    scratch.clear();
    let mut start = 0;
    let mut i = 0;
    while i < raw.len() {
        let byte = raw.as_bytes()[i];
        if unescaped_query_byte(byte) {
            i += 1;
            continue;
        }
        let (decoded, width) = match &raw.as_bytes()[i..] {
            [b'%', b'0'..=b'7', low, ..] if low.is_ascii_hexdigit() => {
                let decoded = u8::from_str_radix(&raw[i + 1..i + 3], 16).unwrap();
                if !low.is_ascii_lowercase() && !unescaped_query_byte(decoded) {
                    i += 3;
                    continue;
                }
                (decoded, 3)
            }
            [b'%', ..] => {
                // Leave malformed escapes and UTF-8 replacement to the form parser.
                scratch.push_str(&raw[start..i]);
                let (name, _) = form_urlencoded::parse(&raw.as_bytes()[i..]).next().unwrap();
                scratch.extend(query_parts(name.as_bytes()));
                return Some(scratch);
            }
            [b'+', ..] => (b' ', 1),
            _ => (byte, 1),
        };
        scratch.push_str(&raw[start..i]);
        scratch.extend(query_parts(&[decoded]));
        i += width;
        start = i;
    }
    if start == 0 {
        return None;
    }
    scratch.push_str(&raw[start..]);
    Some(scratch)
}

fn parse_query(query: &str, retain: impl Fn(&str) -> bool) -> QueryParameters<'_> {
    let mut parameters = HashMap::new();
    let mut scratch = String::new();
    // The stored @query value always starts with '?'.
    for pair in query[1..].split('&').filter(|pair| !pair.is_empty()) {
        let (name, suffix) = pair.split_at(pair.find('=').unwrap_or(pair.len()));
        let normalized = normalized_query_name(name, &mut scratch);
        let canonical = normalized.unwrap_or(name);
        if !retain(canonical) {
            continue;
        }
        if let Some(previous) = parameters.get_mut(canonical) {
            *previous = None;
        } else {
            let key = match normalized {
                Some(normalized) => Cow::Owned(normalized.to_owned()),
                None => Cow::Borrowed(name),
            };
            parameters.insert(key, Some(suffix));
        }
    }
    parameters
}

// Signature-base syntax does not consume the covered-value budget.
struct UnmeteredBytes<'a>(&'a mut Vec<u8>);

impl fmt::Write for UnmeteredBytes<'_> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        self.0.extend_from_slice(value.as_bytes());
        Ok(())
    }
}

fn covers_multiple_header_names(components: &[Component<'_>]) -> bool {
    let mut names = components.iter().filter_map(|component| {
        let name = component.name;
        (!name.starts_with('@') && (name != "signature-agent" || component.selector.is_none()))
            .then_some(name)
    });
    names
        .next()
        .is_some_and(|first| names.any(|name| name != first))
}

fn field_name_order(left: &str, right: &str) -> Ordering {
    left.bytes()
        .map(|byte| byte.to_ascii_lowercase())
        .cmp(right.bytes().map(|byte| byte.to_ascii_lowercase()))
}

impl<'a> Message<'a> {
    pub(crate) fn new(request: Request<'a>) -> Result<Self, VerifyError> {
        if !fields::is_token(request.method) {
            return Err(VerifyError::InvalidRequest(
                "method must be a nonempty HTTP token".into(),
            ));
        }
        // Keep the path and query intact for @path, @query, and @target-uri.
        // WHATWG URL clients send characters such as `|`, `[` and `{` that
        // RFC 3986 does not allow there unencoded.
        let target = request.target_uri;
        let authority_start = target.find("://").map_or(0, |index| index + 3);
        let origin_end = target[authority_start..]
            .find(['/', '?', '#'])
            .map_or(target.len(), |index| authority_start + index);
        let (origin, path_and_query) = target.split_at(origin_end);
        let origin = UriStr::new(origin)
            .map_err(|error| VerifyError::InvalidRequest(format!("invalid target URI: {error}")))?;
        if !(origin.scheme_str().eq_ignore_ascii_case("http")
            || origin.scheme_str().eq_ignore_ascii_case("https"))
            || origin.authority_components().is_none_or(|authority| {
                authority.host().is_empty() || authority.userinfo().is_some()
            })
        {
            return Err(VerifyError::InvalidRequest(
                "target URI must be absolute HTTP(S), have a host, and have no userinfo".into(),
            ));
        }
        // Percent-encoded hosts would require normalization for @authority (RFC 9110 §4.2.3).
        if origin
            .authority_components()
            .is_some_and(|authority| authority.host().contains('%'))
        {
            return Err(VerifyError::InvalidRequest(
                "target URI host must not be percent-encoded".into(),
            ));
        }
        if !path_and_query
            .bytes()
            .all(|byte| matches!(byte, b'!'..=b'~') && byte != b'#')
        {
            return Err(VerifyError::InvalidRequest(
                "target URI path and query must be visible ASCII and have no fragment".into(),
            ));
        }
        if !request.path_known && !path_and_query.is_empty() {
            return Err(VerifyError::InvalidRequest(
                "origin must have no path or query".into(),
            ));
        }
        let query_start = path_and_query.find('?').unwrap_or(path_and_query.len());
        let (path, query) = path_and_query.split_at(query_start);
        fields::validate_headers(request.headers)?;
        Ok(Self {
            request,
            origin,
            path: if path.is_empty() { "/" } else { path },
            query: if query.is_empty() { "?" } else { query },
            query_parameters: OnceCell::new(),
            header_order: OnceCell::new(),
            digest_dictionaries: Default::default(),
        })
    }

    pub(crate) fn is_https(&self) -> bool {
        self.origin.scheme_str().eq_ignore_ascii_case("https")
    }

    pub(crate) fn check_path_coverage(
        &self,
        covered: &[Component<'_>],
    ) -> Result<(), SignatureError> {
        if !self.request.path_known
            && let Some(component) = covered.iter().find(|component| {
                matches!(
                    component.name,
                    "@target-uri" | "@path" | "@query" | "@query-param"
                )
            })
        {
            return Err(component.error("request path is not known"));
        }
        Ok(())
    }

    /// Replaces `bytes` with the base and returns the covered byte count.
    pub(crate) fn signature_base(
        &self,
        bytes: &mut Vec<u8>,
        components: &[Component<'_>],
        candidate: &CandidateInput<'_>,
        max_covered_bytes: usize,
    ) -> Result<usize, SignatureError> {
        let index_headers = covers_multiple_header_names(components);
        bytes.clear();
        let mut base = SignatureBase {
            bytes,
            remaining: max_covered_bytes,
        };
        for component in components {
            fields::write_item(&mut UnmeteredBytes(base.bytes), component.item)
                .expect("writing to a Vec cannot fail");
            base.bytes.extend_from_slice(b": ");
            self.append_value(&mut base, component, candidate, index_headers)?;
            base.bytes.push(b'\n');
        }
        base.bytes.extend_from_slice(b"\"@signature-params\": ");
        fields::write_inner(&mut UnmeteredBytes(base.bytes), candidate.input)
            .expect("writing to a Vec cannot fail");
        Ok(max_covered_bytes - base.remaining)
    }

    fn append_value(
        &self,
        base: &mut SignatureBase<'_>,
        component: &Component<'_>,
        candidate: &CandidateInput<'_>,
        index_headers: bool,
    ) -> Result<(), SignatureError> {
        match component.name {
            "@method" => base.write(self.request.method.as_bytes()),
            "@target-uri" => base.write(self.request.target_uri.as_bytes()),
            "@authority" => {
                // The parsed host already includes IPv6 brackets.
                let authority = self
                    .origin
                    .authority_components()
                    .expect("validated authority");
                base.extend(
                    authority
                        .host()
                        .bytes()
                        .map(|byte| byte.to_ascii_lowercase()),
                )?;
                if let Some(port) = authority.port() {
                    let default = if self.is_https() { 443 } else { 80 };
                    if !port.is_empty() && port.parse::<u16>() != Ok(default) {
                        base.write(b":")?;
                        base.write(port.as_bytes())?;
                    }
                }
                Ok(())
            }
            "@scheme" => base.extend(
                self.origin
                    .scheme_str()
                    .bytes()
                    .map(|byte| byte.to_ascii_lowercase()),
            ),
            "@path" => base.write(self.path.as_bytes()),
            "@query" => base.write(self.query.as_bytes()),
            "@query-param" => {
                let name = component.selector.expect("validated query parameter name");
                let parameters = self.query_parameters.get_or_init(|| {
                    parse_query(
                        self.query,
                        fields::name_filter(candidate.selectors(component.name)),
                    )
                });
                let suffix = match parameters.get(name) {
                    Some(Some(suffix)) => suffix,
                    Some(None) => {
                        return Err(component.error("query parameter occurs more than once"));
                    }
                    None => return Err(component.error("query parameter is absent")),
                };
                base.write_query_value(suffix)
            }
            _ => self.append_field(base, component, candidate, index_headers),
        }
    }

    fn append_field(
        &self,
        base: &mut SignatureBase<'_>,
        component: &Component<'_>,
        candidate: &CandidateInput<'_>,
        index_headers: bool,
    ) -> Result<(), SignatureError> {
        if let Some(key) = component.selector {
            if component.name != "signature-agent" {
                return self.append_digest_member(base, component, key, candidate, index_headers);
            }
            if candidate.agent.is_legacy() {
                return Err(component.error("legacy signature-agent has no dictionary members"));
            }
            let item = candidate
                .agent
                .covered_member(key, candidate.label)
                .ok_or_else(|| {
                    component.error("selected signature-agent member is absent or invalid")
                })?;
            return fields::write_item(base, item).map_err(|_| SignatureError::CoverageTooLarge);
        }

        let mut values = self.field_values(component.name, index_headers);
        let Some(first) = values.next() else {
            return Err(component.error("covered field is absent"));
        };
        if !first.is_ascii() || !values.clone().all(|value| value.is_ascii()) {
            return Err(component.error("plain covered field must contain only ASCII bytes"));
        }
        for (index, value) in std::iter::once(first).chain(values).enumerate() {
            if index != 0 {
                base.write(b", ")?;
            }
            for (spaces, chunk) in fields::clean_chunks(value) {
                base.extend(std::iter::repeat_n(b' ', spaces))?;
                base.write(chunk)?;
            }
        }
        Ok(())
    }

    fn append_digest_member(
        &self,
        base: &mut SignatureBase<'_>,
        component: &Component<'_>,
        key: &str,
        candidate: &CandidateInput<'_>,
        index_headers: bool,
    ) -> Result<(), SignatureError> {
        let index = DIGEST_DICTIONARIES
            .iter()
            .position(|&name| name == component.name)
            .expect("validated keyed digest field");
        let dictionary = self.digest_dictionaries[index].get_or_init(|| {
            let mut combined = None;
            for value in self.field_values(component.name, index_headers) {
                fields::join_field_line(&mut combined, value);
            }
            fields::parse_dictionary(
                combined.as_deref().unwrap_or_default(),
                sfv::Version::Rfc8941,
                || candidate.selectors(component.name),
            )
        });
        let entry = dictionary
            .as_ref()
            .map_err(|error| component.error(error.to_string()))?
            .get(key)
            .ok_or_else(|| component.error("selected dictionary member is absent"))?;
        let valid = match (component.name, entry) {
            ("content-digest" | "repr-digest", ListEntry::Item(item)) => {
                matches!(item.bare_item, BareItem::ByteSequence(_))
            }
            ("want-content-digest" | "want-repr-digest", ListEntry::Item(item)) => {
                matches!(item.bare_item.as_integer().map(i64::from), Some(0..=10))
            }
            _ => false,
        };
        if !valid {
            return Err(component.error("invalid digest or preference value"));
        }
        fields::write_entry(base, entry).map_err(|_| SignatureError::CoverageTooLarge)
    }

    fn field_values(
        &self,
        name: &str,
        index_headers: bool,
    ) -> impl Iterator<Item = &'a [u8]> + Clone {
        let headers = self.request.headers;
        let order = self.header_order.get().or_else(|| {
            index_headers.then(|| {
                self.header_order.get_or_init(|| {
                    let mut order: Vec<_> = (0..headers.len()).collect();
                    order.sort_unstable_by(|&left, &right| {
                        field_name_order(headers[left].0, headers[right].0).then(left.cmp(&right))
                    });
                    order
                })
            })
        });
        let (wire, sorted) = if let Some(order) = order {
            let start =
                order.partition_point(|&index| field_name_order(headers[index].0, name).is_lt());
            (&[][..], &order[start..])
        } else {
            (headers, &[][..])
        };
        wire.iter()
            .filter_map(move |&(field, value)| field.eq_ignore_ascii_case(name).then_some(value))
            .chain(
                sorted
                    .iter()
                    .map(move |&index| headers[index])
                    .take_while(move |&(field, _)| field.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_names_normalize_escapes_and_form_spaces() {
        let mut scratch = String::new();
        for (raw, expected) in [
            ("", ""),
            ("a%20b%2Bc", "a%20b%2Bc"),
            ("a+b%2bc", "a%20b%2Bc"),
            ("%71%2A%7E", "q*%7E"),
            ("caf%c3%a9", "caf%C3%A9"),
            ("%FF", "%EF%BF%BD"),
            ("x%2", "x%252"),
            ("x%GG", "x%25GG"),
        ] {
            let name = normalized_query_name(raw, &mut scratch).unwrap_or(raw);
            assert_eq!(name, expected, "{raw}");
        }
    }

    #[test]
    fn query_names_match_form_decoding_and_reencoding() {
        let mut scratch = String::new();
        let mut check = |raw: &str| {
            let (decoded, _) = form_urlencoded::parse(raw.as_bytes()).next().unwrap();
            let expected = form_urlencoded::byte_serialize(decoded.as_bytes())
                .collect::<String>()
                .replace('+', "%20");
            let actual = normalized_query_name(raw, &mut scratch).unwrap_or(raw);
            assert_eq!(actual, expected, "{raw}");
        };
        for byte in 0..=u8::MAX {
            check(&format!("a%{byte:02X}b"));
            check(&format!("+%2B%{byte:02x}%41~"));
            if byte.is_ascii_graphic() && !matches!(byte, b'&' | b'=' | b'#') {
                check(&format!("x{}y", char::from(byte)));
            }
        }
        for raw in ["%+1", "a+%2", "%41%GG", "%%20", "a+%c3%a9", "%7e%E2%82%41"] {
            check(raw);
        }
    }

    #[test]
    fn query_values_fit_the_exact_canonical_budget() {
        for (suffix, expected) in [("=%41", "A"), ("=+", "%20"), ("=", ""), ("", "")] {
            let mut bytes = Vec::new();
            let mut base = SignatureBase {
                bytes: &mut bytes,
                remaining: expected.len(),
            };
            base.write_query_value(suffix).unwrap();
            assert_eq!(base.bytes.as_slice(), expected.as_bytes());
            assert_eq!(base.remaining, 0);
        }
    }

    #[test]
    fn structured_field_serialization_is_canonical_and_bounded() {
        let dictionary: sfv::Dictionary = sfv::Parser::new(concat!(
            r#"compound=("a\"b\\c";flag;off=?0 token -42 1.20 @1700 :YQ==: "#,
            r#"%"r%c3%a9%22%25");outer=?1, empty=(), boolean=?0, bytes=:dGVzdA==:"#,
        ))
        .parse()
        .unwrap();

        for (_, entry) in dictionary {
            let write = |base: &mut SignatureBase<'_>| fields::write_entry(base, &entry);
            let mut serializer = sfv::ListSerializer::new();
            serializer.members(std::iter::once(&entry));
            let expected = serializer.finish().unwrap();
            let mut bytes = Vec::new();
            let mut base = SignatureBase {
                bytes: &mut bytes,
                remaining: expected.len(),
            };
            write(&mut base).unwrap();
            assert_eq!(base.bytes.as_slice(), expected.as_bytes());

            base.bytes.clear();
            let limit = expected.len() - 1;
            base.remaining = limit;
            assert!(write(&mut base).is_err());
            assert!(base.bytes.len() <= limit);
        }
    }
}
