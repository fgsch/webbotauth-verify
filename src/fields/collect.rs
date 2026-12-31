// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT

use sfv::{
    BareItemFromInput, Dictionary, InnerList, Item, KeyRef, ListEntry, Parameters, Parser,
    visitor::{
        BareItemVisitor, DictionaryVisitor, EntryVisitor, InnerListVisitor, ItemVisitor,
        ParameterVisitor,
    },
};

use crate::key::SignatureAlgorithm;

#[inline(never)]
pub(super) fn selected_dictionary(
    parser: Parser<'_>,
    retain: impl Fn(&str) -> bool,
) -> Result<Dictionary, sfv::Error> {
    parser.parse_dictionary_with_visitor(SelectedDictionary {
        retain,
        dictionary: Dictionary::new(),
    })
}

struct SelectedDictionary<F> {
    retain: F,
    dictionary: Dictionary,
}

impl<'de, F: Fn(&str) -> bool> DictionaryVisitor<'de> for SelectedDictionary<F> {
    type Out = Dictionary;

    fn entry(&mut self, key: &'de KeyRef) -> impl EntryVisitor<'de> {
        (self.retain)(key.as_str()).then_some(SelectedEntry {
            key,
            dictionary: &mut self.dictionary,
        })
    }

    fn finish(self) -> Self::Out {
        self.dictionary
    }
}

struct SelectedEntry<'a, 'de> {
    key: &'de KeyRef,
    dictionary: &'a mut Dictionary,
}

impl SelectedEntry<'_, '_> {
    fn insert(self, entry: impl Into<ListEntry>) {
        self.dictionary.insert(self.key.to_owned(), entry.into());
    }
}

impl<'de> EntryVisitor<'de> for SelectedEntry<'_, 'de> {
    fn item(self) -> impl ItemVisitor<'de> {
        item(|item| self.insert(item))
    }

    fn inner_list(self) -> impl InnerListVisitor<'de> {
        // An invalid last occurrence must still replace an earlier Item.
        self.insert(InnerList::default());
        sfv::visitor::Ignored
    }
}

pub(super) fn signature_input<'de>(
    store: impl FnOnce(Option<InnerList>),
) -> impl InnerListVisitor<'de> {
    CollectSignatureInput {
        items: Vec::new(),
        store,
    }
}

struct CollectSignatureInput<F> {
    items: Vec<Item>,
    store: F,
}

impl<'de, F: FnOnce(Option<InnerList>)> InnerListVisitor<'de> for CollectSignatureInput<F> {
    fn item(&mut self) -> impl ItemVisitor<'de> {
        // Keep the first non-String for its component error. sfv still validates
        // the rest of the list and visits the signature parameters in finish.
        if let Some(last) = self.items.last() {
            last.bare_item.as_string()?;
        }
        Some(item(|item| self.items.push(item)))
    }

    fn finish(self) -> impl ParameterVisitor<'de> {
        SignatureParameters {
            input: self,
            pending: Default::default(),
            len: 0,
            params: Parameters::new(),
            matching_tag: false,
            unsupported_alg: false,
        }
    }
}

struct SignatureParameters<'de, F> {
    input: CollectSignatureInput<F>,
    // Six slots cover the standard RFC 9421 parameters and bound the
    // number of pending values even when keys repeat.
    pending: [Option<(&'de KeyRef, BareItemFromInput<'de>)>; 6],
    len: usize,
    params: Parameters,
    matching_tag: bool,
    unsupported_alg: bool,
}

impl<F> SignatureParameters<'_, F> {
    fn flush(&mut self, additional: usize) {
        if self.params.is_empty() {
            self.params.reserve_exact(self.len + additional);
        }
        for slot in &mut self.pending[..self.len] {
            let (key, value) = slot.take().unwrap();
            self.params.insert(key.to_owned(), value.into_bare_item());
        }
        self.len = 0;
    }
}

impl<'de, F: FnOnce(Option<InnerList>)> ParameterVisitor<'de> for SignatureParameters<'de, F> {
    type Out = ();

    fn parameter(&mut self, key: &'de KeyRef) -> impl BareItemVisitor<'de> {
        move |value: BareItemFromInput<'de>| {
            // The last occurrence wins, even when it changes the value's type.
            match key.as_str() {
                "tag" => {
                    self.matching_tag = value
                        .as_string()
                        .is_some_and(|s| s.as_str() == "web-bot-auth");
                }
                "alg" => {
                    // Absent or non-String algorithms still go through candidate validation.
                    self.unsupported_alg = value.as_string().is_some_and(|s| {
                        SignatureAlgorithm::from_http_identifier(s.as_str()).is_none()
                    });
                }
                _ => {}
            }
            if self.len == self.pending.len() {
                self.flush(1);
            }
            self.pending[self.len] = Some((key, value));
            self.len += 1;
        }
    }

    fn finish(mut self) {
        if self.matching_tag && !self.unsupported_alg {
            self.flush(0);
            (self.input.store)(Some(InnerList::with_params(self.input.items, self.params)));
        } else {
            (self.input.store)(None);
        }
    }
}

pub(super) fn item<'de>(store: impl FnOnce(Item)) -> impl ItemVisitor<'de> {
    move |value: BareItemFromInput<'de>| {
        CollectParameters::new(move |params| {
            store(Item::with_params(value.into_bare_item(), params));
        })
    }
}

struct CollectParameters<F> {
    params: Parameters,
    store: F,
}

impl<F> CollectParameters<F> {
    fn new(store: F) -> Self {
        Self {
            params: Parameters::new(),
            store,
        }
    }
}

impl<'de, F: FnOnce(Parameters)> ParameterVisitor<'de> for CollectParameters<F> {
    type Out = ();

    fn parameter(&mut self, key: &'de KeyRef) -> impl BareItemVisitor<'de> {
        let params = &mut self.params;
        move |value: BareItemFromInput<'de>| {
            params.insert(key.to_owned(), value.into_bare_item());
        }
    }

    fn finish(self) {
        (self.store)(self.params);
    }
}
