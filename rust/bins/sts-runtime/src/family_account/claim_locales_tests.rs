// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `applyCell()` and `parseStored()`, as `common/claim_locales.ts` has them.

use super::*;

fn cell<'a>(claim: &'a str, locale: &'a str, value: &'a str) -> Cell<'a> {
    Cell {
        claim,
        locale,
        value,
        remove: false,
        address: Vec::new(),
    }
}

#[test]
fn a_language_is_kept_under_its_canonical_tag_and_a_blank_takes_it_away() {
    let mut doc = Doc::new();
    apply_cell(&mut doc, &cell("name", "FR-ca", "Zoé")).unwrap();
    assert_eq!(json!(doc), json!({ "name": { "fr-CA": "Zoé" } }));
    apply_cell(&mut doc, &cell("name", "fr-CA", "")).unwrap();
    assert!(doc.is_empty());
}

#[test]
fn an_address_keeps_the_members_it_was_given() {
    let mut one = cell("address", "de", "");
    one.address = vec![("locality", "Köln".into()), ("region", "".into())];
    let mut doc = Doc::new();
    apply_cell(&mut doc, &one).unwrap();
    assert_eq!(
        json!(doc),
        json!({ "address": { "de": { "locality": "Köln" } } })
    );
}

#[test]
fn what_may_not_be_stored_changes_nothing() {
    let long = "x".repeat(MOST_VALUE + 1);
    let mut doc = Doc::new();
    for (claim, locale, value) in [
        ("email", "fr", "x"),
        ("name", "not a tag", "x"),
        ("name", "fr", long.as_str()),
        ("website", "fr", "ftp://x.example"),
        ("profile", "fr", "https://x example"),
    ] {
        let refused = apply_cell(&mut doc, &cell(claim, locale, value));
        assert!(refused.is_err(), "{claim} {locale}");
        assert!(doc.is_empty());
    }
}

#[test]
fn a_claim_holds_thirty_two_languages_and_no_more() {
    let mut doc = Doc::new();
    for n in 0..MOST_LOCALES {
        let tag = format!("en-x-{n}");
        apply_cell(&mut doc, &cell("nickname", &tag, "n")).unwrap();
    }
    let more = apply_cell(&mut doc, &cell("nickname", "fr", "n"));
    assert_eq!(more, Err(TOO_MANY));
    // One it already holds may still be changed.
    apply_cell(&mut doc, &cell("nickname", "en-x-0", "m")).unwrap();
}

#[test]
fn a_stored_document_is_read_without_what_does_not_belong() {
    let raw = json!({ "email": { "fr": "x" },
                      "name": { "fr": "Zoé", "": "y", "de": 3 },
                      "address": { "de": { "locality": "Köln", "x": 1 } } });
    assert_eq!(
        json!(parse_stored(&raw.to_string())),
        json!({ "name": { "fr": "Zoé" },
                "address": { "de": { "locality": "Köln" } } })
    );
    assert!(parse_stored("not json").is_empty());
    assert!(parse_stored("").is_empty());
}
