// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Which sign-in names are taken whole (#358).

use sts_directory::funnel::names_whole;

#[test]
fn a_relationships_name_is_whole_and_an_address_is_not() {
    assert!(names_whole("partner~ada@a.example"));
    // No '@' to cut at, an address, a principal, no relationship, and a '~'
    // that is part of a domain.
    for one in ["partner~ada", "ada@a.example", "", "~ada@a", "ada@a~b"] {
        assert!(!names_whole(one), "{one}");
    }
}
