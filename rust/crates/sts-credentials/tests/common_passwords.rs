// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The crate's list of common passwords is Node's, byte for byte, and it
//! is matched in lower case (#3040).

#[test]
fn the_list_is_nodes() {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let node = std::fs::read(here.join("../../../common/common_passwords.txt"))
        .expect("common/common_passwords.txt");
    let ours = std::fs::read(here.join("tables/common_passwords.txt"))
        .expect("tables/common_passwords.txt");
    assert!(
        node == ours,
        "copy common/common_passwords.txt into tables/"
    );
}

#[test]
fn a_listed_password_is_known_in_any_case() {
    use sts_credentials::common_passwords::listed;
    assert!(listed("password") && listed("DRAGON"));
    assert!(!listed("") && !listed("Correct-Horse-Battery-7"));
}
