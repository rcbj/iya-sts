// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The password of an attribute source: read from the place its row names,
//! and never a secret of the service's own.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::secrets::{Secrets, SourceSecret, SourceUnread};
use sts_core::settings::Settings;

struct Place(PathBuf);

impl Place {
    fn new(name: &str) -> Place {
        let dir = std::env::temp_dir()
            .join(format!("sts-source-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Place(dir)
    }

    fn file(&self, name: &str, content: &str) -> String {
        let at = self.0.join(name);
        std::fs::write(&at, content).unwrap();
        at.to_string_lossy().into_owned()
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn secrets(kek_file: &str) -> Secrets {
    let env = HashMap::from([
        ("STS_KEYS_KEK_PROVIDER".to_string(), "file".to_string()),
        ("STS_KEYS_KEK_FILE".to_string(), kek_file.to_string()),
    ]);
    Secrets::new(Arc::new(Settings::new(Json::Null, env.clone())), env)
}

async fn read(
    secrets: &Secrets,
    provider: &str,
    ref_: &str,
    field: &str,
) -> Result<Option<String>, SourceUnread> {
    secrets
        .read_source(&SourceSecret {
            realm: "acme",
            id: "hr",
            provider,
            ref_,
            field,
        })
        .await
}

#[tokio::test]
async fn a_password_is_read_from_the_place_the_source_names() {
    let place = Place::new("own");
    let kek = place.file("kek", "a-key");
    let own = place.file("hr", "  hunter2\n");
    let json = place.file("hr.json", r#"{"db":"from a field"}"#);
    let empty = place.file("empty", " \n");
    let s = secrets(&kek);
    assert_eq!(read(&s, "none", "", "").await, Ok(None));
    assert_eq!(read(&s, "", &own, "").await, Ok(None));
    assert_eq!(read(&s, "file", &own, "").await, Ok(Some("hunter2".into())));
    assert_eq!(
        read(&s, "file", &json, "db").await,
        Ok(Some("from a field".into()))
    );
    let none = read(&s, "file", &empty, "").await.unwrap_err();
    assert_eq!(none.code, codes::STS_ATTR_0007);
    let gone = read(&s, "file", &format!("{own}x"), "").await.unwrap_err();
    assert_eq!(gone.code, codes::STS_ATTR_0006);
    assert_eq!(gone.cause, Some(codes::STS_KEYS_0047));
    let odd = read(&s, "aws-kms", "k", "").await.unwrap_err();
    assert_eq!(odd.code, codes::STS_ATTR_0006);
    // The ledger names the source, and holds no value.
    let ledger = s.ledger();
    assert!(ledger.get("attribute-source:acme:hr").is_some());
    assert!(!ledger.to_string().contains("hunter2"));
}

#[tokio::test]
async fn a_secret_of_the_service_is_no_sources_password() {
    let place = Place::new("kek");
    let whole = place.file("kek", "the-key");
    let link = place.0.join("link");
    std::os::unix::fs::symlink(&whole, &link).unwrap();
    let link = link.to_string_lossy().into_owned();
    let s = secrets(&whole);
    // Borrowed, named outright, by another name, and with a field where
    // what is there is no object.
    for (at, field) in [
        ("", ""),
        (&*whole, ""),
        (&*link, ""),
        ("", "db"),
        (&*whole, "db"),
    ] {
        let why = read(&s, "file", at, field).await.unwrap_err();
        assert_eq!(why.code, codes::STS_ATTR_0006, "{at} {field}");
        assert_eq!(why.cause, Some(codes::STS_KEYS_0049), "{at} {field}");
    }
    // A field beside the key is what the one document is for.
    let both = place.file("both", r#"{"kek":"the-key","db":"pw"}"#);
    let s = secrets(&both);
    assert_eq!(read(&s, "file", "", "db").await, Ok(Some("pw".into())));
    assert_eq!(read(&s, "file", &both, "db").await, Ok(Some("pw".into())));
}
