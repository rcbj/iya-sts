// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the active version of a dataset the Node service loaded says of
//! some keys, on both engines: the active version's rows alone, and a
//! dataset with none, which is no answer rather than an empty one.

#![allow(clippy::unwrap_used)] // a test file

use serde_json::json;

mod support;
use support::{Engine, Owner};

#[tokio::test]
async fn the_active_versions_rows_are_read_and_no_other() {
    for engine in [Engine::Postgres, Engine::Mariadb] {
        let Some(url) = engine.url() else {
            eprintln!("{engine:?}: UNCHECKED, no database was named");
            continue;
        };
        let _turn = support::TURN.lock().await;
        let driver = engine.driver(&url);
        driver.open().await.unwrap();
        let owner = Owner::new(engine, &url).await;
        let set = format!("test.risk-{}", sts_core::time::now_ms_f64());
        let keys = ["aa".to_string(), "bb".to_string()];
        let read = || async {
            driver.risk_models(&set, "aaguid", &keys).await.unwrap()
        };
        assert_eq!(read().await, None, "nothing was ever loaded");
        owner
            .run(&format!(
                "INSERT INTO sts_risk_datasets (dataset, kind, \
                 active_version, state, updated_at) \
                 VALUES ('{set}', 'fido', '', 'empty', 1)"
            ))
            .await;
        assert_eq!(read().await, None, "no version is active");
        owner
            .run(&format!(
                "UPDATE sts_risk_datasets SET active_version = '2' \
                 WHERE dataset = '{set}'"
            ))
            .await;
        owner
            .run(&format!(
                "INSERT INTO sts_risk_dataset_versions (dataset, version, \
                 format, provider, licence, source, sha256, byte_count, \
                 verification, published_at, next_update_at, fetched_at, \
                 state) VALUES ('{set}', '2', 'f', 'p', 'l', 's', 'h', 1, \
                 'v', 11, 22, 1, 'active')"
            ))
            .await;
        for (version, key, compromised) in
            [("1", "aa", true), ("2", "aa", false), ("2", "cc", true)]
        {
            owner
                .run(&format!(
                    "INSERT INTO sts_risk_fido_authenticators (dataset, \
                     version, key_kind, authenticator_key, latest_status, \
                     compromised, status_reports) VALUES ('{set}', \
                     '{version}', 'aaguid', '{key}', 'FIDO_CERTIFIED_L2', \
                     {compromised}, '[{{\"status\": \"one\"}}]')"
                ))
                .await;
        }
        let found = read().await.unwrap();
        let stood = (&*found.version, found.published_at, found.next_update_at);
        assert_eq!(stood, ("2", 11, 22), "{engine:?}");
        assert_eq!(found.rows.len(), 1, "{found:?}");
        let row = &found.rows[0];
        assert_eq!(
            (&row["key"], &row["compromised"]),
            (&json!("aa"), &json!(false))
        );
        assert_eq!(row["statusReports"][0]["status"], "one");
        assert_eq!(row["metadataStatement"], json!({}));
        // No key still says which version it is.
        let none = driver.risk_models(&set, "aaguid", &[]).await.unwrap();
        let none = none.unwrap();
        assert_eq!((&*none.version, none.rows.len()), ("2", 0));
        for table in ["datasets", "dataset_versions", "fido_authenticators"] {
            owner
                .run(&format!(
                    "DELETE FROM sts_risk_{table} WHERE dataset = '{set}'"
                ))
                .await;
        }
        driver.close().await.unwrap();
    }
}
