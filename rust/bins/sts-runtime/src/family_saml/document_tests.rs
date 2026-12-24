// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A metadata document given on an application's page: it is written by the
//! act that was asked, in that act's register, or not at all. Answered as
//! consumed in another register it would be nowhere.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::settings::Settings;
use sts_core::unit::Ended;
use sts_registers::applications::record::values_of;

use super::SamlFamily;
use crate::stack::Stack;

const SP: &str = "sp-doc";

fn document(name: &str) -> String {
    format!(
        "<md:EntityDescriptor \
         xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" \
         entityID=\"{name}\"><md:SPSSODescriptor \
         protocolSupportEnumeration=\"\
         urn:oasis:names:tc:SAML:1.1:protocol\">\
         <md:AssertionConsumerService index=\"2\" \
         Binding=\"urn:oasis:names:tc:SAML:1.0:profiles:artifact-01\" \
         Location=\"https://sp.example/artifact\"/>\
         </md:SPSSODescriptor></md:EntityDescriptor>"
    )
}

// In the turn every request of `/admin-api` is answered in: without it the
// back links' repair, which runs beside, refills the directory in the middle
// of the act.
async fn act(stack: &Stack, body: Json) -> bool {
    let _turn = stack.admin.serial.lock().await;
    let ports = &stack.admin.services.setup_ports;
    stack.admin.dir.reload();
    let done = ports.applications().unwrap().applications_action(
        &body,
        Some(vec!["saml11".to_string()]),
        "ann",
        ports.application_ports().as_ref(),
    );
    assert!(stack.admin.dir.write_back_unmoved());
    done.is_ok()
}

// The entry as the store has it, whichever register is asked.
fn endpoints(stack: &Stack) -> Vec<String> {
    stack.admin.dir.reload();
    let apps = stack.admin.services.setup_ports.applications().unwrap();
    values_of(apps.load(SP).record.fields.get("samlAcsEndpoint"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_document_is_written_by_the_act_it_was_given_to() {
    for atomic in [false, true] {
        let settings = json!({
            "persistence": { "mode": "memory", "atomicUnits": atomic },
        });
        let settings = Arc::new(Settings::new(
            settings,
            crate::test_environment::dials_nobody(),
        ));
        let stack = Stack::build(settings).unwrap();
        stack.start().await.unwrap();
        let held = ["2 - urn:oasis:names:tc:SAML:1.0:profiles:artifact-01 \
                     https://sp.example/artifact"];
        let create = |document: &str| {
            json!({
                "action": "create", "identifier": SP, "name": SP,
                "fields": { "samlSpMetadata": document },
            })
        };
        // Refused whole: a document for somebody else makes nothing.
        assert!(!act(&stack, create(&document("another"))).await);
        assert!(endpoints(&stack).is_empty());
        // Given as the application is made.
        assert!(act(&stack, create(&document(SP))).await);
        assert_eq!(endpoints(&stack), held);
        // Written over it later.
        let set = |value: &str| {
            json!({
                "action": "set", "application": SP,
                "attribute": "samlSpMetadata", "value": value,
            })
        };
        assert!(!act(&stack, set("<not-metadata/>")).await);
        assert_eq!(endpoints(&stack), held);
        let moved = document(SP).replace("/artifact\"", "/moved\"");
        assert!(act(&stack, set(&moved)).await);
        assert!(endpoints(&stack)[0].ends_with("https://sp.example/moved"));
        stack.stop().await;
    }
}

/// A held sign-in is answered once; one whose answer was not committed gave
/// nobody anything, and is answered when the browser comes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_sign_in_is_answered_again_only_after_a_rollback() {
    let settings = json!({ "persistence": {
        "mode": "memory", "atomicUnits": true } });
    let own = crate::test_environment::dials_nobody();
    let settings = Settings::new(settings, own);
    let stack = Stack::build(Arc::new(settings)).unwrap();
    stack.start().await.unwrap();
    let row = json!({ "id": "held-1", "expires": i64::MAX / 4 });
    let answers = async |kept: bool| {
        let first = async {
            let saml = &stack.families.the::<SamlFamily>().0;
            tokio::task::block_in_place(|| {
                saml.answers_held("saml2.held", &row).is_ok()
            })
        };
        match stack.units.run("a test's", first, |_| kept).await {
            Ended::Committed(is) | Ended::RolledBack(is) => is,
            Ended::Refused(_, why) => panic!("{why}"),
        }
    };
    assert!(answers(false).await);
    assert!(answers(true).await);
    assert!(!answers(true).await);
    stack.stop().await;
}
