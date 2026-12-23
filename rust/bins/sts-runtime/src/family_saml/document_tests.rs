// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A metadata document given on an application's page: it is written by the
//! act that was asked, in that act's register, or not at all. Answered as
//! consumed in another register it would be nowhere.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::settings::Settings;
use sts_registers::applications::record::values_of;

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
