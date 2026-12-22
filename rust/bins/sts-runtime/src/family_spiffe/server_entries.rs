// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `spire.api.server.entry.v1.Entry`: registration entries
//! (`spiffe_api.ts`'s `buildEntryHandlers()`).

use std::collections::HashSet;

use sts_core::errors::codes;
use sts_spiffe::proto::spire::api::server::entry::v1 as wire;
use sts_spiffe::proto::spire::api::types;
use sts_spiffe::registry::Registration;
use tonic::{Code, Request, Streaming};

use super::caller::Caller;
use super::calls::{Answers, Fault};
use super::server_api::{Answer, ServerApi};
use super::wire::{
    change_entry, count, entry_from_proto, entry_to_proto, ok_status, page,
    seconds_of, EntryFilter,
};
use super::Spiffe;

macro_rules! filter_of {
    ($filter:expr) => {
        $filter.map(|f| EntryFilter {
            by_spiffe_id: f.by_spiffe_id,
            by_parent_id: f.by_parent_id,
            by_selectors: f.by_selectors,
            by_federates_with: f.by_federates_with,
            by_hint: f.by_hint,
            by_downstream: f.by_downstream,
        })
    };
}

impl Spiffe {
    fn entries_kept(
        &self,
        filter: Option<EntryFilter>,
    ) -> Result<Vec<Registration>, String> {
        let mut rows = self.registry().all_entries()?;
        filter.unwrap_or_default().keep(&mut rows);
        Ok(rows)
    }

    /// `authorizedEntriesOf(call)`: what the agent on the connection may be
    /// told of; nothing for anybody else.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn entries_of(
        &self,
        caller: &Caller,
    ) -> Result<Vec<Registration>, String> {
        let agent = if caller.authenticated {
            caller.spiffe_id.as_str()
        } else {
            ""
        };
        let (domain, _) = self.domain()?;
        self.registry().entries_authorized_for(agent, &domain)
    }
}

/// STS-SPIFFE-0046.
#[tracing::instrument(level = "debug")]
pub(super) fn no_entry(id: &str) -> Fault {
    let id = if id.is_empty() { "(none given)" } else { id };
    Fault::new(
        Code::NotFound,
        codes::STS_SPIFFE_0046,
        format!("No registration entry has the id {id}."),
    )
}

#[tonic::async_trait]
impl wire::entry_server::Entry for ServerApi {
    type SyncAuthorizedEntriesStream =
        Answers<wire::SyncAuthorizedEntriesResponse>;

    async fn count_entries(
        &self,
        request: Request<wire::CountEntriesRequest>,
    ) -> Answer<wire::CountEntriesResponse> {
        self.ask("Entry.CountEntries", request, |me, _, ask| {
            let rows = me.entries_kept(filter_of!(ask.filter))?;
            Ok(wire::CountEntriesResponse {
                count: count(rows.len()),
            })
        })
        .await
    }

    async fn list_entries(
        &self,
        request: Request<wire::ListEntriesRequest>,
    ) -> Answer<wire::ListEntriesResponse> {
        self.ask("Entry.ListEntries", request, |me, _, ask| {
            let rows = me.entries_kept(filter_of!(ask.filter))?;
            let cap = me.number("spiffe.maxPageSize");
            let (rows, next_page_token) =
                page(rows, ask.page_size, &ask.page_token, cap);
            let mask = ask.output_mask.as_ref();
            Ok(wire::ListEntriesResponse {
                entries: rows
                    .iter()
                    .map(|entry| entry_to_proto(entry, mask))
                    .collect(),
                next_page_token,
            })
        })
        .await
    }

    async fn get_entry(
        &self,
        request: Request<wire::GetEntryRequest>,
    ) -> Answer<types::Entry> {
        self.ask("Entry.GetEntry", request, |me, _, ask| {
            let entry = me.registry().entry(&ask.id)?;
            let entry = entry.ok_or_else(|| no_entry(&ask.id))?;
            Ok(entry_to_proto(&entry, ask.output_mask.as_ref()))
        })
        .await
    }

    async fn batch_create_entry(
        &self,
        request: Request<wire::BatchCreateEntryRequest>,
    ) -> Answer<wire::BatchCreateEntryResponse> {
        use wire::batch_create_entry_response::Result as Row;
        self.tell("Entry.BatchCreateEntry", request, |me, _, ask| {
            let (domain, _) = me.domain()?;
            let mask = ask.output_mask.as_ref();
            let _one = me.directory.alone();
            let create = |message: &types::Entry| {
                let record = entry_from_proto(message, &domain);
                let made =
                    me.registry().create_entry(&record, "grpc", &domain, "");
                match made {
                    Ok(entry) => Row {
                        status: ok_status(),
                        entry: Some(entry_to_proto(&entry, mask)),
                    },
                    Err(refused) => Row {
                        status: me.refused_item(
                            refused.code.unwrap_or(codes::STS_SPIFFE_0047),
                            Code::InvalidArgument,
                            refused.errors.join(" "),
                            &record.id,
                        ),
                        entry: None,
                    },
                }
            };
            Ok(wire::BatchCreateEntryResponse {
                results: ask.entries.iter().map(create).collect(),
            })
        })
        .await
    }

    async fn batch_update_entry(
        &self,
        request: Request<wire::BatchUpdateEntryRequest>,
    ) -> Answer<wire::BatchUpdateEntryResponse> {
        use wire::batch_update_entry_response::Result as Row;
        self.tell("Entry.BatchUpdateEntry", request, |me, _, ask| {
            let (domain, _) = me.domain()?;
            let _one = me.directory.alone();
            let update = |message: &types::Entry| {
                let refuse = |code, status, why: String, id: &str| Row {
                    status: me.refused_item(code, status, why, id),
                    entry: None,
                };
                let id = message.id.trim();
                if id.is_empty() {
                    return refuse(
                        codes::STS_SPIFFE_0048,
                        Code::InvalidArgument,
                        "An update names the entry by its id, and this one \
                         has none."
                            .into(),
                        "",
                    );
                }
                let submitted = entry_from_proto(message, &domain);
                let change = |held: &mut Registration| {
                    change_entry(held, &submitted, ask.input_mask.as_ref());
                };
                let mask = ask.output_mask.as_ref();
                match me.registry().update_entry(id, &change, &domain, "") {
                    Ok(entry) => Row {
                        status: ok_status(),
                        entry: Some(entry_to_proto(&entry, mask)),
                    },
                    Err(refused) => {
                        const GONE: &str = "No registration entry has the id";
                        let first = refused.errors.first();
                        let missing = first.is_some_and(|w| w.contains(GONE));
                        let why = refused.errors.join(" ");
                        if missing {
                            let code = codes::STS_SPIFFE_0046;
                            return refuse(code, Code::NotFound, why, id);
                        }
                        let code =
                            refused.code.unwrap_or(codes::STS_SPIFFE_0049);
                        refuse(code, Code::InvalidArgument, why, id)
                    }
                }
            };
            Ok(wire::BatchUpdateEntryResponse {
                results: ask.entries.iter().map(update).collect(),
            })
        })
        .await
    }

    async fn batch_delete_entry(
        &self,
        request: Request<wire::BatchDeleteEntryRequest>,
    ) -> Answer<wire::BatchDeleteEntryResponse> {
        use wire::batch_delete_entry_response::Result as Row;
        self.tell("Entry.BatchDeleteEntry", request, |me, _, ask| {
            let _one = me.directory.alone();
            let delete = |id: String| Row {
                status: match me.registry().delete_entry(&id, "") {
                    Ok(()) => ok_status(),
                    Err(refused) => me.refused_item(
                        codes::STS_SPIFFE_0046,
                        Code::NotFound,
                        refused.errors.join(" "),
                        &id,
                    ),
                },
                id,
            };
            Ok(wire::BatchDeleteEntryResponse {
                results: ask.ids.into_iter().map(delete).collect(),
            })
        })
        .await
    }

    async fn get_authorized_entries(
        &self,
        request: Request<wire::GetAuthorizedEntriesRequest>,
    ) -> Answer<wire::GetAuthorizedEntriesResponse> {
        self.ask("Entry.GetAuthorizedEntries", request, |me, who, ask| {
            let mask = ask.output_mask.as_ref();
            let rows = me.entries_of(who)?;
            Ok(wire::GetAuthorizedEntriesResponse {
                entries: rows
                    .iter()
                    .map(|entry| entry_to_proto(entry, mask))
                    .collect(),
            })
        })
        .await
    }

    async fn sync_authorized_entries(
        &self,
        request: Request<Streaming<wire::SyncAuthorizedEntriesRequest>>,
    ) -> Answer<Self::SyncAuthorizedEntriesStream> {
        self.method("Entry.SyncAuthorizedEntries")
            .bidi(request, |call, ask, _| async move {
                let caller = call.caller.clone();
                let work = move |me: &Spiffe| {
                    let held: HashSet<String> = ask.ids.into_iter().collect();
                    let mask = ask.output_mask.as_ref();
                    let rows = me.entries_of(&caller)?;
                    let revision = |entry: &Registration| wire::EntryRevision {
                        id: entry.id.clone(),
                        revision_number: entry.revision_number,
                        created_at: seconds_of(&entry.created_at),
                    };
                    Ok(Some(wire::SyncAuthorizedEntriesResponse {
                        entry_revisions: rows.iter().map(revision).collect(),
                        entries: rows
                            .iter()
                            .filter(|entry| !held.contains(&entry.id))
                            .map(|entry| entry_to_proto(entry, mask))
                            .collect(),
                        more: false,
                    }))
                };
                call.spiffe.book(work).await
            })
            .await
    }
}
