// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The turn at writing the registers' directory: one request of the
//! management API, or one act of a family, at a time
//! (`rust/UNITS_OF_WORK.md`). A request that has to wait for somebody
//! outside this process gives it up meanwhile
//! ([`sts_core::unit::waiting`]), so one slow receiver holds up nobody but
//! who asked it.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sts_core::cells::{Conflict, Kind, Place};
use sts_core::unit::{Later, Refusal, Turn};
use tokio::sync::OwnedMutexGuard;

use crate::admin_api::LiveDir;

/// The lock the turns are at.
pub type Serial = Arc<tokio::sync::Mutex<()>>;

/// Had, or given up at that change count of the live directory.
enum Has {
    It(#[allow(dead_code)] OwnedMutexGuard<()>), // held, never read
    GaveUp(u64),
}

/// A turn, let go of when it is dropped.
pub struct SerialTurn {
    dir: Arc<LiveDir>,
    serial: Serial,
    has: Mutex<Has>,
}

/// What a turn is at, for [`sts_core::unit::hold_turn`].
// A hot path (every act), so it carries no span.
pub fn at(serial: &Serial) -> usize {
    Arc::as_ptr(serial) as usize
}

impl SerialTurn {
    /// The turn `one` is, taken at `serial`, over the copy it is used on.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        dir: Arc<LiveDir>,
        serial: Serial,
        one: OwnedMutexGuard<()>,
    ) -> Arc<SerialTurn> {
        let has = Mutex::new(Has::It(one));
        Arc::new(SerialTurn { dir, serial, has })
    }

    fn has(&self) -> MutexGuard<'_, Has> {
        self.has.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A request that ended in the middle, its client gone, wrote into the copy
/// what nobody will take back: it goes before the next one's turn.
impl Drop for SerialTurn {
    fn drop(&mut self) {
        if matches!(*self.has(), Has::It(_)) {
            self.dir.drop_unwritten();
        }
    }
}

impl Turn for SerialTurn {
    fn settle(&self) {
        self.dir.write_back();
    }

    fn give_up(&self) {
        let mut has = self.has();
        if matches!(*has, Has::It(_)) {
            *has = Has::GaveUp(self.dir.changes());
        }
    }

    fn take_back(self: Arc<Self>) -> Later<Result<(), Refusal>> {
        Box::pin(async move {
            let gave_up = |has: &Has| match has {
                Has::It(_) => None,
                Has::GaveUp(at) => Some(*at),
            };
            if gave_up(&self.has()).is_none() {
                return Ok(());
            }
            let one = self.serial.clone().lock_owned().await;
            // Another part of the operation may have come back first.
            let Some(since) = gave_up(&self.has()) else {
                return Ok(());
            };
            *self.has() = Has::It(one);
            let overtaken = self.dir.overtaken(since);
            self.dir.reload();
            match overtaken {
                None => Ok(()),
                Some((realm, key)) => Err(Refusal::from(Conflict {
                    place: Place {
                        kind: Kind::Directory,
                        store: "directory".into(),
                        realm,
                    },
                    key,
                    within: false,
                })),
            }
        })
    }
}
