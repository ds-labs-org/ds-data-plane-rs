//! The memory of calls: for each write, *started* before the tool is called, then its result.
//!
//! One `redb` file per data plane (ADR 0016). A commit is on the disk when it returns, and one
//! write transaction runs at a time: "look, then mark" can't be done by two calls at once.
//!
//! What a call holds is encrypted. In the clear: the caller, the operation, the key and the date.
//! The queues of events and the notes of the connector are in the same file: see [`queue`] and
//! [`notes`].

pub(crate) mod notes;
pub(crate) mod queue;

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use chacha20poly1305::aead::{Aead, Generate, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::{DateTime, TimeDelta, Utc};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use notes::NOTES;
use queue::{EVENT_IDS, EVENTS, POSITIONS};

/// How long a call is remembered, unless [`Memory::with_retention`] says otherwise.
pub const RETENTION: Duration = Duration::from_secs(30 * 24 * 3600);

/// The version of what is written in the tables.
const FORMAT: u64 = 1;
/// Calls forgotten in one transaction, so that no write waits long.
const BATCH: usize = 500;

/// Address of a call → its [`Record`], encrypted.
const CALLS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("calls");
/// Date, then address → nothing. Read in order to forget the oldest.
const BY_DATE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("calls-by-date");
const NUMBERS: TableDefinition<&str, &[u8]> = TableDefinition::new("numbers");

const N_FORMAT: &str = "format";
/// Every call first tried since then is in the memory.
const N_COMPLETE_SINCE: &str = "complete-since";
/// The highest number of a file of agreements, then the digest of its content.
const N_AGREEMENTS: &str = "agreements";
/// Present in a backup only.
const N_BACKUP: &str = "backup";
/// Encrypted, to recognise another key at the start.
const N_KEY_CHECK: &str = "key-check";

#[derive(Debug, thiserror::Error)]
pub enum MemoryError {
    /// Opening it as it is could make a write twice.
    #[error(
        "this memory comes from a backup: accept it first, so that the calls made since are \
         taken for unknown, not for new"
    )]
    Restored,
    #[error("the memory was written with another encryption key")]
    WrongKey,
    #[error("the memory has format {0}, which this version doesn't read")]
    Format(u64),
    #[error("the memory is damaged: {0}")]
    Damaged(String),
    #[error("{0} already exists")]
    Exists(String),
    #[error("the work was stopped: {0}")]
    Stopped(String),
    #[error(transparent)]
    Store(#[from] redb::Error),
}

macro_rules! store_errors {
    ($($error:ty),*) => {$(
        impl From<$error> for MemoryError {
            fn from(error: $error) -> Self {
                Self::Store(error.into())
            }
        }
    )*};
}
store_errors!(
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError
);

pub struct Memory {
    db: Database,
    cipher: XChaCha20Poly1305,
    retention: Duration,
    /// The calls running in this process. A *started* that isn't here is an unknown outcome.
    running: Mutex<HashSet<Vec<u8>>>,
}

/// A write, as the memory sees it.
pub(crate) struct Call {
    pub caller: String,
    pub operation: String,
    pub key: String,
    /// The digest of what makes it the same call.
    pub content: [u8; 32],
    pub first_tried: DateTime<Utc>,
    /// How long the tool recognises the key. Zero when it doesn't.
    pub safe_for: Duration,
}

pub(crate) enum Begin {
    /// Marked as *started*, on the disk: the tool can be called.
    Run(Running),
    Repeat(Value),
    InProgress,
    KeyReused,
    Unknown,
}

#[derive(Serialize, Deserialize)]
struct Record {
    content: [u8; 32],
    /// In milliseconds. The memory keeps the record from then on.
    date: i64,
    /// In milliseconds, as the caller said at the first try.
    first_tried: i64,
    /// Absent: *started*.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<Stored>,
}

/// Apart from `Option<Value>`, which would read a `null` output as no result.
#[derive(Serialize, Deserialize)]
struct Stored {
    output: Value,
}

impl Memory {
    /// Opens the memory, or makes a new one. `key` is kept apart from the file and its backups.
    pub fn open(path: impl AsRef<Path>, key: &[u8; 32]) -> Result<Self, MemoryError> {
        Self::open_at(path.as_ref(), key, Utc::now(), false)
    }

    /// Opens a memory put back from a backup. The calls made since the backup are lost, so it is
    /// complete from now on only.
    pub fn accept_restored(path: impl AsRef<Path>, key: &[u8; 32]) -> Result<Self, MemoryError> {
        Self::open_at(path.as_ref(), key, Utc::now(), true)
    }

    fn open_at(
        path: &Path,
        key: &[u8; 32],
        now: DateTime<Utc>,
        accept: bool,
    ) -> Result<Self, MemoryError> {
        let memory = Self {
            db: Database::create(path)?,
            cipher: XChaCha20Poly1305::new(key.into()),
            retention: RETENTION,
            running: Mutex::default(),
        };
        let write = memory.db.begin_write()?;
        {
            write.open_table(CALLS)?;
            write.open_table(BY_DATE)?;
            write.open_table(EVENTS)?;
            write.open_table(EVENT_IDS)?;
            write.open_table(POSITIONS)?;
            write.open_table(NOTES)?;
            let mut numbers = write.open_table(NUMBERS)?;
            let format = number(&numbers, N_FORMAT)?;
            match format {
                None => {
                    numbers.insert(N_FORMAT, bytes(FORMAT as i64).as_slice())?;
                    numbers.insert(N_COMPLETE_SINCE, bytes(now.timestamp_millis()).as_slice())?;
                    let check = memory.seal(N_KEY_CHECK.as_bytes(), b"")?;
                    numbers.insert(N_KEY_CHECK, check.as_slice())?;
                }
                Some(format) if format != FORMAT as i64 => {
                    return Err(MemoryError::Format(format as u64));
                }
                Some(_) => {
                    let check = numbers.get(N_KEY_CHECK)?.map(|v| v.value().to_vec());
                    let check = check.ok_or_else(|| damaged("no key check"))?;
                    memory
                        .unseal(N_KEY_CHECK.as_bytes(), &check)
                        .map_err(|_| MemoryError::WrongKey)?;
                    if numbers.get(N_BACKUP)?.is_some() {
                        if !accept {
                            return Err(MemoryError::Restored);
                        }
                        numbers.remove(N_BACKUP)?;
                    }
                    if accept {
                        numbers
                            .insert(N_COMPLETE_SINCE, bytes(now.timestamp_millis()).as_slice())?;
                    }
                }
            }
        }
        write.commit()?;
        Ok(memory)
    }

    pub fn with_retention(mut self, retention: Duration) -> Self {
        self.retention = retention;
        self
    }

    /// Copies the memory in a new file, from one state of it, while calls go on. The copy is
    /// marked: only [`Self::accept_restored`] opens it.
    pub fn backup(&self, to: impl AsRef<Path>) -> Result<(), MemoryError> {
        let to = to.as_ref();
        if to.exists() {
            return Err(MemoryError::Exists(to.display().to_string()));
        }
        let read = self.db.begin_read()?;
        let copy = Database::create(to)?;
        let write = copy.begin_write()?;
        {
            for table in [CALLS, BY_DATE, EVENTS, EVENT_IDS, POSITIONS, NOTES] {
                let mut copied = write.open_table(table)?;
                for entry in read.open_table(table)?.iter()? {
                    let (key, value) = entry?;
                    copied.insert(key.value(), value.value())?;
                }
            }
            let mut copied = write.open_table(NUMBERS)?;
            for entry in read.open_table(NUMBERS)?.iter()? {
                let (key, value) = entry?;
                copied.insert(key.value(), value.value())?;
            }
            copied.insert(N_BACKUP, [].as_slice())?;
        }
        write.commit()?;
        Ok(())
    }

    /// Accepts a file of agreements by its number, and remembers it: `false` for a lower number than
    /// the highest accepted, or for the same one with another content. An older file would reopen
    /// an access that was withdrawn.
    pub fn accept_agreements(&self, number: u64, content: &[u8; 32]) -> Result<bool, MemoryError> {
        let write = self.db.begin_write()?;
        {
            let mut numbers = write.open_table(NUMBERS)?;
            let last = last_agreements(&numbers)?;
            let accepted = match last {
                None => true,
                Some((last, None)) => number >= last,
                Some((last, Some(known))) => number > last || (number == last && known == *content),
            };
            if !accepted {
                return Ok(false);
            }
            let value = [number.to_be_bytes().as_slice(), content].concat();
            numbers.insert(N_AGREEMENTS, value.as_slice())?;
        }
        write.commit()?;
        Ok(true)
    }

    /// After a restore: no file of agreements lower than `number` is accepted. It is the number of
    /// the last one that the pipeline signed, which the backup may not know.
    pub fn agreements_at_least(&self, number: u64) -> Result<(), MemoryError> {
        let write = self.db.begin_write()?;
        {
            let mut numbers = write.open_table(NUMBERS)?;
            if last_agreements(&numbers)?.is_some_and(|(last, _)| last >= number) {
                return Ok(());
            }
            numbers.insert(N_AGREEMENTS, number.to_be_bytes().as_slice())?;
        }
        write.commit()?;
        Ok(())
    }

    /// Looks for the call and, if the tool may be called, marks it as *started*.
    pub(crate) fn begin(
        self: Arc<Self>,
        call: Call,
        now: DateTime<Utc>,
    ) -> Result<Begin, MemoryError> {
        let address = address(&[&call.caller, &call.operation, &call.key]);
        let now = now.timestamp_millis();
        let write = self.db.begin_write()?;
        let record = {
            let calls = write.open_table(CALLS)?;
            let sealed = calls.get(address.as_slice())?;
            sealed
                .map(|sealed| self.record(&address, sealed.value()))
                .transpose()?
        };
        if record.as_ref().is_some_and(|r| r.content != call.content) {
            return Ok(Begin::KeyReused);
        }
        // Also when the record is just gone, after a `not_done`.
        if self.running().contains(&address) {
            return Ok(Begin::InProgress);
        }
        let claimed = call.first_tried.timestamp_millis();
        let (record, earlier_unknown) = match record {
            Some(Record {
                result: Some(stored),
                ..
            }) => return Ok(Begin::Repeat(stored.output)),
            Some(started) => (started, true),
            None => {
                let numbers = write.open_table(NUMBERS)?;
                let complete_since = number(&numbers, N_COMPLETE_SINCE)?
                    .ok_or_else(|| damaged("no date since when it is complete"))?;
                let new = Record {
                    content: call.content,
                    // Never before `first_tried`: a call that the memory should have is never
                    // forgotten, even with the clock of the caller ahead.
                    date: now.max(claimed),
                    first_tried: claimed,
                    result: None,
                };
                (new, claimed < complete_since)
            }
        };
        if earlier_unknown {
            let first_tried = record.first_tried.min(claimed).min(now);
            let safe_for = i64::try_from(call.safe_for.as_millis()).unwrap_or(i64::MAX);
            if now >= first_tried.saturating_add(safe_for) {
                return Ok(Begin::Unknown);
            }
        }
        self.running().insert(address.clone());
        // From here on, dropping it frees the key.
        let running = Running {
            memory: self.clone(),
            address,
            record,
            earlier_unknown,
        };
        running.write_record(&write)?;
        write.commit()?;
        Ok(Begin::Run(running))
    }

    /// Forgets the calls older than the retention, and says how many.
    pub(crate) fn clean(&self, now: DateTime<Utc>) -> Result<usize, MemoryError> {
        let retention = TimeDelta::from_std(self.retention).unwrap_or(TimeDelta::MAX);
        let Some(limit) = now.checked_sub_signed(retention) else {
            return Ok(0);
        };
        let limit = limit.timestamp_millis();
        let mut forgotten = 0;
        loop {
            let write = self.db.begin_write()?;
            let count = {
                // First, or with the first calls forgotten: never after them.
                let mut numbers = write.open_table(NUMBERS)?;
                if number(&numbers, N_COMPLETE_SINCE)?.is_none_or(|since| since < limit) {
                    numbers.insert(N_COMPLETE_SINCE, bytes(limit).as_slice())?;
                }
                let mut by_date = write.open_table(BY_DATE)?;
                let mut calls = write.open_table(CALLS)?;
                let old = by_date
                    .range(..bytes(limit).as_slice())?
                    .take(BATCH)
                    .map(|entry| Ok(entry?.0.value().to_vec()))
                    .collect::<Result<Vec<_>, MemoryError>>()?;
                for dated in &old {
                    by_date.remove(dated.as_slice())?;
                    calls.remove(&dated[8..])?;
                }
                old.len()
            };
            write.commit()?;
            forgotten += count;
            if count < BATCH {
                return Ok(forgotten);
            }
        }
    }

    fn running(&self) -> MutexGuard<'_, HashSet<Vec<u8>>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record(&self, address: &[u8], sealed: &[u8]) -> Result<Record, MemoryError> {
        let plain = self.unseal(address, sealed)?;
        serde_json::from_slice(&plain).map_err(|e| damaged(&e.to_string()))
    }

    /// Bound to `address`: a record moved to another place in the file isn't read.
    fn seal(&self, address: &[u8], plain: &[u8]) -> Result<Vec<u8>, MemoryError> {
        let nonce = XNonce::generate();
        let payload = Payload {
            msg: plain,
            aad: address,
        };
        let sealed = self
            .cipher
            .encrypt(&nonce, payload)
            .map_err(|_| damaged("a record can't be encrypted"))?;
        Ok([nonce.as_slice(), &sealed].concat())
    }

    fn unseal(&self, address: &[u8], sealed: &[u8]) -> Result<Vec<u8>, MemoryError> {
        let (nonce, sealed) = sealed
            .split_first_chunk::<24>()
            .ok_or_else(|| damaged("a record is cut"))?;
        let payload = Payload {
            msg: sealed,
            aad: address,
        };
        self.cipher
            .decrypt(&XNonce::from(*nonce), payload)
            .map_err(|_| damaged("a record can't be decrypted"))
    }
}

/// A call marked as *started*. Dropped without an answer, the call stays *started*: its outcome is
/// unknown.
pub(crate) struct Running {
    memory: Arc<Memory>,
    address: Vec<u8>,
    record: Record,
    earlier_unknown: bool,
}

impl Running {
    pub fn done(mut self, output: Value) -> Result<(), MemoryError> {
        self.record.result = Some(Stored { output });
        let write = self.memory.db.begin_write()?;
        self.write_record(&write)?;
        write.commit()?;
        Ok(())
    }

    /// Nothing was done in this try: forgets the key, unless an earlier try may have acted.
    pub fn not_done(self) -> Result<(), MemoryError> {
        if self.earlier_unknown {
            return Ok(());
        }
        let write = self.memory.db.begin_write()?;
        write.open_table(CALLS)?.remove(self.address.as_slice())?;
        write.open_table(BY_DATE)?.remove(self.dated().as_slice())?;
        write.commit()?;
        Ok(())
    }

    fn write_record(&self, write: &redb::WriteTransaction) -> Result<(), MemoryError> {
        let plain = serde_json::to_vec(&self.record).map_err(|e| damaged(&e.to_string()))?;
        let sealed = self.memory.seal(&self.address, &plain)?;
        write
            .open_table(CALLS)?
            .insert(self.address.as_slice(), sealed.as_slice())?;
        write
            .open_table(BY_DATE)?
            .insert(self.dated().as_slice(), [].as_slice())?;
        Ok(())
    }

    fn dated(&self) -> Vec<u8> {
        [bytes(self.record.date).as_slice(), &self.address].concat()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.memory.running().remove(&self.address);
    }
}

/// redb blocks its thread.
pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, MemoryError> + Send + 'static,
) -> Result<T, MemoryError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|e| Err(MemoryError::Stopped(e.to_string())))
}

/// Each part with its length, so that no two calls share an address.
fn address(parts: &[&str]) -> Vec<u8> {
    let mut address = Vec::new();
    for part in parts {
        address.extend((part.len() as u32).to_be_bytes());
        address.extend(part.as_bytes());
    }
    address
}

/// In the order of the numbers, for those after 1970.
fn bytes(number: i64) -> [u8; 8] {
    number.max(0).to_be_bytes()
}

fn number(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    name: &str,
) -> Result<Option<i64>, MemoryError> {
    table
        .get(name)?
        .map(|v| {
            let bytes = v.value().try_into().map_err(|_| damaged(name))?;
            Ok(i64::from_be_bytes(bytes))
        })
        .transpose()
}

/// The number of the last file of agreements, and its digest if a file was accepted.
type LastAgreements = (u64, Option<[u8; 32]>);

fn last_agreements(
    numbers: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<Option<LastAgreements>, MemoryError> {
    let Some(value) = numbers.get(N_AGREEMENTS)? else {
        return Ok(None);
    };
    let (number, content) = value
        .value()
        .split_first_chunk::<8>()
        .ok_or_else(|| damaged(N_AGREEMENTS))?;
    Ok(Some((u64::from_be_bytes(*number), content.try_into().ok())))
}

fn damaged(what: &str) -> MemoryError {
    MemoryError::Damaged(what.into())
}

#[cfg(test)]
mod tests;
