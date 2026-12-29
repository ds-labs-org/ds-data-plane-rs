//! The events that wait for a consumer. A queue is one consumer on one asset, and keeps their order.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Memory, MemoryError, address, damaged};

/// Queue, then number → the event, encrypted. The numbers of a queue follow each other.
pub(super) const EVENTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("events");
/// Queue, then id of the event → nothing.
pub(super) const EVENT_IDS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("event-ids");
/// What is read in the tool → how far, encrypted.
pub(super) const POSITIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("positions");

/// One consumer on one asset.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Queue {
    pub caller: String,
    pub asset: String,
}

/// What a consumer receives, but for the time it has waited.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Event {
    pub id: String,
    pub asset: String,
    pub kind: String,
    pub version: u32,
    pub time: DateTime<Utc>,
    pub data: Value,
}

#[derive(Serialize, Deserialize)]
struct Waiting {
    event: Event,
    since: DateTime<Utc>,
}

/// The first event of a queue.
pub(crate) struct First {
    pub event: Event,
    pub since: DateTime<Utc>,
    number: u64,
}

impl Queue {
    fn prefix(&self) -> Vec<u8> {
        address(&[&self.caller, &self.asset])
    }

    /// Of a key: its last 8 bytes are the number.
    fn read(prefix: &[u8]) -> Option<Self> {
        let part = |bytes: &[u8]| -> Option<(String, usize)> {
            let (length, rest) = bytes.split_first_chunk::<4>()?;
            let length = u32::from_be_bytes(*length) as usize;
            let text = String::from_utf8(rest.get(..length)?.to_vec()).ok()?;
            Some((text, 4 + length))
        };
        let (caller, end) = part(prefix)?;
        let (asset, _) = part(&prefix[end..])?;
        Some(Self { caller, asset })
    }
}

fn numbered(prefix: &[u8], number: u64) -> Vec<u8> {
    [prefix, &number.to_be_bytes()].concat()
}

/// The numbers of the first and of the last event.
fn ends(
    events: &impl ReadableTable<&'static [u8], &'static [u8]>,
    prefix: &[u8],
) -> Result<Option<(u64, u64)>, MemoryError> {
    let (from, to) = (numbered(prefix, 0), numbered(prefix, u64::MAX));
    let mut range = events.range(from.as_slice()..=to.as_slice())?;
    let number = |key: &[u8]| {
        let number = key.last_chunk::<8>().ok_or_else(|| damaged("an event"));
        number.map(|n| u64::from_be_bytes(*n))
    };
    let Some(first) = range.next() else {
        return Ok(None);
    };
    let first = number(first?.0.value())?;
    let last = match range.next_back() {
        Some(last) => number(last?.0.value())?,
        None => first,
    };
    Ok(Some((first, last)))
}

impl Memory {
    /// Adds the events to their queues and remembers the position, all or nothing. An event that
    /// already waits isn't added twice. `Err` in the result: this queue already holds `limit` events.
    /// These ones may go over it, or a large batch would never pass.
    pub(crate) fn queue(
        &self,
        events: &[(Queue, Event)],
        source: &str,
        position: &str,
        limit: u64,
        now: DateTime<Utc>,
    ) -> Result<Result<(), Queue>, MemoryError> {
        let write = self.db.begin_write()?;
        {
            let mut table = write.open_table(EVENTS)?;
            let mut ids = write.open_table(EVENT_IDS)?;
            let queues: HashSet<&Queue> = events.iter().map(|(queue, _)| queue).collect();
            for queue in queues {
                let ends = ends(&table, &queue.prefix())?;
                if ends.is_some_and(|(first, last)| last - first + 1 >= limit) {
                    return Ok(Err(queue.clone()));
                }
            }
            for (queue, event) in events {
                let prefix = queue.prefix();
                let id = [prefix.as_slice(), event.id.as_bytes()].concat();
                if ids.get(id.as_slice())?.is_some() {
                    continue;
                }
                let number = ends(&table, &prefix)?.map_or(0, |(_, last)| last + 1);
                let key = numbered(&prefix, number);
                let waiting = Waiting {
                    event: event.clone(),
                    since: now,
                };
                let plain = serde_json::to_vec(&waiting).map_err(|e| damaged(&e.to_string()))?;
                table.insert(key.as_slice(), self.seal(&key, &plain)?.as_slice())?;
                ids.insert(id.as_slice(), [].as_slice())?;
            }
            let sealed = self.seal(source.as_bytes(), position.as_bytes())?;
            let mut positions = write.open_table(POSITIONS)?;
            positions.insert(source.as_bytes(), sealed.as_slice())?;
        }
        write.commit()?;
        Ok(Ok(()))
    }

    pub(crate) fn position(&self, source: &str) -> Result<Option<String>, MemoryError> {
        let read = self.db.begin_read()?;
        let positions = read.open_table(POSITIONS)?;
        let Some(sealed) = positions.get(source.as_bytes())? else {
            return Ok(None);
        };
        let plain = self.unseal(source.as_bytes(), sealed.value())?;
        let position = String::from_utf8(plain).map_err(|_| damaged("a position"))?;
        Ok(Some(position))
    }

    pub(crate) fn first(&self, queue: &Queue) -> Result<Option<First>, MemoryError> {
        let read = self.db.begin_read()?;
        self.first_in(&read.open_table(EVENTS)?, &queue.prefix())
    }

    fn first_in(
        &self,
        events: &impl ReadableTable<&'static [u8], &'static [u8]>,
        prefix: &[u8],
    ) -> Result<Option<First>, MemoryError> {
        let Some((number, _)) = ends(events, prefix)? else {
            return Ok(None);
        };
        let key = numbered(prefix, number);
        let sealed = events.get(key.as_slice())?;
        let sealed = sealed.ok_or_else(|| damaged("an event"))?;
        let waiting: Waiting = serde_json::from_slice(&self.unseal(&key, sealed.value())?)
            .map_err(|e| damaged(&e.to_string()))?;
        Ok(Some(First {
            event: waiting.event,
            since: waiting.since,
            number,
        }))
    }

    /// How many events wait there.
    pub(crate) fn waiting(&self, queue: &Queue) -> Result<u64, MemoryError> {
        let read = self.db.begin_read()?;
        let ends = ends(&read.open_table(EVENTS)?, &queue.prefix())?;
        Ok(ends.map_or(0, |(first, last)| last - first + 1))
    }

    /// The consumer has stored it.
    pub(crate) fn confirmed(&self, queue: &Queue, stored: &First) -> Result<(), MemoryError> {
        let prefix = queue.prefix();
        let write = self.db.begin_write()?;
        {
            let mut events = write.open_table(EVENTS)?;
            // Emptied meanwhile, the queue may hold another event under this number.
            let first = self.first_in(&events, &prefix)?;
            if first.is_none_or(|first| first.event.id != stored.event.id) {
                return Ok(());
            }
            events.remove(numbered(&prefix, stored.number).as_slice())?;
            let id = [prefix.as_slice(), stored.event.id.as_bytes()].concat();
            write.open_table(EVENT_IDS)?.remove(id.as_slice())?;
        }
        write.commit()?;
        Ok(())
    }

    /// Forgets the events of every other queue, and says how many of each. Forgets the positions in
    /// what isn't in `sources` too: whoever listens there later doesn't get what was said meanwhile.
    pub(crate) fn keep_queues(
        &self,
        kept: &HashSet<Queue>,
        sources: &HashSet<String>,
    ) -> Result<Vec<(Queue, u64)>, MemoryError> {
        let mut others = vec![];
        {
            let read = self.db.begin_read()?;
            let events = read.open_table(EVENTS)?;
            let mut from = vec![];
            while let Some(entry) = events.range(from.as_slice()..)?.next() {
                let key = entry?.0.value().to_vec();
                let prefix = &key[..key.len().saturating_sub(8)];
                let queue = Queue::read(prefix).ok_or_else(|| damaged("the key of an event"))?;
                // After its last possible event.
                from = [numbered(prefix, u64::MAX).as_slice(), &[0]].concat();
                if !kept.contains(&queue) {
                    others.push(queue);
                }
            }
        }
        let gone = |source: &[u8]| !sources.iter().any(|s| s.as_bytes() == source);
        let mut old = vec![];
        for entry in self.db.begin_read()?.open_table(POSITIONS)?.iter()? {
            let source = entry?.0;
            if gone(source.value()) {
                old.push(source.value().to_vec());
            }
        }
        if !old.is_empty() {
            let write = self.db.begin_write()?;
            for source in old {
                write.open_table(POSITIONS)?.remove(source.as_slice())?;
            }
            write.commit()?;
        }
        let mut forgotten = vec![];
        for queue in others {
            let prefix = queue.prefix();
            let write = self.db.begin_write()?;
            let count = {
                let mut events = write.open_table(EVENTS)?;
                let mut ids = write.open_table(EVENT_IDS)?;
                let ends = ends(&events, &prefix)?;
                let (from, to) = (numbered(&prefix, 0), numbered(&prefix, u64::MAX));
                events.retain_in(from.as_slice()..=to.as_slice(), |_, _| false)?;
                // The ids are hexadecimal: all of them are before `~`.
                let to = [prefix.as_slice(), b"~"].concat();
                ids.retain_in(prefix.as_slice()..to.as_slice(), |_, _| false)?;
                ends.map_or(0, |(first, last)| last - first + 1)
            };
            write.commit()?;
            forgotten.push((queue, count));
        }
        Ok(forgotten)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    fn queue(caller: &str, asset: &str) -> Queue {
        let (caller, asset) = (caller.into(), asset.into());
        Queue { caller, asset }
    }

    fn event(id: &str) -> Event {
        Event {
            id: id.into(),
            asset: "support".into(),
            kind: "matrix.message".into(),
            version: 1,
            time: DateTime::UNIX_EPOCH,
            data: Value::from("a private text"),
        }
    }

    fn add(memory: &Memory, queue: &Queue, ids: &[&str], position: &str) -> Result<(), Queue> {
        let events: Vec<_> = ids.iter().map(|id| (queue.clone(), event(id))).collect();
        memory
            .queue(&events, "!room", position, 3, Utc::now())
            .unwrap()
    }

    fn ids(memory: &Memory, queue: &Queue) -> Vec<String> {
        let mut ids = vec![];
        while let Some(first) = memory.first(queue).unwrap() {
            memory.confirmed(queue, &first).unwrap();
            ids.push(first.event.id);
        }
        ids
    }

    #[test]
    fn a_queue_keeps_its_order_and_each_event_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m");
        // Written side by side, these two would be the same queue.
        let (a, b) = (queue("ab", "c"), queue("a", "bc"));
        {
            let memory = Memory::open(&path, &KEY).unwrap();
            assert_eq!(memory.position("!room").unwrap(), None);
            add(&memory, &a, &["2", "1"], "p1").unwrap();
            add(&memory, &a, &["1", "3"], "p2").unwrap();
            add(&memory, &b, &["9"], "p3").unwrap();
        }
        let file = std::fs::read(&path).unwrap();
        assert!(!file.windows(7).any(|w| w == b"private"));

        let memory = Memory::open(&path, &KEY).unwrap();
        assert_eq!(memory.waiting(&a).unwrap(), 3);
        assert_eq!(add(&memory, &a, &["4"], "p4"), Err(a.clone()));
        assert_eq!(memory.position("!room").unwrap().as_deref(), Some("p3"));

        let copy = dir.path().join("copy");
        memory.backup(&copy).unwrap();
        assert_eq!(ids(&memory, &a), ["2", "1", "3"]);
        assert_eq!(ids(&memory, &b), ["9"]);
        let restored = Memory::accept_restored(&copy, &KEY).unwrap();
        assert_eq!(restored.position("!room").unwrap().as_deref(), Some("p3"));
        assert_eq!(ids(&restored, &a), ["2", "1", "3"]);
    }

    #[test]
    fn the_events_of_a_consumer_that_is_gone_are_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let memory = Memory::open(dir.path().join("m"), &KEY).unwrap();
        let all = [queue("a", "x"), queue("b", "x"), queue("c", "x")];
        for queue in &all {
            add(&memory, queue, &["1", "2"], "p").unwrap();
        }
        let old = memory.first(&all[0]).unwrap().unwrap();
        let kept = HashSet::from([all[1].clone()]);
        let read = HashSet::from(["!room".to_owned()]);
        let forgotten = memory.keep_queues(&kept, &read).unwrap();
        assert!(memory.position("!room").unwrap().is_some());
        memory.keep_queues(&kept, &HashSet::new()).unwrap();
        assert_eq!(memory.position("!room").unwrap(), None);
        assert_eq!(forgotten, [(all[0].clone(), 2), (all[2].clone(), 2)]);
        assert_eq!(ids(&memory, &all[1]), ["1", "2"]);
        assert_eq!(ids(&memory, &all[2]), [""; 0]);
        // Its ids too: the same event can come back. A late confirmation doesn't take a new one.
        add(&memory, &all[0], &["2", "1"], "p").unwrap();
        memory.confirmed(&all[0], &old).unwrap();
        assert_eq!(ids(&memory, &all[0]), ["2", "1"]);
    }
}
