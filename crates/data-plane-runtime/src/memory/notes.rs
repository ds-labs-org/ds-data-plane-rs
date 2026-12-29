//! What a connector has to remember from one call or event to another, such as the questions that it
//! asked. In the memory of the calls, so in its backups too, and encrypted the same way.

use std::sync::Arc;

use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::{Memory, MemoryError, address, blocking, damaged};

/// Key → value, encrypted.
pub(super) const NOTES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("notes");

/// Notes stay until they are removed. **Their keys are in the clear.**
#[derive(Clone)]
pub struct Notes(Arc<Memory>);

impl Notes {
    /// `memory` is the one of the calls.
    pub fn new(memory: Arc<Memory>) -> Self {
        Self(memory)
    }

    /// Writes a note, in place of the one with this key. On the disk once it returns.
    pub async fn write(&self, key: &str, value: &impl Serialize) -> Result<(), MemoryError> {
        let plain = serde_json::to_vec(value).map_err(|e| damaged(&e.to_string()))?;
        let (memory, key) = (self.0.clone(), key.to_owned());
        blocking(move || {
            let sealed = memory.seal(&sealed_as(&key), &plain)?;
            let write = memory.db.begin_write()?;
            write
                .open_table(NOTES)?
                .insert(key.as_bytes(), sealed.as_slice())?;
            write.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn read<T>(&self, key: &str) -> Result<Option<T>, MemoryError>
    where
        T: DeserializeOwned + Send + 'static,
    {
        let (memory, key) = (self.0.clone(), key.to_owned());
        blocking(move || {
            let notes = memory.db.begin_read()?.open_table(NOTES)?;
            let sealed = notes.get(key.as_bytes())?;
            sealed.map(|s| memory.note(&key, s.value())).transpose()
        })
        .await
    }

    /// Every note whose key starts with `prefix`, in the order of the keys.
    pub async fn all<T>(&self, prefix: &str) -> Result<Vec<(String, T)>, MemoryError>
    where
        T: DeserializeOwned + Send + 'static,
    {
        let (memory, prefix) = (self.0.clone(), prefix.to_owned());
        blocking(move || {
            let read = memory.db.begin_read()?;
            let mut all = vec![];
            for entry in read.open_table(NOTES)?.range(prefix.as_bytes()..)? {
                let (key, sealed) = entry?;
                if !key.value().starts_with(prefix.as_bytes()) {
                    break;
                }
                let key = String::from_utf8(key.value().to_vec());
                let key = key.map_err(|_| damaged("the key of a note"))?;
                let value = memory.note(&key, sealed.value())?;
                all.push((key, value));
            }
            Ok(all)
        })
        .await
    }

    pub async fn remove(&self, key: &str) -> Result<(), MemoryError> {
        let (memory, key) = (self.0.clone(), key.to_owned());
        blocking(move || {
            let write = memory.db.begin_write()?;
            write.open_table(NOTES)?.remove(key.as_bytes())?;
            write.commit()?;
            Ok(())
        })
        .await
    }
}

/// Moved elsewhere in the file, a value can't be read.
fn sealed_as(key: &str) -> Vec<u8> {
    address(&["note", key])
}

impl Memory {
    fn note<T: DeserializeOwned>(&self, key: &str, sealed: &[u8]) -> Result<T, MemoryError> {
        let plain = self.unseal(&sealed_as(key), sealed)?;
        serde_json::from_slice(&plain).map_err(|e| damaged(&e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    #[tokio::test]
    async fn notes_stay_until_they_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let (path, copy) = (dir.path().join("m"), dir.path().join("copy"));
        let open = |path| Notes::new(Arc::new(Memory::open(path, &KEY).unwrap()));
        {
            let notes = open(&path);
            for (key, value) in [("b/2", "two"), ("a", "private"), ("b/1", "one"), ("c", "x")] {
                notes.write(key, &value).await.unwrap();
            }
            notes.write("b/2", &"new").await.unwrap();
            notes.0.backup(&copy).unwrap();
        }
        assert!(
            !std::fs::read(&path)
                .unwrap()
                .windows(7)
                .any(|w| w == b"private")
        );

        let restored = Memory::accept_restored(&copy, &KEY).unwrap();
        for notes in [open(&path), Notes::new(Arc::new(restored))] {
            let read = async |key: &str| notes.read::<String>(key).await.unwrap();
            assert_eq!(read("a").await.as_deref(), Some("private"));
            let all: Vec<(String, String)> = notes.all("b/").await.unwrap();
            let expected = [("b/1", "one"), ("b/2", "new")];
            assert_eq!(all, expected.map(|(k, v)| (k.into(), v.into())));
            notes.remove("a").await.unwrap();
            assert_eq!(read("a").await, None);
        }
    }
}
