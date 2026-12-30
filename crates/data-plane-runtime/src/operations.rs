//! The operations that a data plane serves.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::Arc;

use contreforts_core::operations::{CallContext, Operation, OperationDocument, OperationError};
use schemars::JsonSchema;
use schemars::generate::SchemaSettings;
use serde_json::Value;

use crate::{Asset, OperationRef};

/// Marks a field of an input as a secret in its schema.
const SECRET: &str = "x-contreforts-secret";

#[derive(Debug, thiserror::Error)]
pub enum RegistrationError {
    #[error("{0} is already registered")]
    Duplicate(String),
    #[error("{0}: a name is <connector>.<operation>, in a-z, 0-9 and -")]
    Name(String),
    /// A secret belongs to the settings of the data plane, never to a call.
    #[error("{0}: the input has a field marked as a secret")]
    SecretInput(String),
    #[error("{operation}: {error}")]
    Schema { operation: String, error: String },
}

#[derive(Debug, thiserror::Error)]
#[error("{0} isn't an operation of this data plane")]
pub struct NotRegistered(pub OperationRef);

type Run = Pin<Box<dyn Future<Output = Result<Value, OperationError>> + Send>>;

/// An input read by its operation, ready to run.
pub(crate) struct Prepared {
    pub target: Option<String>,
    pub run: Box<dyn FnOnce(CallContext) -> Run + Send>,
}

type Prepare = Box<dyn Fn(Value) -> Result<Prepared, String> + Send + Sync>;

pub(crate) struct Served {
    pub document: OperationDocument,
    pub validator: jsonschema::Validator,
    pub prepare: Prepare,
}

/// Every operation, by name and version. Two versions of one are served side by side while
/// processes are still bound to the old one.
#[derive(Default)]
pub struct Operations {
    served: BTreeMap<(String, u32), Arc<Served>>,
    /// With the JSON schema of their `data`.
    events: BTreeMap<(String, u32), (EventMeta, Value)>,
}

/// What a kind of event says of itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventMeta {
    /// `<connector>.<event>`, such as `matrix.message`.
    pub name: &'static str,
    /// Raised by an incompatible change of its data.
    pub version: u32,
    pub label: &'static str,
    pub description: &'static str,
}

impl Operations {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<Op: Operation>(&mut self, operation: Op) -> Result<(), RegistrationError> {
        let schema_error = |operation: &str, error: String| RegistrationError::Schema {
            operation: operation.into(),
            error,
        };
        let document = OperationDocument::of(&operation)
            .map_err(|e| schema_error(operation.meta().name, e.to_string()))?;
        let id = format!("{}@{}", document.name, document.version);
        if !valid_name(&document.name) {
            return Err(RegistrationError::Name(id));
        }
        if has_secret(&document.input_schema) {
            return Err(RegistrationError::SecretInput(id));
        }
        let validator = jsonschema::validator_for(&document.input_schema)
            .map_err(|e| schema_error(&id, e.to_string()))?;
        let key = (document.name.clone(), document.version);
        if self.served.contains_key(&key) || self.events.contains_key(&key) {
            return Err(RegistrationError::Duplicate(id));
        }
        let served = Served {
            document,
            validator,
            prepare: prepare(Arc::new(operation)),
        };
        self.served.insert(key, Arc::new(served));
        Ok(())
    }

    /// Declares a kind of event, whose data is a `T`: for the description only.
    pub fn register_event<T: JsonSchema>(
        &mut self,
        meta: EventMeta,
    ) -> Result<(), RegistrationError> {
        let id = format!("{}@{}", meta.name, meta.version);
        if !valid_name(meta.name) {
            return Err(RegistrationError::Name(id));
        }
        let key = (meta.name.to_owned(), meta.version);
        if self.served.contains_key(&key) || self.events.contains_key(&key) {
            return Err(RegistrationError::Duplicate(id));
        }
        let schema = SchemaSettings::draft2020_12().for_serialize();
        let schema = schema.into_generator().into_root_schema_for::<T>();
        self.events.insert(key, (meta, schema.into()));
        Ok(())
    }

    /// These operations and events alone, such as those of one asset. Fails on one that isn't
    /// registered.
    pub fn only(&self, operations: &[OperationRef]) -> Result<Self, NotRegistered> {
        let mut only = Self::new();
        for operation in operations {
            let key = (operation.name.clone(), operation.version);
            if let Some(served) = self.served.get(&key) {
                only.served.insert(key, served.clone());
            } else if let Some(event) = self.events.get(&key) {
                only.events.insert(key, event.clone());
            } else {
                return Err(NotRegistered(operation.clone()));
            }
        }
        Ok(only)
    }

    /// Those of `asset` that are served now.
    pub(crate) fn served_of(&self, asset: &Asset) -> Self {
        let all = asset.operations.iter().chain(&asset.events);
        let mut of_asset = Self::new();
        for one in all {
            let key = (one.name.clone(), one.version);
            if let Some(served) = self.served.get(&key) {
                of_asset.served.insert(key, served.clone());
            } else if let Some(event) = self.events.get(&key) {
                of_asset.events.insert(key, event.clone());
            }
        }
        of_asset
    }

    pub(crate) fn get(&self, name: &str, version: u32) -> Option<&Arc<Served>> {
        self.served.get(&(name.to_owned(), version))
    }

    pub(crate) fn events(&self) -> impl Iterator<Item = &(EventMeta, Value)> {
        self.events.values()
    }

    pub fn documents(&self) -> impl Iterator<Item = &OperationDocument> {
        self.served.values().map(|s| &s.document)
    }
}

fn prepare<Op: Operation>(operation: Arc<Op>) -> Prepare {
    Box::new(move |input| {
        let input: Op::Input = serde_json::from_value(input).map_err(|e| e.to_string())?;
        let target = operation.target(&input);
        let operation = operation.clone();
        Ok(Prepared {
            target,
            run: Box::new(move |cx| {
                Box::pin(async move {
                    let output = operation.run(&cx, input).await?;
                    // The tool has acted: only its answer can't be written.
                    serde_json::to_value(output).map_err(|e| OperationError::Unknown(e.to_string()))
                })
            }),
        })
    })
}

fn valid_name(name: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    name.split_once('.')
        .is_some_and(|(connector, operation)| part(connector) && part(operation))
}

fn has_secret(schema: &Value) -> bool {
    match schema {
        Value::Object(map) => {
            map.get(SECRET) == Some(&Value::Bool(true)) || map.values().any(has_secret)
        }
        Value::Array(items) => items.iter().any(has_secret),
        _ => false,
    }
}
