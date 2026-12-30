//! What a data plane says of itself, before anyone has an access: an OpenAPI 3.1 document.
//!
//! Its schemas are of the same draft as those of the operations, so they are in it unchanged.

use contreforts_core::operations::OperationDocument;
use serde_json::{Map, Value, json};

use crate::call::MAX_KEY;
use crate::problem::CODES;
use crate::{EventMeta, Operations};

/// The published documents of the operations, whole: the effect, `repeat` and the errors have no
/// place in OpenAPI.
const OPERATIONS: &str = "x-contreforts-operations";

impl Operations {
    /// Describes `/operations`: how to call it, with the input of each operation, and what it
    /// answers. `title` and `version` are those of the data plane.
    ///
    /// The entry of an asset in the catalog describes the operations of this asset alone: see
    /// [`Operations::only`].
    ///
    /// The program of a data plane prints it, and the deployment pipeline publishes it. It needs
    /// neither the settings nor the network, so it has no address: a caller gets that one with its
    /// access.
    pub fn describe(&self, title: &str, version: &str) -> Value {
        let documents: Vec<&OperationDocument> = self.documents().collect();
        let mut description = json!({
            "openapi": "3.1.0",
            "info": {
                "title": title,
                "version": version,
                "description": "The address of this data plane is given with the access."
            },
            "security": [{ "accessToken": [] }],
            "paths": { "/operations": {
                "post": {
                    "operationId": "call",
                    "summary": "Calls an operation",
                    "description": "A write is done once for each `key`: sent again, the same call gets the same output.",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": any_of(documents.iter().map(|d| call(d))) } }
                    },
                    "responses": {
                        "200": answer("Done", json!({
                            "type": "object",
                            "required": ["output", "repeated"],
                            "properties": {
                                "output": any_of(documents.iter().map(|d| schema(d, "output", &d.output_schema))),
                                "repeated": { "type": "boolean", "description": "It is the stored output of an earlier try." }
                            }
                        })),
                        "default": problem()
                    }
                },
                "get": {
                    "operationId": "operations",
                    "summary": "The operations that the access token opens",
                    "responses": {
                        "200": answer("Their published documents", json!({
                            "type": "object",
                            "required": ["asset", "operations"],
                            "properties": {
                                "asset": { "type": "string" },
                                "operations": { "type": "array", "items": { "type": "object" } }
                            }
                        })),
                        "default": problem()
                    }
                }
            }, "/assets": {
                "get": {
                    "operationId": "assets",
                    "summary": "The assets that the caller may use",
                    "description": "With an access token of one asset, this one only.",
                    "responses": {
                        "200": answer("Each with its published operations", json!({
                            "type": "object",
                            "required": ["assets"],
                            "properties": { "assets": { "type": "array", "items": {
                                "type": "object",
                                "required": ["asset", "operations", "events"],
                                "properties": {
                                    "asset": { "type": "string" },
                                    "operations": { "type": "array", "items": { "type": "object" } },
                                    "events": { "type": "array", "items": { "type": "string" } }
                                }
                            } } }
                        })),
                        "default": problem()
                    }
                }
            }, "/catalog": {
                "get": {
                    "operationId": "catalog",
                    "summary": "The assets that the caller may see",
                    "description": "Also those that it has no agreement on. It says nothing of the conditions to have one.",
                    "responses": {
                        "200": answer("A DCAT catalog, in JSON-LD", json!({
                            "type": "object",
                            "required": ["@context", "@type", "dataset"],
                            "properties": { "dataset": { "type": "array", "items": {
                                "type": "object",
                                "required": ["@id", "@type", "identifier"],
                                "properties": {
                                    "@id": { "type": "string", "format": "iri" },
                                    "identifier": { "type": "string", "description": "What an access token names." },
                                    "title": { "type": "string" }
                                }
                            } } }
                        })),
                        "default": problem()
                    }
                }
            } },
            "components": { "securitySchemes": { "accessToken": { "type": "http", "scheme": "bearer" } } },
            OPERATIONS: documents,
        });
        let events = self
            .events()
            .map(|(meta, data)| (format!("{}@{}", meta.name, meta.version), event(meta, data)));
        let events: Map<String, Value> = events.collect();
        if !events.is_empty() {
            description["webhooks"] = events.into();
        }
        description
    }
}

/// What the consumer of this kind of event receives, at the address that it gave.
fn event(meta: &EventMeta, data: &Value) -> Value {
    json!({ "post": {
        "summary": meta.label,
        "description": meta.description,
        "requestBody": {
            "required": true,
            "content": { "application/json": { "schema": {
                "type": "object",
                "required": ["id", "asset", "kind", "version", "time", "data"],
                "properties": {
                    "id": {
                        "type": "string",
                        "description": "The same at every try. The consumer ignores one that it has."
                    },
                    "asset": { "type": "string" },
                    "kind": { "const": meta.name },
                    "version": { "const": meta.version },
                    "time": { "type": "string", "format": "date-time" },
                    "data": named(meta.name, meta.version, "data", data)
                }
            } } }
        },
        "responses": {
            "204": { "description": "Stored. After any other answer, the event is sent again." }
        }
    } })
}

/// The body of a call of this operation.
fn call(document: &OperationDocument) -> Value {
    json!({
        "title": format!("{}@{}", document.name, document.version),
        "description": document.label,
        "type": "object",
        "required": ["operation", "version", "contract", "key", "firstTried", "input"],
        "properties": {
            "operation": { "const": document.name },
            "version": { "const": document.version },
            "contract": { "const": document.contract },
            "key": {
                "type": "string", "minLength": 1, "maxLength": MAX_KEY,
                "description": "The same at every try of this call."
            },
            "firstTried": {
                "type": "string", "format": "date-time",
                "description": "When this key was first used."
            },
            "input": schema(document, "input", &document.input_schema),
            "mandates": { "type": "array", "items": { "type": "string" }, "description": "The oldest first." }
        }
    })
}

/// `schema` with a name of its own: its `#/$defs/…` are then found in it, and not at the root of
/// the document.
fn schema(document: &OperationDocument, what: &str, schema: &Value) -> Value {
    named(&document.name, document.version, what, schema)
}

fn named(name: &str, version: u32, what: &str, schema: &Value) -> Value {
    let mut schema = schema.clone();
    if let Some(schema) = schema.as_object_mut() {
        let id = format!("urn:operation:{name}:{version}:{what}");
        schema.insert("$id".into(), id.into());
    }
    schema
}

fn any_of(schemas: impl Iterator<Item = Value>) -> Value {
    let schemas: Vec<Value> = schemas.collect();
    // An empty `anyOf` isn't a schema. `false` accepts nothing.
    match schemas.is_empty() {
        true => false.into(),
        false => json!({ "anyOf": schemas }),
    }
}

fn answer(description: &str, schema: Value) -> Value {
    json!({ "description": description, "content": { "application/json": { "schema": schema } } })
}

fn problem() -> Value {
    let codes: Vec<&str> = CODES.iter().map(|(code, _)| *code).collect();
    json!({
        "description": "Not done, or not known to be. Decide on `code` and `outcome` only.",
        "content": { "application/problem+json": { "schema": {
            "type": "object",
            "required": ["type", "status", "title", "code", "outcome"],
            "properties": {
                "type": { "type": "string" },
                "status": { "type": "integer" },
                "title": { "type": "string" },
                "code": { "enum": codes },
                "outcome": {
                    "enum": ["not-done", "unknown"],
                    "description": "What became of the tool in this try."
                },
                "detail": { "type": "string" },
                "error": {
                    "type": "object",
                    "description": "With `business-error`: one of the errors that the operation declares.",
                    "required": ["code", "message"],
                    "properties": { "code": { "type": "string" }, "message": { "type": "string" } }
                },
                "errors": { "type": "array", "description": "With `input-refused`: where.", "items": { "type": "object" } },
                "served": { "type": "array", "description": "With `version-not-served`: what is.", "items": { "type": "object" } },
                "needs": { "type": "object", "description": "With `mandate-required`: which one." }
            }
        } } }
    })
}
