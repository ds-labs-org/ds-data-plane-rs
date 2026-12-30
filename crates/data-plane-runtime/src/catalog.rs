//! The assets that a caller may see, before anyone has an access to them: a DCAT catalog.
//!
//! It is a part of the catalog of the participant. It says what an asset does, and not at what
//! conditions: the offers are those of the control plane.

use std::fmt::Write;

use serde_json::{Value, json};

use crate::{Asset, Listing, Operations};

const DCAT: &str = "http://www.w3.org/ns/dcat#";
const DCTERMS: &str = "http://purl.org/dc/terms/";
/// The type of the text, for the consumers that look for an OpenAPI document.
const OPENAPI: &str = "https://spec.openapis.org/oas/v3.1.0";
/// Of Gaia-X: a formal description, held as a text.
const FORMAL_DESCRIPTION: &str = "https://w3id.org/gaia-x/2511#formalDescription";

/// Who is shown an asset. It isn't who may use it: that is the agreement.
pub trait Visibility: Send + Sync + 'static {
    /// `None`: `caller` isn't told that the asset exists. This is also the answer in doubt.
    fn shown(&self, caller: &str, asset: &Asset) -> Option<Shown>;
}

/// What is told of an asset, on top of its id and of what it does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shown {
    pub title: Option<String>,
}

/// What a data plane needs to answer `GET /catalog`.
pub struct Catalog {
    /// Its name, in the ids of the catalog and of the assets that have no IRI.
    pub data_plane: String,
    /// Of the description, as for [`Operations::describe`].
    pub title: String,
    pub version: String,
    pub visibility: Box<dyn Visibility>,
}

/// The keys are those of the Dataspace Protocol. Their meaning is here, so that no context has to be
/// loaded.
pub(crate) fn document(
    catalog: Option<&Catalog>,
    listing: &Listing,
    operations: &Operations,
) -> Value {
    let shown = |catalog: &Catalog| -> Vec<Value> {
        let assets = listing.assets.iter();
        assets
            .filter_map(|asset| {
                let shown = catalog.visibility.shown(&listing.caller, asset)?;
                Some(dataset(catalog, asset, shown, operations))
            })
            .collect()
    };
    let mut document = json!({
        "@context": {
            "dcat": DCAT,
            "dct": DCTERMS,
            "odrl": "http://www.w3.org/ns/odrl/2/",
            "Catalog": "dcat:Catalog",
            "Dataset": "dcat:Dataset",
            "dataset": { "@id": "dcat:dataset", "@container": "@set" },
            "hasPolicy": { "@id": "odrl:hasPolicy", "@container": "@set" },
            "identifier": "dct:identifier",
            "title": "dct:title",
        },
        "@type": "Catalog",
        "dataset": catalog.map(shown).unwrap_or_default(),
    });
    if let Some(catalog) = catalog {
        let name = encoded(&catalog.data_plane);
        document["@id"] = format!("urn:contreforts:catalog:{name}").into();
    }
    document
}

fn dataset(catalog: &Catalog, asset: &Asset, shown: Shown, operations: &Operations) -> Value {
    let id = match is_iri(&asset.id) {
        true => asset.id.clone(),
        false => {
            let (data_plane, asset) = (encoded(&catalog.data_plane), encoded(&asset.id));
            format!("urn:contreforts:asset:{data_plane}:{asset}")
        }
    };
    let description = operations
        .served_of(asset)
        .describe(&catalog.title, &catalog.version);
    let mut dataset = json!({
        "@id": id,
        "@type": "Dataset",
        "identifier": asset.id,
        // Said, and not left out: there is an offer elsewhere, or none yet.
        "hasPolicy": [],
        // With full IRIs, as the control plane has it.
        (format!("{DCTERMS}relation")): {
            "@type": format!("{DCAT}DataService"),
            (format!("{DCAT}servesDataset")): { "@id": id },
            (format!("{DCAT}endpointDescription")): {
                (format!("{DCTERMS}conformsTo")): { "@id": OPENAPI },
                (FORMAL_DESCRIPTION): description.to_string(),
            },
        },
    });
    if let Some(title) = shown.title {
        dataset["title"] = title.into();
    }
    dataset
}

fn is_iri(id: &str) -> bool {
    let Some((scheme, rest)) = id.split_once(':') else {
        return false;
    };
    let allowed = |c: char| !c.is_whitespace() && !c.is_control() && !"<>\"{}|\\^`".contains(c);
    scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        && !rest.is_empty()
        && rest.chars().all(allowed)
}

/// One part of an IRI: what isn't a plain character is written `%20`.
fn encoded(text: &str) -> String {
    text.bytes().fold(String::new(), |mut all, byte| {
        match byte {
            b if b.is_ascii_alphanumeric() || b"-._~".contains(&b) => all.push(b.into()),
            b => drop(write!(all, "%{b:02X}")),
        }
        all
    })
}
