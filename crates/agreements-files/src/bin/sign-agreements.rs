//! For the deployment pipeline.
//!
//! - `sign-agreements <key.pem> <file.json>` checks the file as its data plane does, and prints it
//!   signed. The key is made with `openssl genpkey -algorithm ed25519`.
//! - `sign-agreements public <key.pem>` prints the public key, for the settings of a data plane or
//!   for a caller in a file.

use std::error::Error;

use agreements_files::{AgreementsFile, PublicKey, sign};
use jsonwebtoken::EncodingKey;

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let key = |path| -> Result<EncodingKey, Box<dyn Error>> {
        Ok(EncodingKey::from_ed_pem(&std::fs::read(path)?)?)
    };
    match arguments[..] {
        ["public", path] => {
            let public = PublicKey::of(&key(path)?)?;
            println!("{}", serde_json::to_string(&public)?);
        }
        [path, file] => {
            let file: AgreementsFile = serde_json::from_slice(&std::fs::read(file)?)?;
            println!("{}", sign(&file, &key(path)?)?);
        }
        _ => return Err("sign-agreements [public] <key.pem> [<file.json>]".into()),
    }
    Ok(())
}
