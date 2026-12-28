//! `data-plane-conformance <subject.json>`: prints each case, and fails if one does.

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: data-plane-conformance <subject.json>");
        return ExitCode::from(2);
    };
    let subject = std::fs::read_to_string(&path)
        .map_err(|e| e.to_string())
        .and_then(|text| serde_json::from_str(&text).map_err(|e| e.to_string()));
    let subject = match subject {
        Ok(subject) => subject,
        Err(error) => {
            eprintln!("{path}: {error}");
            return ExitCode::from(2);
        }
    };
    let mut failed = false;
    for (name, result) in data_plane_conformance::run(subject).await {
        match result {
            Ok(()) => println!("ok      {name}"),
            Err(error) => {
                failed = true;
                println!("FAILED  {name}\n        {error}");
            }
        }
    }
    ExitCode::from(u8::from(failed))
}
