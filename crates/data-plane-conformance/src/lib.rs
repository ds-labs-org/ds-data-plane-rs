#![doc = include_str!("../README.md")]

mod cases;
mod subject;
mod tool;

use std::time::Duration;

pub use subject::{Subject, Tokens};

/// Longer than any case, so that a data plane that never answers fails instead of blocking.
const CASE: Duration = Duration::from_secs(60);

/// Runs every case, some at the same time, and gives their results in order.
pub async fn run(subject: Subject) -> Vec<(&'static str, Result<(), String>)> {
    let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    let tasks: Vec<_> = cases::all()
        .into_iter()
        .map(|(name, case)| {
            let (subject, permits) = (subject.clone(), permits.clone());
            let task = tokio::spawn(async move {
                let _permit = permits.acquire().await.map_err(|e| e.to_string())?;
                tokio::time::timeout(CASE, case(subject))
                    .await
                    .unwrap_or_else(|_| Err("no end after 60 seconds".into()))
            });
            (name, task)
        })
        .collect();
    let mut results = Vec::new();
    for (name, task) in tasks {
        let result = task.await.unwrap_or_else(|e| Err(e.to_string()));
        results.push((name, result));
    }
    results
}
