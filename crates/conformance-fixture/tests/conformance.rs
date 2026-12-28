use data_plane_conformance::{Subject, Tokens, run};

#[tokio::test(flavor = "multi_thread")]
async fn the_runtime_follows_the_call() {
    let subject = Subject {
        command: vec![env!("CARGO_BIN_EXE_conformance-fixture").into()],
        tokens: Tokens {
            caller: "caller".into(),
            other_caller: "other-caller".into(),
            refused: "refused".into(),
            policy_refused: "policy-refused".into(),
            mandate_required: "mandate-required".into(),
            mandate_refused: "mandate-refused".into(),
            cannot_verify: "cannot-verify".into(),
        },
    };
    let results = run(subject).await;
    let failed: Vec<String> = results
        .iter()
        .filter_map(|(name, result)| Some(format!("{name}: {}", result.as_ref().err()?)))
        .collect();
    assert!(failed.is_empty(), "\n{}", failed.join("\n"));
    assert!(results.len() > 20);
}
