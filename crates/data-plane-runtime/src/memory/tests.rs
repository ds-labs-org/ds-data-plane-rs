use std::path::PathBuf;

use serde_json::json;
use tempfile::TempDir;

use super::*;

const KEY: [u8; 32] = [7; 32];
const HOUR: TimeDelta = TimeDelta::hours(1);

struct Case {
    dir: TempDir,
    start: DateTime<Utc>,
}

impl Case {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            start: "2026-12-01T00:00:00Z".parse().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn open(&self) -> Arc<Memory> {
        Arc::new(Memory::open_at(&self.path("m"), &KEY, self.start, false).unwrap())
    }

    fn call(&self, key: &str) -> Call {
        Call {
            caller: "engine".into(),
            operation: "matrix.notify".into(),
            key: key.into(),
            content: [1; 32],
            first_tried: self.start,
            safe_for: Duration::ZERO,
        }
    }

    fn safe(&self, key: &str) -> Call {
        Call {
            safe_for: Duration::from_secs(3600),
            ..self.call(key)
        }
    }
}

fn begin(memory: &Arc<Memory>, call: Call, now: DateTime<Utc>) -> Begin {
    memory.clone().begin(call, now).unwrap()
}

#[track_caller]
fn run(memory: &Arc<Memory>, call: Call, now: DateTime<Utc>) -> Running {
    match begin(memory, call, now) {
        Begin::Run(running) => running,
        other => panic!("{}", name(&other)),
    }
}

fn name(begin: &Begin) -> &'static str {
    match begin {
        Begin::Run(_) => "run",
        Begin::Repeat(_) => "repeat",
        Begin::InProgress => "in-progress",
        Begin::KeyReused => "key-reused",
        Begin::Unknown => "unknown",
    }
}

#[test]
fn a_result_is_repeated_even_null_and_after_a_restart() {
    let case = Case::new();
    let memory = case.open();
    run(&memory, case.call("a"), case.start)
        .done(json!(null))
        .unwrap();
    run(&memory, case.call("b"), case.start)
        .done(json!({ "id": 1 }))
        .unwrap();
    drop(memory);
    let memory = case.open();
    for (key, output) in [("a", json!(null)), ("b", json!({ "id": 1 }))] {
        match begin(&memory, case.call(key), case.start) {
            Begin::Repeat(stored) => assert_eq!(stored, output),
            other => panic!("{key}: {}", name(&other)),
        }
    }
}

#[test]
fn one_winner_when_many_take_the_same_key() {
    let case = Case::new();
    let memory = case.open();
    for round in 0..20 {
        let begun: Vec<Begin> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| begin(&memory, case.call(&round.to_string()), case.start)))
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let winners = begun.iter().filter(|b| name(b) == "run").count();
        let waiting = begun.iter().filter(|b| name(b) == "in-progress").count();
        assert_eq!((winners, waiting), (1, 7));
    }
}

#[test]
fn a_call_that_stopped_is_unknown() {
    let case = Case::new();
    let memory = case.open();
    drop(run(&memory, case.call("a"), case.start));
    assert_eq!(name(&begin(&memory, case.call("a"), case.start)), "unknown");
    drop(memory);
    let later = case.start + HOUR;
    assert_eq!(name(&begin(&case.open(), case.call("a"), later)), "unknown");
}

#[test]
fn a_key_belongs_to_one_caller_one_operation_and_one_content() {
    let case = Case::new();
    let memory = case.open();
    let running = run(&memory, case.call("a"), case.start);
    let other_content = || Call {
        content: [2; 32],
        ..case.call("a")
    };
    assert_eq!(
        name(&begin(&memory, case.call("a"), case.start)),
        "in-progress"
    );
    assert_eq!(
        name(&begin(&memory, other_content(), case.start)),
        "key-reused"
    );
    running.done(json!(1)).unwrap();
    assert_eq!(
        name(&begin(&memory, other_content(), case.start)),
        "key-reused"
    );
    let caller = Call {
        caller: "agent".into(),
        ..case.call("a")
    };
    let operation = Call {
        operation: "matrix.ask".into(),
        ..case.call("a")
    };
    // The same letters, cut elsewhere.
    let cut = Call {
        caller: "enginem".into(),
        operation: "atrix.notify".into(),
        ..case.call("a")
    };
    for call in [caller, operation, cut] {
        assert_eq!(name(&begin(&memory, call, case.start)), "run");
    }
}

#[test]
fn a_call_not_done_is_forgotten() {
    let case = Case::new();
    let memory = case.open();
    run(&memory, case.call("a"), case.start).not_done().unwrap();
    run(&memory, case.call("a"), case.start)
        .done(json!(1))
        .unwrap();
    assert_eq!(name(&begin(&memory, case.call("a"), case.start)), "repeat");
}

#[test]
fn an_unknown_call_is_made_again_while_the_tool_knows_the_key() {
    let case = Case::new();
    let memory = case.open();
    let before = case.start + HOUR - TimeDelta::seconds(1);
    let after = case.start + HOUR;
    drop(run(&memory, case.safe("a"), case.start));
    // Refused this time, but the first try may have acted: the key isn't forgotten.
    run(&memory, case.safe("a"), before).not_done().unwrap();
    // A caller that says a later date doesn't get more time.
    let later = Call {
        first_tried: after,
        ..case.safe("a")
    };
    assert_eq!(name(&begin(&memory, later, after)), "unknown");
    assert_eq!(name(&begin(&memory, case.safe("a"), after)), "unknown");
    run(&memory, case.safe("a"), before).done(json!(1)).unwrap();
    assert_eq!(name(&begin(&memory, case.safe("a"), after)), "repeat");
}

#[test]
fn an_old_call_is_forgotten_and_is_not_taken_for_a_new_one() {
    let case = Case::new();
    let memory = case.open();
    let day = TimeDelta::days(1);
    let count = BATCH + 10;
    for key in 0..count {
        run(&memory, case.call(&key.to_string()), case.start)
            .done(json!(1))
            .unwrap();
    }
    // Its clock is ahead: remembered from the date that it gave.
    let ahead = Call {
        first_tried: case.start + TimeDelta::minutes(5),
        ..case.call("ahead")
    };
    run(&memory, ahead, case.start).done(json!(1)).unwrap();

    assert_eq!(memory.clean(case.start + day * 30).unwrap(), 0);
    let now = case.start + day * 30 + TimeDelta::minutes(1);
    assert_eq!(memory.clean(now).unwrap(), count);
    assert_eq!(name(&begin(&memory, case.call("0"), now)), "unknown");
    let ahead = Call {
        first_tried: case.start + TimeDelta::minutes(5),
        ..case.call("ahead")
    };
    assert_eq!(name(&begin(&memory, ahead, now)), "repeat");
    let new = Call {
        first_tried: now,
        ..case.call("new")
    };
    assert_eq!(name(&begin(&memory, new, now)), "run");
    // A clock set back doesn't make the memory complete again.
    memory.clean(case.start).unwrap();
    assert_eq!(name(&begin(&memory, case.call("1"), now)), "unknown");
}

#[test]
fn a_backup_has_to_be_accepted() {
    let case = Case::new();
    let memory = case.open();
    run(&memory, case.call("kept"), case.start)
        .done(json!(1))
        .unwrap();
    let copy = case.path("copy");
    memory.backup(&copy).unwrap();
    assert!(matches!(memory.backup(&copy), Err(MemoryError::Exists(_))));
    run(&memory, case.call("lost"), case.start)
        .done(json!(1))
        .unwrap();

    let restored = case.start + HOUR;
    let open = |accept| Memory::open_at(&copy, &KEY, restored, accept);
    assert!(matches!(open(false), Err(MemoryError::Restored)));
    drop(open(true).unwrap());
    let memory = Arc::new(open(false).unwrap());
    assert_eq!(name(&begin(&memory, case.call("kept"), restored)), "repeat");
    assert_eq!(
        name(&begin(&memory, case.call("lost"), restored)),
        "unknown"
    );
    let new = Call {
        first_tried: restored,
        ..case.call("new")
    };
    assert_eq!(name(&begin(&memory, new, restored)), "run");
}

#[test]
fn another_encryption_key_is_refused_and_the_content_is_not_readable() {
    let case = Case::new();
    let memory = case.open();
    run(&memory, case.call("a"), case.start)
        .done(json!("a very secret text"))
        .unwrap();
    drop(memory);
    let opened = Memory::open(case.path("m"), &[8; 32]);
    assert!(matches!(opened, Err(MemoryError::WrongKey)));
    let file = std::fs::read(case.path("m")).unwrap();
    let find = |text: &str| file.windows(text.len()).any(|w| w == text.as_bytes());
    assert!(find("matrix.notify"));
    assert!(!find("very secret"));
}

#[test]
fn a_record_moved_to_another_key_is_not_read() {
    let case = Case::new();
    let memory = case.open();
    run(&memory, case.call("a"), case.start)
        .done(json!(1))
        .unwrap();
    let write = memory.db.begin_write().unwrap();
    {
        let mut calls = write.open_table(CALLS).unwrap();
        let from = address(&["engine", "matrix.notify", "a"]);
        let sealed = calls
            .get(from.as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        let to = address(&["engine", "matrix.notify", "b"]);
        calls.insert(to.as_slice(), sealed.as_slice()).unwrap();
    }
    write.commit().unwrap();
    let begun = memory.clone().begin(case.call("b"), case.start);
    assert!(matches!(begun, Err(MemoryError::Damaged(_))));
}

#[test]
fn an_older_file_of_agreements_is_refused_also_after_a_restart() {
    let case = Case::new();
    let accept = |memory: &Memory, number, content: u8| {
        memory.accept_agreements(number, &[content; 32]).unwrap()
    };
    let memory = case.open();
    assert!(accept(&memory, 5, 1));
    assert!(accept(&memory, 5, 1));
    assert!(!accept(&memory, 5, 2));
    assert!(!accept(&memory, 4, 1));
    drop(memory);
    let memory = case.open();
    assert!(!accept(&memory, 4, 1));
    assert!(accept(&memory, 6, 2));

    // The pipeline had signed up to 9 when the backup of 6 was restored.
    memory.agreements_at_least(9).unwrap();
    memory.agreements_at_least(3).unwrap();
    assert!(!accept(&memory, 8, 3));
    assert!(accept(&memory, 9, 3));
    assert!(!accept(&memory, 9, 4));
}
