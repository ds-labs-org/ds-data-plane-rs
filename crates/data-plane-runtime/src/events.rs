//! The other way: what happens in the tool goes to the consumers that have an agreement for it.
//!
//! **At least once.** An event is on the disk before the connector goes on reading the tool, and
//! stays there until its consumer confirms it. It has the same id at every try, so the consumer can
//! ignore a second copy.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use reqwest::redirect;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::memory::blocking;
use crate::memory::queue::{Event, Queue};
use crate::{Access, Memory, MemoryError, OperationRef, Policy, PolicyRequest};

/// The ODRL action that a policy has to permit for its caller to receive events.
pub const EVENT_ACTION: &str = "read";
/// How many events may wait for one consumer on one asset, unless [`Events::with_limit`] says
/// otherwise.
pub const EVENT_LIMIT: u64 = 10_000;

const TIMEOUT: Duration = Duration::from_secs(30);
/// After a failed push. Doubled each time, up to the second one.
const RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(300);
/// How often the subscriptions are looked at when nothing happens.
const LOOK: Duration = Duration::from_secs(30);

/// Says who receives the events of which asset.
pub trait Subscriptions: Send + Sync + 'static {
    /// Those in force now, one at most for a caller on an asset. **`None` when it can't be known,**
    /// such as after the agreements expired: nothing is sent then, and nothing forgotten. The events
    /// of one that is gone are forgotten.
    fn subscriptions(&self) -> Option<Vec<Subscription>>;

    /// What tells the consumer who pushes. Asked before each event.
    fn token(&self, subscription: &Subscription) -> Result<String, String>;
}

#[derive(Debug, Clone, PartialEq)]
pub struct Subscription {
    pub access: Access,
    /// The address of the consumer.
    pub push: String,
}

/// Something that happened in the tool, as the connector tells it.
#[derive(Debug, Clone)]
pub struct NewEvent {
    pub kind: OperationRef,
    /// The name of this event in the tool: the same if it is read again.
    pub source_id: String,
    pub time: DateTime<Utc>,
    pub data: Value,
    /// For one consumer only, such as the answer to its question. `None`: for each one that receives
    /// this kind of event.
    pub only_for: Option<Recipient>,
}

/// A caller, for one asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recipient {
    pub caller: String,
    pub asset: String,
}

/// The connector must stop reading, and give the same events again later.
#[derive(Debug, thiserror::Error)]
pub enum NotAccepted {
    #[error("too many events wait for {caller} on {asset}")]
    Full { caller: String, asset: String },
    #[error("who receives the events isn't known now")]
    Unknown,
    #[error(transparent)]
    Memory(#[from] MemoryError),
}

/// For the health page of a data plane.
#[derive(Debug, Clone, PartialEq)]
pub struct QueueStatus {
    pub caller: String,
    pub asset: String,
    pub waiting: u64,
    /// Since when the first one waits.
    pub since: Option<DateTime<Utc>>,
    /// Why the last push failed.
    pub error: Option<String>,
}

pub struct Events {
    source: Box<dyn Subscriptions>,
    policy: Box<dyn Policy>,
    memory: Arc<Memory>,
    http: reqwest::Client,
    limit: u64,
    read_too: Box<dyn Fn() -> HashSet<String> + Send + Sync>,
    /// New events wait.
    added: Notify,
    failures: Mutex<HashMap<Queue, Failure>>,
}

struct Failure {
    error: String,
    wait: Duration,
    next: Instant,
}

impl Events {
    /// `memory` is the one of the calls. Fails if the machine has no root certificates.
    pub fn new(
        source: impl Subscriptions,
        policy: impl Policy,
        memory: Arc<Memory>,
    ) -> Result<Self, reqwest::Error> {
        // Never another address than the one of the agreements, with the token and the event.
        let http = reqwest::Client::builder()
            .redirect(redirect::Policy::none())
            .timeout(TIMEOUT)
            .build()?;
        Ok(Self {
            source: Box::new(source),
            policy: Box::new(policy),
            memory,
            http,
            limit: EVENT_LIMIT,
            read_too: Box::new(HashSet::new),
            added: Notify::new(),
            failures: Mutex::default(),
        })
    }

    pub fn with_limit(mut self, limit: u64) -> Self {
        self.limit = limit;
        self
    }

    /// Other targets that the connector reads, for itself: where it waits for an answer that no
    /// consumer receives. Asked each time, and their positions are kept.
    pub fn with_targets(
        mut self,
        targets: impl Fn() -> HashSet<String> + Send + Sync + 'static,
    ) -> Self {
        self.read_too = Box::new(targets);
        self
    }

    /// What the connector has to read in the tool, such as rooms: the targets of the assets that
    /// somebody listens to, and those of [`Self::with_targets`]. `None`: not known now, so read nothing.
    pub fn targets(&self) -> Option<HashSet<String>> {
        let subscriptions = self.source.subscriptions()?;
        let targets = subscriptions.into_iter().map(|s| s.access.asset.target);
        Some(targets.chain((self.read_too)()).collect())
    }

    /// The access of this consumer, if it receives events of this kind now. For a connector that has
    /// something for it alone: without an access, nobody would get it.
    pub fn consumer(&self, of: &Recipient, kind: &OperationRef) -> Option<Access> {
        let subscriptions = self.source.subscriptions()?.into_iter();
        let mut accesses = subscriptions.map(|s| s.access);
        accesses.find(|a| {
            a.caller == of.caller && a.asset.id == of.asset && a.asset.events.contains(kind)
        })
    }

    /// How far `target` was read, as given to [`Self::accept`]. `None` the first time, and when
    /// nobody listened to it for a while: start from now.
    pub async fn position(&self, target: &str) -> Result<Option<String>, MemoryError> {
        let (memory, target) = (self.memory.clone(), target.to_owned());
        blocking(move || memory.position(&target)).await
    }

    /// Puts the events of `target` in the queue of each consumer, in this order, with the position
    /// to go on from. Once it returns, both are on the disk. **On an error, nothing is kept:** an
    /// event that the connector drops then is lost.
    pub async fn accept(
        &self,
        target: &str,
        events: &[NewEvent],
        position: &str,
    ) -> Result<(), NotAccepted> {
        let subscriptions = self.source.subscriptions().ok_or(NotAccepted::Unknown)?;
        let mut queued = vec![];
        for Subscription { access, .. } in &subscriptions {
            if access.asset.target != target {
                continue;
            }
            let queue = queue_of(access);
            let wanted = events
                .iter()
                .filter(|e| access.asset.events.contains(&e.kind) && e.is_for(access));
            queued.extend(wanted.map(|e| (queue.clone(), event(&access.asset.id, e))));
        }
        let (memory, limit) = (self.memory.clone(), self.limit);
        let (target, position) = (target.to_owned(), position.to_owned());
        let added = !queued.is_empty();
        let result =
            blocking(move || memory.queue(&queued, &target, &position, limit, Utc::now())).await?;
        if let Err(Queue { caller, asset }) = result {
            return Err(NotAccepted::Full { caller, asset });
        }
        if added {
            self.added.notify_one();
        }
        Ok(())
    }

    /// Pushes the events, and never ends. Each consumer has its own pace: one that is down stops
    /// only its own events. To run once.
    pub async fn deliver(self: Arc<Self>) {
        let mut running = JoinSet::new();
        let mut busy = HashSet::new();
        loop {
            let mut next = Instant::now() + LOOK;
            for subscription in self.look().await {
                let queue = queue_of(&subscription.access);
                let after = self.failures().get(&queue).map(|f| f.next);
                match after {
                    _ if busy.contains(&queue) => {}
                    Some(after) if after > Instant::now() => next = next.min(after),
                    _ => {
                        busy.insert(queue.clone());
                        let events = self.clone();
                        running.spawn(async move {
                            let result = events.drain(&queue).await;
                            (queue, result)
                        });
                    }
                }
            }
            tokio::select! {
                () = self.added.notified() => {}
                Some(done) = running.join_next() => match done {
                    Ok((queue, result)) => {
                        busy.remove(&queue);
                        self.note(queue, result);
                    }
                    Err(error) => {
                        // Which queue isn't known: all start again, once the others have ended.
                        tracing::error!(%error, "a delivery panicked");
                        while running.join_next().await.is_some() {}
                        busy.clear();
                        tokio::time::sleep(RETRY).await;
                    }
                },
                () = tokio::time::sleep_until(next) => {}
            }
        }
    }

    /// The subscriptions for which events wait, once the events of the others are forgotten: an
    /// access that was withdrawn leaves nothing behind.
    async fn look(&self) -> Vec<Subscription> {
        let Some(mut subscriptions) = self.source.subscriptions() else {
            return vec![];
        };
        let kept: HashSet<Queue> = subscriptions.iter().map(|s| queue_of(&s.access)).collect();
        self.failures().retain(|queue, _| kept.contains(queue));
        let targets = subscriptions.iter();
        let targets = targets.map(|s| s.access.asset.target.clone());
        let targets = targets.chain((self.read_too)()).collect();
        let memory = self.memory.clone();
        let looked = blocking(move || {
            let forgotten = memory.keep_queues(&kept, &targets)?;
            let mut waiting = HashSet::new();
            for queue in kept {
                if memory.waiting(&queue)? > 0 {
                    waiting.insert(queue);
                }
            }
            Ok((forgotten, waiting))
        });
        match looked.await {
            Ok((forgotten, waiting)) => {
                for (Queue { caller, asset }, count) in forgotten {
                    tracing::warn!(
                        caller,
                        asset,
                        count,
                        "events forgotten: no agreement any more"
                    );
                }
                subscriptions.retain(|s| waiting.contains(&queue_of(&s.access)));
                subscriptions
            }
            Err(error) => {
                tracing::error!(%error, "the queues of events can't be read");
                vec![]
            }
        }
    }

    /// Pushes what waits for one consumer, the oldest first, until nothing is left or one fails.
    async fn drain(&self, queue: &Queue) -> Result<(), String> {
        loop {
            // Looked at again for each event: the access may have been withdrawn.
            let subscriptions = self.source.subscriptions().unwrap_or_default();
            let subscription = subscriptions
                .into_iter()
                .find(|s| queue_of(&s.access) == *queue);
            let Some(subscription) = subscription else {
                return Ok(());
            };
            let (memory, of) = (self.memory.clone(), queue.clone());
            let first = blocking(move || memory.first(&of)).await;
            let Some(first) = first.map_err(|e| e.to_string())? else {
                return Ok(());
            };
            self.push(&subscription, &first.event).await?;
            let (memory, of) = (self.memory.clone(), queue.clone());
            let confirmed = blocking(move || memory.confirmed(&of, &first)).await;
            confirmed.map_err(|e| e.to_string())?;
            self.failures().remove(queue);
        }
    }

    async fn push(&self, subscription: &Subscription, event: &Event) -> Result<(), String> {
        let decided = self.policy.decide(PolicyRequest {
            access: &subscription.access,
            operation: &event.kind,
            action: EVENT_ACTION,
            input: &event.data,
            mandates: &[],
        });
        decided.await.map_err(|e| format!("refused: {e:?}"))?;
        let token = self.source.token(subscription)?;
        let body = json!({
            "id": event.id,
            "asset": event.asset,
            "kind": event.kind,
            "version": event.version,
            "time": event.time,
            "data": event.data,
        });
        let request = self.http.post(&subscription.push).bearer_auth(token);
        // Without the address: it may be secret in part.
        let answer = request.json(&body).send().await;
        let answer = answer.map_err(|e| chain(&e.without_url()))?;
        match answer.status() {
            StatusCode::NO_CONTENT => Ok(()),
            // Another program than the consumer could answer 200.
            status => Err(format!("the consumer answered {status}, not 204")),
        }
    }

    fn note(&self, queue: Queue, result: Result<(), String>) {
        let mut failures = self.failures();
        let Err(error) = result else {
            failures.remove(&queue);
            return;
        };
        let known = failures.get(&queue);
        let wait = known.map_or(RETRY, |f| (f.wait * 2).min(MAX_RETRY));
        // Once for each reason, not at each try.
        if known.is_none_or(|f| f.error != error) {
            let Queue { caller, asset } = &queue;
            tracing::warn!(caller, asset, error, "event not delivered: it waits");
        }
        let next = Instant::now() + wait;
        failures.insert(queue, Failure { error, wait, next });
    }

    /// The queue of each subscription. Empty when they aren't known.
    pub async fn status(&self) -> Result<Vec<QueueStatus>, MemoryError> {
        let mut all = vec![];
        for subscription in self.source.subscriptions().unwrap_or_default() {
            let queue = queue_of(&subscription.access);
            let (memory, of) = (self.memory.clone(), queue.clone());
            let (waiting, first) =
                blocking(move || Ok((memory.waiting(&of)?, memory.first(&of)?))).await?;
            let error = self.failures().get(&queue).map(|f| f.error.clone());
            all.push(QueueStatus {
                caller: queue.caller,
                asset: queue.asset,
                waiting,
                since: first.map(|f| f.since),
                error,
            });
        }
        Ok(all)
    }

    fn failures(&self) -> std::sync::MutexGuard<'_, HashMap<Queue, Failure>> {
        self.failures.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl NewEvent {
    fn is_for(&self, access: &Access) -> bool {
        let only = self.only_for.as_ref();
        only.is_none_or(|r| r.caller == access.caller && r.asset == access.asset.id)
    }
}

fn queue_of(access: &Access) -> Queue {
    Queue {
        caller: access.caller.clone(),
        asset: access.asset.id.clone(),
    }
}

fn event(asset: &str, new: &NewEvent) -> Event {
    // The name in the tool isn't given: it could say more than the event does.
    let mut hash = Sha256::new();
    for part in [asset, &new.kind.to_string(), &new.source_id] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    Event {
        id: format!("{:x}", hash.finalize()),
        asset: asset.into(),
        kind: new.kind.name.clone(),
        version: new.kind.version,
        time: new.time,
        data: new.data.clone(),
    }
}

/// An error of `reqwest` only says why in its sources.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(error) = source {
        text = format!("{text}: {error}");
        source = error.source();
    }
    text
}
