//! The false tool: an HTTP server that the data plane under test calls, and that does what the
//! case asks.

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::{Json, Router, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Notify;

/// What the tool does with one request. Without an order, [`Order::Act`].
#[derive(Clone, Copy, Debug)]
pub enum Order {
    Act,
    /// Acts, but answers after that time.
    ActSlowly(Duration),
    /// Acts, then says 500.
    ActThenFail,
    /// Acts, and never answers.
    ActThenHold,
    /// Doesn't act, and never answers.
    Hold,
    /// 404: the declared error `NOT_FOUND`.
    NotFound,
    /// 503: refused before acting.
    Unavailable,
}

#[derive(Deserialize)]
struct Request {
    key: String,
    text: String,
}

#[derive(Default)]
struct Inner {
    orders: Mutex<VecDeque<Order>>,
    requests: Mutex<usize>,
    acts: Mutex<usize>,
    /// The tool recognises a key: the same one twice is one act.
    known: Mutex<HashSet<String>>,
    reached: Notify,
}

#[derive(Clone)]
pub struct Tool {
    inner: Arc<Inner>,
    pub address: String,
}

impl Tool {
    pub async fn start() -> std::io::Result<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let tool = Self {
            inner: Arc::default(),
            address: format!("http://{}", listener.local_addr()?),
        };
        let router = Router::new()
            .route("/act", post(act))
            .with_state(tool.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        Ok(tool)
    }

    pub fn order(&self, order: Order) {
        self.inner.orders.lock().unwrap().push_back(order);
    }

    pub fn requests(&self) -> usize {
        *self.inner.requests.lock().unwrap()
    }

    /// What was really done, such as messages sent.
    pub fn acts(&self) -> usize {
        *self.inner.acts.lock().unwrap()
    }

    /// Waits for the next request to have been handled, up to its answer.
    pub async fn reached(&self) {
        self.inner.reached.notified().await;
    }
}

async fn act(
    State(tool): State<Tool>,
    Json(request): Json<Request>,
) -> Result<Json<Value>, StatusCode> {
    let order = tool.inner.orders.lock().unwrap().pop_front();
    let order = order.unwrap_or(Order::Act);
    *tool.inner.requests.lock().unwrap() += 1;
    let acts = !matches!(order, Order::Hold | Order::NotFound | Order::Unavailable);
    if acts && tool.inner.known.lock().unwrap().insert(request.key.clone()) {
        *tool.inner.acts.lock().unwrap() += 1;
    }
    tool.inner.reached.notify_one();
    match order {
        Order::Act => {}
        Order::ActSlowly(time) => tokio::time::sleep(time).await,
        Order::ActThenFail => return Err(StatusCode::INTERNAL_SERVER_ERROR),
        Order::ActThenHold | Order::Hold => std::future::pending().await,
        Order::NotFound => return Err(StatusCode::NOT_FOUND),
        Order::Unavailable => return Err(StatusCode::SERVICE_UNAVAILABLE),
    }
    Ok(Json(json!({ "text": request.text })))
}
