use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::json;
use tokio::net::TcpListener;

use crate::DataPlane;
use crate::problem::Problem;

/// The largest request: an input and a chain of mandates.
const MAX_BODY: usize = 1024 * 1024;

impl DataPlane {
    /// `POST /operations` is a call. `GET /operations` gives the documents of the operations that
    /// the token opens, `GET /assets` the assets that the caller may use, and `GET /catalog` those that
    /// it may see.
    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/operations", post(call).get(documents))
            .route("/assets", get(assets))
            .route("/catalog", get(catalog))
            .layer(DefaultBodyLimit::max(MAX_BODY))
            .with_state(self.clone())
    }

    /// Serves until `stop` ends, then lets the calls in progress finish. Cleans the memory every
    /// hour.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        stop: impl Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<()> {
        let cleaned = self.clone();
        let cleaning = tokio::spawn(async move {
            let mut hours = tokio::time::interval(Duration::from_secs(3600));
            loop {
                hours.tick().await;
                cleaned.clean().await;
            }
        });
        let served = axum::serve(listener, self.router())
            .with_graceful_shutdown(stop)
            .await;
        cleaning.abort();
        served
    }
}

async fn call(
    State(data_plane): State<Arc<DataPlane>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = body.map_err(|e| e.to_string());
    match data_plane.call(bearer(&headers), body).await {
        Ok(done) => {
            Json(json!({ "output": done.output, "repeated": done.repeated })).into_response()
        }
        Err(problem) => problem.into_response(),
    }
}

async fn documents(
    State(data_plane): State<Arc<DataPlane>>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let (asset, operations) = data_plane.documents(bearer(&headers)).await?;
    Ok(Json(json!({ "asset": asset, "operations": operations })).into_response())
}

async fn assets(
    State(data_plane): State<Arc<DataPlane>>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let assets = data_plane.assets(bearer(&headers)).await?;
    Ok(Json(json!({ "assets": assets })).into_response())
}

async fn catalog(
    State(data_plane): State<Arc<DataPlane>>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let catalog = data_plane.catalog(bearer(&headers)).await?;
    Ok(Json(catalog).into_response())
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let (scheme, token) = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}
