//! The HTTPS API.

use crate::{
    App,
    message::{MAX_BYTES, Send, compose},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, Path, Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::json;
use std::{sync::Arc, time::Duration};

/// Attachments grow by a third in base64.
const MAX_BODY: usize = MAX_BYTES / 3 * 4 + 1024 * 1024;

fn error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

fn broken(e: rusqlite::Error) -> Response {
    eprintln!("queue: {e}");
    error(StatusCode::INTERNAL_SERVER_ERROR, "the queue is not available")
}

async fn key(app: &App, headers: &HeaderMap) -> Result<String, Response> {
    let secret = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let name = match secret {
        Some(secret) => app.store.key_name(secret.trim()).map_err(broken)?,
        None => None,
    };
    match name {
        Some(name) => Ok(name),
        None => {
            tokio::time::sleep(Duration::from_millis(500)).await;
            Err(error(StatusCode::UNAUTHORIZED, "send a valid key as Authorization: Bearer"))
        }
    }
}

async fn send(State(app): State<Arc<App>>, request: Request) -> Response {
    // The key first: nobody without one gets to upload anything.
    let name = match key(&app, request.headers()).await {
        Ok(name) => name,
        Err(response) => return response,
    };
    let idempotency = match request.headers().get("idempotency-key").map(|v| v.to_str()) {
        Some(Ok(value)) if !value.is_empty() && value.len() <= 200 => Some(value.to_owned()),
        None => None,
        _ => return error(StatusCode::BAD_REQUEST, "Idempotency-Key takes 1 to 200 characters"),
    };
    let size = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse().ok())
        .unwrap_or(MAX_BODY);
    // The body, its decoded copy and the finished message.
    let _room = app.room(size.saturating_mul(2)).await;
    let body = match Bytes::from_request(request, &()).await {
        Ok(body) => body,
        Err(e) => return error(e.status(), "the message is too large or was cut short"),
    };
    let input: Send = match serde_json::from_slice(&body) {
        Ok(input) => input,
        Err(e) => return error(StatusCode::BAD_REQUEST, e.to_string()),
    };
    drop(body);
    let ready = match compose(&app.store, input) {
        Ok(ready) => ready,
        Err(why) => return error(StatusCode::UNPROCESSABLE_ENTITY, why),
    };
    match app.store.enqueue(&name, idempotency.as_deref(), &ready.sender, &ready.to, &ready.raw) {
        Ok(id) => {
            app.wake.notify_one();
            (StatusCode::ACCEPTED, Json(json!({ "id": id }))).into_response()
        }
        Err(e) => broken(e),
    }
}

async fn status(State(app): State<Arc<App>>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let name = match key(&app, &headers).await {
        Ok(name) => name,
        Err(response) => return response,
    };
    match app.store.status(&name, &id) {
        Ok(Some(status)) => Json(status).into_response(),
        Ok(None) => error(StatusCode::NOT_FOUND, "no such message"),
        Err(e) => broken(e),
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/v1/send", post(send).layer(DefaultBodyLimit::max(MAX_BODY)))
        .route("/v1/messages/{id}", get(status))
        .route("/health", get(|| async { "ok" }))
        .with_state(app)
}
