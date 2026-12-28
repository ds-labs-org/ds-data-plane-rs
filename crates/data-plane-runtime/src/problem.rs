//! Every answer other than *done*: a problem document (RFC 9457).

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

use crate::Refusal;

/// Every code, with its status.
pub const CODES: [(&str, u16); 13] = [
    ("request-invalid", 400),
    ("version-not-served", 409),
    ("input-refused", 422),
    ("business-error", 422),
    ("key-reused", 422),
    ("in-progress", 409),
    ("tool-unavailable", 502),
    ("outcome-unknown", 504),
    ("token-refused", 401),
    ("policy-refused", 403),
    ("mandate-required", 403),
    ("mandate-refused", 403),
    ("cannot-verify", 503),
];

/// What became of the tool, in this try only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    NotDone,
    Unknown,
}

#[derive(Debug)]
pub struct Problem {
    pub code: &'static str,
    status: u16,
    outcome: Outcome,
    title: &'static str,
    /// `detail`, `served`, `errors`, `error` or `needs`.
    members: Map<String, Value>,
}

impl Problem {
    fn new(code: &'static str, outcome: Outcome, title: &'static str) -> Self {
        let status = CODES.iter().find(|(c, _)| *c == code);
        Self {
            code,
            status: status.map_or(500, |(_, status)| *status),
            outcome,
            title,
            members: Map::new(),
        }
    }

    fn with(mut self, member: &str, value: impl Into<Value>) -> Self {
        self.members.insert(member.into(), value.into());
        self
    }

    pub fn request_invalid(detail: impl Into<String>) -> Self {
        let title = "The request can't be read";
        Self::new("request-invalid", Outcome::NotDone, title).with("detail", detail.into())
    }

    pub fn version_not_served(served: Vec<Value>) -> Self {
        let title = "This version or contract isn't served";
        Self::new("version-not-served", Outcome::NotDone, title).with("served", served)
    }

    pub fn input_refused(errors: Vec<Value>) -> Self {
        let title = "The input is refused";
        Self::new("input-refused", Outcome::NotDone, title).with("errors", errors)
    }

    pub fn business(code: String, message: String) -> Self {
        let title = "The tool said no";
        Self::new("business-error", Outcome::NotDone, title)
            .with("error", json!({ "code": code, "message": message }))
    }

    pub fn key_reused() -> Self {
        let title = "The key was used for another call";
        Self::new("key-reused", Outcome::NotDone, title)
    }

    pub fn in_progress() -> Self {
        let title = "The first call is still running";
        Self::new("in-progress", Outcome::Unknown, title)
    }

    pub fn unavailable(detail: impl Into<String>) -> Self {
        let title = "The tool wasn't reached";
        Self::new("tool-unavailable", Outcome::NotDone, title).with("detail", detail.into())
    }

    pub fn unknown(detail: impl Into<String>) -> Self {
        let title = "The tool may have acted";
        Self::new("outcome-unknown", Outcome::Unknown, title).with("detail", detail.into())
    }
}

impl From<Refusal> for Problem {
    fn from(refusal: Refusal) -> Self {
        let refused = |code, title| Self::new(code, Outcome::NotDone, title);
        let (problem, reason) = match refusal {
            Refusal::Token(reason) => (
                refused("token-refused", "The access token is refused"),
                reason,
            ),
            Refusal::Policy(reason) => (
                refused("policy-refused", "The policy refuses this call"),
                reason,
            ),
            Refusal::MandateRequired { needs, reason } => (
                refused("mandate-required", "A mandate is needed").with("needs", needs),
                reason,
            ),
            Refusal::Mandate(reason) => {
                (refused("mandate-refused", "A mandate is refused"), reason)
            }
            Refusal::CannotVerify(reason) => (
                refused("cannot-verify", "The access can't be verified now"),
                reason,
            ),
        };
        // Told to the log, not to the caller.
        tracing::warn!(code = problem.code, reason, "call refused");
        problem
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let mut body = json!({
            "type": "about:blank",
            "status": self.status,
            "title": self.title,
            "code": self.code,
            "outcome": match self.outcome {
                Outcome::NotDone => "not-done",
                Outcome::Unknown => "unknown",
            },
        });
        for (member, value) in self.members {
            body[member] = value;
        }
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut response = (status, body.to_string()).into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        match self.code {
            "token-refused" => {
                headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            }
            "in-progress" => {
                headers.insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
            }
            _ => {}
        }
        response
    }
}
