use std::env;
use std::net::Ipv4Addr;
use std::sync::Arc;

use base64::Engine;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use warp::Filter;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

struct Config {
    /// Todoist app client secret – used to verify webhook HMAC signatures.
    todoist_client_secret: String,
    /// Todoist API token – used for Bearer auth on outgoing REST API calls.
    todoist_api_token: String,
}

impl Config {
    fn from_env() -> Self {
        Self {
            todoist_client_secret: env::var("TODOIST_CLIENT_SECRET")
                .expect("TODOIST_CLIENT_SECRET env var must be set"),
            todoist_api_token: env::var("TODOIST_API_TOKEN")
                .expect("TODOIST_API_TOKEN env var must be set"),
        }
    }
}

// ---------------------------------------------------------------------------
// Todoist types
// ---------------------------------------------------------------------------

/// Webhook event payload sent by Todoist.
///
/// Reference: <https://developer.todoist.com/sync/v9/#webhooks>
#[derive(Debug, Deserialize)]
struct WebhookPayload {
    event_name: String,
    #[allow(dead_code)]
    user_id: u64,
    event_data: TaskData,
}

/// Task fields delivered inside `event_data`.
///
/// Only the fields we care about are listed here; unknown fields are silently
/// ignored thanks to the default serde behaviour.
#[derive(Debug, Deserialize)]
struct TaskData {
    id: String,
    content: String,
    #[allow(dead_code)]
    description: Option<String>,
    #[allow(dead_code)]
    priority: Option<u8>,
    labels: Option<Vec<String>>,
}

/// Body for POST /rest/v2/tasks/{id} – fields set to `None` are omitted from
/// the JSON payload so they remain unchanged on the Todoist side.
#[derive(Debug, Serialize)]
struct TaskUpdateRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    labels: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    priority: Option<u8>,
}

// ---------------------------------------------------------------------------
// HMAC signature verification
// ---------------------------------------------------------------------------

/// Verify the `X-Todoist-Hmac-SHA256` header value against the raw request
/// body using the app's client secret.
///
/// The header contains a **base64-encoded** HMAC-SHA256 digest.  The `hmac`
/// crate's `verify_slice` performs a **constant-time** comparison, which
/// prevents timing-based attacks.
fn verify_signature(body: &[u8], signature_b64: &str, client_secret: &str) -> bool {
    let Ok(signature_bytes) = base64::engine::general_purpose::STANDARD.decode(signature_b64)
    else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(client_secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    mac.verify_slice(&signature_bytes).is_ok()
}

// ---------------------------------------------------------------------------
// Todoist REST API client
// ---------------------------------------------------------------------------

struct TodoistClient {
    http: Client,
    api_token: String,
}

impl TodoistClient {
    fn new(api_token: String) -> Self {
        Self {
            http: Client::new(),
            api_token,
        }
    }

    /// Update a task via the Todoist REST API v2.
    ///
    /// See <https://developer.todoist.com/rest/v2/#update-a-task>
    async fn update_task(
        &self,
        task_id: &str,
        update: &TaskUpdateRequest,
    ) -> Result<(), reqwest::Error> {
        let url = format!("https://api.todoist.com/rest/v2/tasks/{task_id}");
        self.http
            .post(&url)
            .bearer_auth(&self.api_token)
            .json(update)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Business logic – customise this!
// ---------------------------------------------------------------------------

/// Process an incoming webhook event and (optionally) call the Todoist API to
/// update the task.
///
/// **This is the function you should edit** to implement your own rules.  The
/// example below adds a `"webhook-processed"` label to every newly created
/// task.
async fn process_event(
    payload: &WebhookPayload,
    client: &TodoistClient,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    log::info!(
        "event='{}' task_id='{}' content='{}'",
        payload.event_name,
        payload.event_data.id,
        payload.event_data.content,
    );

    match payload.event_name.as_str() {
        "item:added" => {
            // Example: tag newly created tasks so downstream systems know
            // the webhook has seen them.
            let mut labels = payload.event_data.labels.clone().unwrap_or_default();
            if !labels.contains(&"webhook-processed".to_string()) {
                labels.push("webhook-processed".to_string());
                let update = TaskUpdateRequest {
                    content: None,
                    description: None,
                    labels: Some(labels),
                    priority: None,
                };
                client
                    .update_task(&payload.event_data.id, &update)
                    .await?;
                log::info!("labeled task {} as webhook-processed", payload.event_data.id);
            }
        }
        "item:updated" => {
            log::info!(
                "task {} updated – content: '{}'",
                payload.event_data.id,
                payload.event_data.content,
            );
            // Add your update-handling logic here.
        }
        "item:completed" => {
            log::info!("task {} completed", payload.event_data.id);
        }
        other => {
            log::debug!("unhandled event type: {other}");
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// HTTP handler
// ---------------------------------------------------------------------------

async fn handle_webhook(
    signature: String,
    body: Bytes,
    config: Arc<Config>,
    client: Arc<TodoistClient>,
) -> Result<impl warp::Reply, warp::Rejection> {
    // 1. Verify HMAC signature
    if !verify_signature(&body, &signature, &config.todoist_client_secret) {
        log::warn!("rejected request: invalid HMAC signature");
        return Ok(warp::reply::with_status(
            "Unauthorized",
            warp::http::StatusCode::UNAUTHORIZED,
        ));
    }

    // 2. Deserialise payload
    let payload: WebhookPayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            log::error!("bad payload: {e}");
            return Ok(warp::reply::with_status(
                "Bad Request",
                warp::http::StatusCode::BAD_REQUEST,
            ));
        }
    };

    // 3. Acknowledge immediately; process in the background so Todoist does
    //    not time out waiting for a response.
    tokio::spawn(async move {
        if let Err(e) = process_event(&payload, &client).await {
            log::error!("processing failed: {e}");
        }
    });

    Ok(warp::reply::with_status("OK", warp::http::StatusCode::OK))
}

// ---------------------------------------------------------------------------
// Entrypoint
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    env_logger::init();

    let config = Arc::new(Config::from_env());
    let client = Arc::new(TodoistClient::new(config.todoist_api_token.clone()));

    // Warp filters that inject shared state into the handler.
    let config_f = {
        let config = Arc::clone(&config);
        warp::any().map(move || Arc::clone(&config))
    };
    let client_f = {
        let client = Arc::clone(&client);
        warp::any().map(move || Arc::clone(&client))
    };

    let webhook = warp::post()
        .and(warp::path("api"))
        .and(warp::path("webhook"))
        .and(warp::path::end())
        .and(warp::header::<String>("x-todoist-hmac-sha256"))
        .and(warp::body::bytes())
        .and(config_f)
        .and(client_f)
        .and_then(handle_webhook);

    // Azure Functions tells custom handlers which port to listen on.
    let port: u16 = env::var("FUNCTIONS_CUSTOMHANDLER_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);

    log::info!("listening on 127.0.0.1:{port}");
    warp::serve(webhook)
        .run((Ipv4Addr::LOCALHOST, port))
        .await;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_signature_is_accepted() {
        let secret = "test_secret";
        let body = b"hello world";

        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body);
        let sig = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());

        assert!(verify_signature(body, &sig, secret));
    }

    #[test]
    fn wrong_signature_is_rejected() {
        assert!(!verify_signature(b"body", "badsig==", "secret"));
    }

    #[test]
    fn tampered_body_is_rejected() {
        let secret = "test_secret";
        let body = b"original";

        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body);
        let sig = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());

        assert!(!verify_signature(b"tampered", &sig, secret));
    }
}
