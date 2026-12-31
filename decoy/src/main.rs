mod maze;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

const MAX_SLOW: usize = 64;
const MAX_LOG: u64 = 20 * 1024 * 1024;

struct App {
    seed: String,
    log: String,
    log_lock: Mutex<()>,
    slow: Semaphore,
    counter: AtomicU64,
}

/// Jeda acak 100-1500 ms, tidak bergantung pada ukuran halaman (R12).
fn jitter(n: u64) -> u64 {
    let mut x = n ^ SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    100 + x % 1400
}

fn log_line(app: &App, line: &str) {
    let _g = app.log_lock.lock().unwrap_or_else(|e| e.into_inner());
    if std::fs::metadata(&app.log).is_ok_and(|m| m.len() > MAX_LOG) {
        let _ = std::fs::rename(&app.log, format!("{}.1", app.log));
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&app.log) {
        let _ = writeln!(f, "{line}");
    }
}

fn cut(s: &str) -> String {
    s.chars().take(512).collect()
}

async fn serve(State(app): State<Arc<App>>, uri: Uri, h: HeaderMap) -> Response {
    let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("");
    let key = maze::canary(&app.seed);
    let used = get("authorization").contains(&key)
        || get("x-api-key").contains(&key)
        || uri.query().is_some_and(|q| q.contains(&key));
    if used {
        let line = serde_json::json!({"ip": get("x-real-ip"), "ua": get("user-agent"),
            "path": cut(uri.path()), "canary": true});
        log_line(&app, &line.to_string());
    }
    // Saat slot jeda habis, jawab langsung: tarpit tidak boleh menguras server.
    if let Ok(_slot) = app.slow.try_acquire() {
        let n = app.counter.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(jitter(n))).await;
    }
    let path = uri.path();
    let (kind, body) = if path == "/.env" {
        ("text/plain; charset=utf-8", maze::env_file(&app.seed))
    } else {
        ("text/html; charset=utf-8", maze::page(&app.seed, path))
    };
    (StatusCode::OK, [(header::CONTENT_TYPE, kind)], body).into_response()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let seed = std::env::var("D2_SEED").unwrap_or_default();
    if seed.len() < 32 {
        return Err("D2_SEED wajib, minimal 32 karakter (jalankan deploy/init.sh)".into());
    }
    let sock = std::env::var("D2_DECOY_SOCKET").unwrap_or_else(|_| "/run/d2/decoy.sock".into());
    let app = Arc::new(App {
        seed,
        log: std::env::var("D2_DECOY_LOG").unwrap_or_else(|_| "/var/log/d2/decoy.jsonl".into()),
        log_lock: Mutex::new(()),
        slow: Semaphore::new(MAX_SLOW),
        counter: AtomicU64::new(0),
    });
    let _ = std::fs::remove_file(&sock);
    let listener = tokio::net::UnixListener::bind(&sock)?;
    std::fs::set_permissions(&sock, std::os::unix::fs::PermissionsExt::from_mode(0o666))?;
    axum::serve(listener, Router::new().fallback(serve).with_state(app)).await?;
    Ok(())
}
