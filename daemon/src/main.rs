mod core;
mod store;

use crate::core::*;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

struct App {
    table: Mutex<Table>,
    enforce: AtomicBool,
    blockfile: String,
}

type Shared = Arc<App>;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn env(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn header<'a>(h: &'a HeaderMap, k: &str) -> &'a str {
    h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("")
}

/// Dipanggil Nginx lewat auth_request. Selalu 200; rute ada di header.
async fn decide(State(app): State<Shared>, h: HeaderMap) -> (StatusCode, [(&'static str, &'static str); 1]) {
    let ip = header(&h, "x-real-ip");
    let ua = header(&h, "user-agent");
    let uri = header(&h, "x-original-uri");
    let path = uri.split('?').next().unwrap_or("");
    let id = session_id(ip, ua);
    let t = now();
    let mut table = app.table.lock().unwrap_or_else(|e| e.into_inner());
    for s in ua_signals(ua) {
        table.signal(&id, s, t);
    }
    if is_decoy_path(path) {
        table.signal(&id, Signal::DecoyPath, t);
    }
    let level = table.explain(&id, ip, t).level;
    let enforce = app.enforce.load(Ordering::Relaxed);
    if enforce && level == Level::Block {
        table.blocked_hit(&id, t);
    }
    let route = match level {
        Level::Block if enforce => "block",
        _ if is_decoy_path(path) => "decoy",
        Level::Divert if enforce => "maze",
        Level::Slow if enforce => "slow",
        _ => "real",
    };
    (StatusCode::OK, [("x-d2-route", route)])
}

/// Satu baris log JSON dari Nginx atau umpan.
#[derive(Deserialize)]
struct Line {
    ip: String,
    #[serde(default)]
    ua: String,
    #[serde(default)]
    status: u16,
    #[serde(default)]
    canary: bool,
    #[serde(default)]
    auth: String,
}

/// Baris log Cowrie yang relevan.
#[derive(Deserialize)]
struct Cowrie {
    eventid: String,
    src_ip: String,
}

fn ingest(table: &mut Table, raw: &str, t: u64) {
    if let Ok(c) = serde_json::from_str::<Cowrie>(raw) {
        if c.eventid.starts_with("cowrie.login.") {
            table.signal(&session_id(&c.src_ip, "ssh"), Signal::SshLogin, t);
        }
        return;
    }
    let Ok(l) = serde_json::from_str::<Line>(raw) else { return };
    let id = session_id(&l.ip, &l.ua);
    if l.canary {
        table.signal(&id, Signal::Canary, t);
    }
    if l.auth == "1" {
        table.authenticated(&id, t);
    }
    match l.status {
        404 => table.miss(&id, t),
        429 => table.limited(&id, t),
        _ => {}
    }
}

/// Ikuti berkas log. Baca per potongan agar memori terbatas; tahan rotasi.
async fn tail(app: Shared, path: String) {
    let mut pos = tokio::fs::metadata(&path).await.map_or(0, |m| m.len());
    let mut rest: Vec<u8> = Vec::new();
    let mut behind = false;
    loop {
        // Selama masih tertinggal, lanjut membaca tanpa jeda.
        if behind {
            tokio::task::yield_now().await;
        } else {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        behind = false;
        let Ok(mut f) = tokio::fs::File::open(&path).await else { continue };
        let len = f.metadata().await.map_or(0, |m| m.len());
        if len < pos {
            pos = 0;
            rest.clear();
        }
        if f.seek(std::io::SeekFrom::Start(pos)).await.is_err() {
            continue;
        }
        let mut chunk = Vec::new();
        if f.take(1 << 20).read_to_end(&mut chunk).await.is_err() {
            continue;
        }
        pos += chunk.len() as u64;
        behind = chunk.len() == 1 << 20;
        rest.extend(chunk);
        let Some(end) = rest.iter().rposition(|b| *b == b'\n') else {
            if rest.len() > 1 << 16 {
                rest.clear();
            }
            continue;
        };
        let done: Vec<u8> = rest.drain(..=end).collect();
        let mut table = app.table.lock().unwrap_or_else(|e| e.into_inner());
        for line in String::from_utf8_lossy(&done).lines() {
            ingest(&mut table, line, now());
        }
    }
}

async fn reload_params(app: Shared, path: String) {
    loop {
        if let Ok(raw) = tokio::fs::read_to_string(&path).await {
            if let Ok(p) = serde_json::from_str::<Params>(&raw) {
                app.table.lock().unwrap_or_else(|e| e.into_inner()).params = p.clamped();
            }
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

/// Simpan kejadian tiap 2 detik; keadaan sesi hanya bila berubah.
async fn persist(app: Shared, mut db: store::Store) {
    let mut tick = 0u64;
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        tick += 1;
        write_drops(&app);
        let (events, sessions) = {
            let mut table = app.table.lock().unwrap_or_else(|e| e.into_inner());
            let snap = (tick.is_multiple_of(5) && table.changed).then(|| table.snapshot());
            (table.take_events(), snap)
        };
        for e in &events {
            println!("{}", serde_json::to_string(e).unwrap_or_default());
        }
        if events.is_empty() && sessions.is_none() {
            continue;
        }
        let done = tokio::task::spawn_blocking(move || {
            let r = db.write(&events, sessions.as_deref(), now());
            (db, r)
        })
        .await;
        match done {
            Ok((back, r)) => {
                db = back;
                if let Err(e) = r {
                    eprintln!("gagal menyimpan: {e}");
                }
            }
            Err(e) => return eprintln!("penyimpanan berhenti: {e}"),
        }
    }
}

/// Daftar IP untuk pembantu nftables. Daemon sendiri tidak punya hak mengubah firewall.
fn write_drops(app: &App) {
    let drops = {
        let mut table = app.table.lock().unwrap_or_else(|e| e.into_inner());
        if !table.drops_changed {
            return;
        }
        table.drops()
    };
    let tmp = format!("{}.tmp", app.blockfile);
    let done = serde_json::to_vec(&drops)
        .map_err(std::io::Error::other)
        .and_then(|b| std::fs::write(&tmp, b))
        .and_then(|()| std::fs::rename(&tmp, &app.blockfile));
    if let Err(e) = done {
        eprintln!("gagal menulis daftar blokir: {e}");
    }
}

/// Tombol darurat: observe juga mengosongkan daftar blokir IP.
async fn set_mode(State(app): State<Shared>, Path(mode): Path<String>) -> StatusCode {
    let enforce = match mode.as_str() {
        "enforce" => true,
        "observe" => false,
        _ => return StatusCode::BAD_REQUEST,
    };
    app.enforce.store(enforce, Ordering::Relaxed);
    if !enforce {
        app.table.lock().unwrap_or_else(|e| e.into_inner()).clear_drops();
    }
    write_drops(&app);
    StatusCode::OK
}

async fn status(State(app): State<Shared>) -> Json<serde_json::Value> {
    let table = app.table.lock().unwrap_or_else(|e| e.into_inner());
    Json(serde_json::json!({
        "mode": if app.enforce.load(Ordering::Relaxed) { "enforce" } else { "observe" },
        "sessions": table.len(),
        "params_version": table.params.version,
    }))
}

async fn sessions(State(app): State<Shared>) -> Json<Vec<Explain>> {
    let table = app.table.lock().unwrap_or_else(|e| e.into_inner());
    let t = now();
    let mut all: Vec<Explain> = table.ids().iter()
        .map(|id| table.explain(id, ip_of(id), t))
        .filter(|e| e.score > 0)
        .collect();
    all.sort_by_key(|a| std::cmp::Reverse(a.score));
    all.truncate(100);
    Json(all)
}

async fn explain(State(app): State<Shared>, Path(id): Path<String>) -> Json<Explain> {
    let table = app.table.lock().unwrap_or_else(|e| e.into_inner());
    Json(table.explain(&id, ip_of(&id), now()))
}

async fn unblock(State(app): State<Shared>, Path(id): Path<String>) -> StatusCode {
    let mut table = app.table.lock().unwrap_or_else(|e| e.into_inner());
    let found = table.forget(&id);
    drop(table);
    write_drops(&app);
    if found { StatusCode::OK } else { StatusCode::NOT_FOUND }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let allow = env("D2_ALLOW", "127.0.0.1").split(',').map(|s| s.trim().to_string()).collect();
    let app: Shared = Arc::new(App {
        table: Mutex::new(Table::new(20_000, allow, Params::default())),
        enforce: AtomicBool::new(env("D2_MODE", "observe") == "enforce"),
        blockfile: env("D2_BLOCKFILE", "/var/lib/d2/block.json"),
    });
    if let Ok(raw) = std::fs::read_to_string(&app.blockfile) {
        if let Ok(all) = serde_json::from_str(&raw) {
            app.table.lock().unwrap_or_else(|e| e.into_inner()).restore_drops(all);
        }
    }

    // Gagal membuka database tidak boleh menghentikan pertahanan.
    match store::Store::open(&env("D2_DB", "/var/lib/d2/d2.db")) {
        Ok(db) => {
            let rows = db.load().unwrap_or_default();
            let mut table = app.table.lock().unwrap_or_else(|e| e.into_inner());
            for (id, data) in rows {
                table.restore(id, &data);
            }
            drop(table);
            tokio::spawn(persist(app.clone(), db));
        }
        Err(e) => eprintln!("berjalan tanpa penyimpanan: {e}"),
    }
    for log in env("D2_LOGS", "/var/log/d2/access.jsonl,/var/log/d2/decoy.jsonl").split(',') {
        tokio::spawn(tail(app.clone(), log.to_string()));
    }
    tokio::spawn(reload_params(app.clone(), env("D2_PARAMS", "/var/lib/d2/params.json")));

    // Antarmuka operator hanya lewat unix socket, tidak lewat jaringan.
    let sock = env("D2_SOCKET", "/run/d2/admin.sock");
    let _ = std::fs::remove_file(&sock);
    let admin = tokio::net::UnixListener::bind(&sock)?;
    std::fs::set_permissions(&sock, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    let admin_router = Router::new()
        .route("/status", get(status))
        .route("/sessions", get(sessions))
        .route("/explain/{id}", get(explain))
        .route("/unblock/{id}", post(unblock))
        .route("/mode/{mode}", post(set_mode))
        .with_state(app.clone());
    tokio::spawn(async move { axum::serve(admin, admin_router).await });

    let public = tokio::net::TcpListener::bind(env("D2_LISTEN", "127.0.0.1:7700")).await?;
    let router = Router::new().route("/decide", get(decide)).with_state(app);
    axum::serve(public, router).await?;
    Ok(())
}
