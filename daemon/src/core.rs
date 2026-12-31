//! Skor, tingkat, dan tabel sesi. Tanpa I/O supaya mudah diuji.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    Canary,
    DecoyPath,
    SshLogin,
    Scanner,
    Headless,
    Burst404,
    RateLimit,
}

impl Signal {
    fn family(self) -> u8 {
        match self {
            Signal::Canary | Signal::DecoyPath | Signal::SshLogin => 0,
            Signal::Scanner | Signal::Headless => 1,
            Signal::Burst404 | Signal::RateLimit => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    #[default]
    Watch,
    Slow,
    Divert,
    Block,
}

/// Parameter yang boleh diubah kalibrasi. Batas keras ada di `clamped`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Params {
    pub version: u64,
    pub canary: u32,
    pub decoy_path: u32,
    pub ssh_login: u32,
    pub scanner: u32,
    pub headless: u32,
    pub burst_404: u32,
    pub rate_limit: u32,
    pub slow_at: u32,
    pub divert_at: u32,
    pub block_at: u32,
}

impl Default for Params {
    fn default() -> Self {
        Self { version: 0, canary: 80, decoy_path: 40, ssh_login: 40, scanner: 30, headless: 20,
               burst_404: 20, rate_limit: 20, slow_at: 30, divert_at: 60, block_at: 100 }
    }
}

impl Params {
    /// Berkas parameter dari Python tidak dipercaya begitu saja.
    pub fn clamped(mut self) -> Self {
        self.canary = self.canary.clamp(60, 100);
        self.decoy_path = self.decoy_path.clamp(20, 60);
        self.ssh_login = self.ssh_login.clamp(20, 60);
        self.scanner = self.scanner.clamp(10, 45);
        self.headless = self.headless.clamp(5, 30);
        self.burst_404 = self.burst_404.clamp(5, 30);
        self.rate_limit = self.rate_limit.clamp(5, 30);
        self.slow_at = self.slow_at.clamp(20, 45);
        self.divert_at = self.divert_at.clamp(50, 80);
        self.block_at = self.block_at.clamp(90, 150);
        self
    }

    fn weight(&self, s: Signal) -> u32 {
        match s {
            Signal::Canary => self.canary,
            Signal::DecoyPath => self.decoy_path,
            Signal::SshLogin => self.ssh_login,
            Signal::Scanner => self.scanner,
            Signal::Headless => self.headless,
            Signal::Burst404 => self.burst_404,
            Signal::RateLimit => self.rate_limit,
        }
    }
}

/// Sinyal dihitung penuh selama jendela ini, lalu hilang.
pub const WINDOW_SECS: u64 = 1800;
const BURST_404_COUNT: usize = 10;
const BURST_404_SECS: u64 = 60;
/// Jumlah jawaban 429 per menit yang dianggap menabrak batas terus.
const LIMITED_COUNT: usize = 10;
/// Request yang masih datang saat sudah diblokir sebelum IP dibuang.
const HITS_BEFORE_DROP: u32 = 20;
const DROP_TTLS: [u64; 3] = [900, 3600, 86400];
const MAX_DROPS: usize = 4096;
const FORGET_DROP_SECS: u64 = 7 * 86400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Drop {
    pub ip: String,
    pub until: u64,
    pub offenses: usize,
}

#[derive(Default, Serialize, Deserialize)]
struct Session {
    #[serde(default)]
    level: Level,
    signals: BTreeMap<Signal, u64>,
    misses: Vec<u64>,
    #[serde(default)]
    limited: Vec<u64>,
    #[serde(default)]
    auth_at: u64,
    #[serde(default)]
    flagged: bool,
    #[serde(default)]
    blocked_hits: u32,
    seen: u64,
}

pub struct Table {
    sessions: HashMap<String, Session>,
    cap: usize,
    allow: Vec<String>,
    pub params: Params,
    events: Vec<Event>,
    pub changed: bool,
    drops: BTreeMap<String, Drop>,
    pub drops_changed: bool,
}

/// Perubahan tingkat atau sentuhan canary, untuk ditinjau dan diberitahukan.
#[derive(Debug, Serialize)]
pub struct Event {
    pub ts: u64,
    pub session: String,
    pub kind: &'static str,
    pub level: Level,
    pub score: u32,
    pub signals: Vec<Signal>,
}

const MAX_PENDING: usize = 1000;
/// Cadangan untuk canary dan blokir, agar banjir kejadian ringan tidak menggesernya.
const MAX_PENDING_URGENT: usize = 2000;

#[derive(Serialize)]
pub struct Explain {
    pub id: String,
    pub score: u32,
    pub level: Level,
    pub signals: Vec<(Signal, u32)>,
    pub authenticated: bool,
}

impl Table {
    pub fn new(cap: usize, allow: Vec<String>, params: Params) -> Self {
        Self { sessions: HashMap::new(), cap: cap.max(1), allow, params, events: Vec::new(), changed: false,
               drops: BTreeMap::new(), drops_changed: false }
    }

    fn touch(&mut self, id: &str, now: u64) -> &mut Session {
        if !self.sessions.contains_key(id) && self.sessions.len() >= self.cap {
            // Buang yang paling lama diam, utamakan yang belum punya sinyal,
            // supaya banjir sesi kosong tidak menghapus catatan penyerang.
            let victim = self.sessions.iter()
                .min_by_key(|(_, s)| (!s.signals.is_empty(), s.seen))
                .map(|(k, _)| k.clone());
            if let Some(k) = victim {
                self.sessions.remove(&k);
            }
        }
        let s = self.sessions.entry(id.to_string()).or_default();
        s.seen = now;
        s
    }

    pub fn signal(&mut self, id: &str, sig: Signal, now: u64) {
        let fresh = self.touch(id, now).signals.insert(sig, now)
            .is_none_or(|t| now.saturating_sub(t) >= WINDOW_SECS);
        self.changed = true;
        self.record(id, now, fresh && sig == Signal::Canary);
    }

    fn record(&mut self, id: &str, now: u64, canary: bool) {
        let e = self.explain(id, ip_of(id), now);
        let Some(s) = self.sessions.get_mut(id) else { return };
        // Sesi login yang skornya tinggi tidak ditindak, tetapi operator diberi tahu.
        let suspicious = e.authenticated && e.score >= self.params.divert_at && !s.flagged;
        s.flagged |= suspicious;
        let rose = e.level as u8 > s.level as u8;
        s.level = e.level;
        let room = if canary || suspicious || (rose && e.level == Level::Block) {
            MAX_PENDING_URGENT
        } else {
            MAX_PENDING
        };
        if (rose || canary || suspicious) && self.events.len() < room {
            self.events.push(Event {
                ts: now,
                session: e.id,
                kind: if canary { "canary" } else if suspicious { "auth_suspicious" } else { "level" },
                level: e.level,
                score: e.score,
                signals: e.signals.into_iter().map(|(s, _)| s).collect(),
            });
        }
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    pub fn snapshot(&mut self) -> Vec<(String, String)> {
        self.changed = false;
        self.sessions.iter()
            .filter(|(_, s)| !s.signals.is_empty() || s.auth_at > 0)
            .filter_map(|(k, s)| Some((k.clone(), serde_json::to_string(s).ok()?)))
            .collect()
    }

    pub fn restore(&mut self, id: String, data: &str) {
        if self.sessions.len() < self.cap {
            if let Ok(s) = serde_json::from_str(data) {
                self.sessions.insert(id, s);
            }
        }
    }

    pub fn miss(&mut self, id: &str, now: u64) {
        let s = self.touch(id, now);
        s.misses.retain(|t| now.saturating_sub(*t) < BURST_404_SECS);
        if s.misses.len() < BURST_404_COUNT {
            s.misses.push(now);
        }
        if s.misses.len() >= BURST_404_COUNT {
            self.signal(id, Signal::Burst404, now);
        }
    }

    /// Aplikasi asli menyatakan sesi ini sudah login.
    pub fn authenticated(&mut self, id: &str, now: u64) {
        self.touch(id, now).auth_at = now;
        self.changed = true;
    }

    pub fn limited(&mut self, id: &str, now: u64) {
        let s = self.touch(id, now);
        s.limited.retain(|t| now.saturating_sub(*t) < BURST_404_SECS);
        if s.limited.len() < LIMITED_COUNT {
            s.limited.push(now);
        }
        if s.limited.len() >= LIMITED_COUNT {
            self.signal(id, Signal::RateLimit, now);
        }
    }

    /// Dipanggil saat request dijawab 429 blokir. Buang IP adalah langkah terakhir.
    pub fn blocked_hit(&mut self, id: &str, now: u64) {
        let s = self.touch(id, now);
        s.blocked_hits += 1;
        if s.blocked_hits < HITS_BEFORE_DROP {
            return;
        }
        s.blocked_hits = 0;
        let ip = ip_of(id).to_string();
        // Satu IP bisa dipakai banyak orang: jangan buang bila ada yang sedang login.
        let shared = self.sessions.iter().any(|(k, s)| {
            ip_of(k) == ip && s.auth_at > 0 && now.saturating_sub(s.auth_at) < WINDOW_SECS
        });
        if shared || self.allow.contains(&ip) {
            return;
        }
        self.drops.retain(|_, d| now.saturating_sub(d.until) < FORGET_DROP_SECS);
        if self.drops.len() >= MAX_DROPS && !self.drops.contains_key(&ip) {
            return;
        }
        let d = self.drops.entry(ip.clone()).or_insert(Drop { ip: ip.clone(), until: 0, offenses: 0 });
        if d.until > now {
            return;
        }
        d.until = now + DROP_TTLS[d.offenses.min(DROP_TTLS.len() - 1)];
        d.offenses += 1;
        let until = d.until;
        self.drops_changed = true;
        if self.events.len() < MAX_PENDING_URGENT {
            let e = self.explain(id, &ip, now);
            self.events.push(Event {
                ts: until, session: e.id, kind: "drop", level: e.level, score: e.score,
                signals: e.signals.into_iter().map(|(s, _)| s).collect(),
            });
            if let Some(last) = self.events.last_mut() {
                last.ts = now;
            }
        }
    }

    pub fn drops(&mut self) -> Vec<Drop> {
        self.drops_changed = false;
        self.drops.values().cloned().collect()
    }

    pub fn restore_drops(&mut self, all: Vec<Drop>) {
        self.drops = all.into_iter().take(MAX_DROPS).map(|d| (d.ip.clone(), d)).collect();
    }

    pub fn clear_drops(&mut self) {
        self.drops.clear();
        self.drops_changed = true;
    }

    pub fn explain(&self, id: &str, ip: &str, now: u64) -> Explain {
        let signals: Vec<(Signal, u32)> = self.sessions.get(id)
            .map(|s| s.signals.iter()
                .filter(|(_, t)| now.saturating_sub(**t) < WINDOW_SECS)
                .map(|(k, _)| (*k, self.params.weight(*k)))
                .collect())
            .unwrap_or_default();
        let score: u32 = signals.iter().map(|(_, w)| w).sum();
        let mut families: Vec<u8> = signals.iter().map(|(s, _)| s.family()).collect();
        families.sort_unstable();
        families.dedup();
        let p = &self.params;
        let authenticated = self.sessions.get(id)
            .is_some_and(|s| s.auth_at > 0 && now.saturating_sub(s.auth_at) < WINDOW_SECS);
        let hammering = signals.iter().any(|(s, _)| *s == Signal::RateLimit);
        // Pengguna yang sudah login tidak pernah dialihkan atau diblokir otomatis.
        let level = if authenticated || self.allow.iter().any(|a| a == ip) {
            Level::Watch
        } else if (score >= p.block_at && families.len() >= 2) || (score >= p.divert_at && hammering) {
            Level::Block
        } else if score >= p.divert_at {
            Level::Divert
        } else if score >= p.slow_at {
            Level::Slow
        } else {
            Level::Watch
        };
        Explain { id: id.to_string(), score, level, signals, authenticated }
    }

    pub fn forget(&mut self, id: &str) -> bool {
        self.changed = true;
        self.drops_changed |= self.drops.remove(ip_of(id)).is_some();
        self.sessions.remove(id).is_some()
    }

    pub fn ids(&self) -> Vec<String> {
        self.sessions.keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }
}

/// Identitas sesi fase 0: IP asli + sidik jari User-Agent (FNV-1a).
pub fn session_id(ip: &str, ua: &str) -> String {
    let h = ua.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ b as u64).wrapping_mul(0x100000001b3)
    });
    format!("{ip}-{h:016x}")
}

pub fn ip_of(id: &str) -> &str {
    id.rsplit_once('-').map_or(id, |(ip, _)| ip)
}

pub const DECOY_PREFIXES: &[&str] = &["/.env", "/.git/", "/backup/", "/internal/", "/wp-admin", "/phpmyadmin"];

pub fn is_decoy_path(path: &str) -> bool {
    DECOY_PREFIXES.iter().any(|p| path.starts_with(p))
}

const SCANNER_AGENTS: &[&str] = &["nuclei", "sqlmap", "nmap", "httpx", "katana", "ffuf", "dalfox", "nikto"];

pub fn ua_signals(ua: &str) -> Vec<Signal> {
    let low = ua.to_ascii_lowercase();
    let mut out = Vec::new();
    if SCANNER_AGENTS.iter().any(|s| low.contains(s)) {
        out.push(Signal::Scanner);
    }
    if low.contains("headlesschrome") {
        out.push(Signal::Headless);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> Table {
        Table::new(100, vec!["10.0.0.9".into()], Params::default())
    }

    #[test]
    fn every_level_is_reachable() {
        let mut t = table();
        let id = "1.2.3.4-a";
        let level = |t: &Table| t.explain(id, "1.2.3.4", 10).level;
        assert_eq!(level(&t), Level::Watch);
        t.signal(id, Signal::Scanner, 1);
        assert_eq!(level(&t), Level::Slow);
        t.signal(id, Signal::DecoyPath, 2);
        assert_eq!(level(&t), Level::Divert);
        t.signal(id, Signal::Headless, 3);
        t.signal(id, Signal::Burst404, 4);
        assert_eq!(level(&t), Level::Block);
    }

    #[test]
    fn one_family_never_blocks() {
        let mut t = table();
        t.signal("x-a", Signal::Canary, 1);
        t.signal("x-a", Signal::DecoyPath, 1);
        assert_eq!(t.explain("x-a", "x", 2).level, Level::Divert);
    }

    #[test]
    fn allowlist_stays_watch() {
        let mut t = table();
        t.signal("k", Signal::Canary, 1);
        t.signal("k", Signal::Scanner, 1);
        assert_eq!(t.explain("k", "10.0.0.9", 2).level, Level::Watch);
    }

    #[test]
    fn repeats_do_not_stack_and_signals_expire() {
        let mut t = table();
        t.signal("k", Signal::Scanner, 1);
        t.signal("k", Signal::Scanner, 2);
        assert_eq!(t.explain("k", "k", 3).score, 30);
        assert_eq!(t.explain("k", "k", 2 + WINDOW_SECS).score, 0);
    }

    #[test]
    fn flood_is_bounded_and_keeps_attackers() {
        let mut t = Table::new(50, vec![], Params::default());
        t.signal("bad", Signal::Canary, 1);
        for i in 0..1000 {
            t.miss(&format!("s{i}"), 2 + i);
        }
        assert_eq!(t.len(), 50);
        assert_eq!(t.explain("bad", "bad", 5).score, 80);
    }

    #[test]
    fn burst_404_needs_ten_within_a_minute() {
        let mut t = table();
        for i in 0..9 {
            t.miss("k", i);
        }
        assert_eq!(t.explain("k", "k", 9).score, 0);
        t.miss("k", 9);
        assert_eq!(t.explain("k", "k", 10).score, 20);
    }

    #[test]
    fn events_on_rise_only_and_state_survives_restart() {
        let mut t = table();
        t.signal("1.1.1.1-a", Signal::Canary, 1);
        t.signal("1.1.1.1-a", Signal::Canary, 2);
        t.signal("1.1.1.1-a", Signal::DecoyPath, 3);
        let ev = t.take_events();
        assert_eq!(ev.len(), 1);
        assert_eq!((ev[0].kind, ev[0].level), ("canary", Level::Divert));
        let mut again = table();
        for (id, data) in t.snapshot() {
            again.restore(id, &data);
        }
        assert_eq!(again.explain("1.1.1.1-a", "1.1.1.1", 4).score, 120);
    }

    #[test]
    fn logged_in_user_is_never_acted_on_but_is_reported() {
        let mut t = table();
        t.authenticated("u-a", 1);
        t.signal("u-a", Signal::DecoyPath, 2);
        t.signal("u-a", Signal::Scanner, 3);
        t.signal("u-a", Signal::Headless, 4);
        assert_eq!(t.explain("u-a", "u", 5).level, Level::Watch);
        assert_eq!(t.take_events().iter().filter(|e| e.kind == "auth_suspicious").count(), 1);
        assert_eq!(t.explain("u-a", "u", 1 + WINDOW_SECS).level, Level::Divert);
    }

    #[test]
    fn hammering_while_diverted_blocks() {
        let mut t = table();
        t.signal("h-a", Signal::Canary, 1);
        for i in 0..10 {
            t.limited("h-a", 2 + i);
        }
        assert_eq!(t.explain("h-a", "h", 20).level, Level::Block);
    }

    #[test]
    fn drop_escalates_and_spares_shared_ip() {
        let mut t = table();
        let hit = |t: &mut Table, id: &str, now| (0..20).for_each(|_| t.blocked_hit(id, now));
        hit(&mut t, "9.9.9.9-a", 100);
        assert_eq!(t.drops()[0].until, 1000);
        hit(&mut t, "9.9.9.9-a", 2000);
        assert_eq!(t.drops()[0].until, 5600);
        t.authenticated("8.8.8.8-member", 100);
        hit(&mut t, "8.8.8.8-a", 100);
        hit(&mut t, "10.0.0.9-a", 100);
        assert_eq!(t.drops().len(), 1);
        t.forget("9.9.9.9-a");
        assert!(t.drops().is_empty());
    }

    #[test]
    fn flood_of_minor_events_does_not_hide_a_canary() {
        let mut t = Table::new(5000, vec![], Params::default());
        for i in 0..3000 {
            t.signal(&format!("{i}-a"), Signal::Scanner, 1);
        }
        t.signal("late-a", Signal::Canary, 2);
        assert!(t.take_events().iter().any(|e| e.kind == "canary"));
    }

    #[test]
    fn hostile_params_are_clamped() {
        let p = Params { canary: 0, block_at: 1, divert_at: 9999, ..Default::default() }.clamped();
        assert_eq!((p.canary, p.block_at, p.divert_at), (60, 90, 80));
    }
}
