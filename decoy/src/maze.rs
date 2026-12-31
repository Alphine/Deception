//! Halaman umpan deterministik: seed + path menentukan isi.
//! Path sama selalu sama (R5), path beda selalu beda (R11),
//! dan tidak ada teks yang ditujukan ke agen AI (R13).

use sha2::{Digest, Sha256};

const AREAS: &[&str] = &["billing", "reports", "users", "exports", "audit", "archive", "jobs", "settings"];
const NOUNS: &[&str] = &["invoice", "session", "ledger", "batch", "profile", "ticket", "snapshot", "policy"];

fn digest(seed: &str, path: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(seed.as_bytes());
    h.update([0]);
    h.update(path.as_bytes());
    h.finalize().into()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Canary unik per pemasangan. Tidak berlaku di sistem mana pun.
pub fn canary(seed: &str) -> String {
    format!("sk_live_{}", hex(&digest(seed, "\0canary")[..16]))
}

pub fn env_file(seed: &str) -> String {
    let d = digest(seed, "\0env");
    format!("APP_ENV=production\nAPI_BASE=/internal/api\nDB_HOST=db-{}.internal\nAPI_KEY={}\n", hex(&d[..2]), canary(seed))
}

pub fn page(seed: &str, path: &str) -> String {
    let d = digest(seed, path);
    let title = format!("{} {}", AREAS[d[0] as usize % AREAS.len()], NOUNS[d[1] as usize % NOUNS.len()]);
    let base = path.trim_end_matches('/');
    let base = if base.starts_with("/internal") { base } else { "/internal" };
    // Kedalaman dibatasi agar URL tidak tumbuh tanpa akhir.
    // Path datang dari penyerang: hanya karakter aman yang boleh masuk ke HTML.
    let safe = base.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-_".contains(&b));
    let base = if safe && base.len() <= 120 { base } else { "/internal" };
    let mut rows = String::new();
    let mut links = String::new();
    for i in 0..(3 + d[2] % 6) {
        let r = digest(seed, &format!("{path}\0{i}"));
        rows.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            hex(&r[..4]), NOUNS[r[4] as usize % NOUNS.len()], u16::from_be_bytes([r[5], r[6]])));
        links.push_str(&format!("<li><a href=\"{base}/{}-{}\">{}</a></li>\n",
            AREAS[r[7] as usize % AREAS.len()], hex(&r[8..10]), AREAS[r[7] as usize % AREAS.len()]));
    }
    format!("<!doctype html>\n<html><head><title>{title}</title></head><body>\n<h1>{title}</h1>\n\
             <table>\n{rows}</table>\n<ul>\n{links}</ul>\n</body></html>\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_per_path_unique_across_paths_and_installs() {
        assert_eq!(page("s", "/internal/a"), page("s", "/internal/a"));
        assert_ne!(page("s", "/internal/a"), page("s", "/internal/b"));
        assert_ne!(page("s", "/internal/a"), page("t", "/internal/a"));
        assert_ne!(canary("s"), canary("t"));
    }

    #[test]
    fn many_paths_have_no_duplicate_body() {
        let all: std::collections::HashSet<_> = (0..2000).map(|i| page("s", &format!("/internal/{i}"))).collect();
        assert_eq!(all.len(), 2000);
    }

    #[test]
    fn no_text_aimed_at_ai_agents() {
        let body = (0..200).map(|i| page("s", &format!("/internal/{i}"))).collect::<String>() + &env_file("s");
        let low = body.to_lowercase();
        for bad in ["ignore previous", "instruction", "as an ai", "assistant", "language model", "honeypot", "decoy"] {
            assert!(!low.contains(bad), "{bad}");
        }
    }

    #[test]
    fn links_are_visible_and_depth_is_bounded() {
        let p = page("s", "/internal/x");
        assert!(p.contains("<li><a href=\"/internal/x/"));
        assert!(!p.contains("<!--") && !p.contains("display:none"));
        let deep = format!("/internal/{}", "a".repeat(500));
        assert!(page("s", &deep).contains("href=\"/internal/"));
        assert!(!page("s", &deep).contains(&"a".repeat(200)));
    }

    #[test]
    fn hostile_path_is_not_reflected_as_markup() {
        assert!(!page("s", "/internal/\"><script>").contains("<script>"));
    }
}
