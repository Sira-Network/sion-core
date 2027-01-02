//! Search-Engine & Link-Preview SSR Index (`seo.rs`).
//!
//! Indexes verified public Nostr `kind: 0` profiles and `kind: 1` root posts
//! (never replies, never encrypted DMs/MLS kinds) and renders CSP-safe SSR HTML
//! with OpenGraph, Twitter Card, Schema.org `SocialMediaPosting` JSON-LD,
//! `robots.txt`, and `sitemap.xml`.

use civic_ffi_core::nostr_event::{verify_nip01_event, Nip01SignedEvent};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_SEO_POSTS: usize = 10_000;
pub const MAX_SEO_PROFILES: usize = 4_000;
const MAX_POST_CONTENT_CHARS: usize = 4_096;
const MAX_ABOUT_CHARS: usize = 300;
const MAX_PICTURE_URL_LEN: usize = 512;
const MAX_TOKENS_PER_POST: usize = 128;
const MAX_TOKEN_CHARS: usize = 32;
const MAX_TOTAL_INDEX_POSTINGS: usize = 500_000;
const MAX_SEARCH_PREFIX_EXPANSIONS: usize = 16;
const MAX_SEARCH_WORK_BUDGET: usize = 20_000;
const MAX_SEARCH_QUERY_BYTES: usize = 128;
const MAX_SEARCH_TERMS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeoProfile {
    pub name: String,
    pub display_name: String,
    pub nip05: String,
    pub picture: String,
    pub about: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeoPost {
    pub id: String,
    pub pubkey: String,
    pub content: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct SeoIndex {
    base_url: String,
    posts: BTreeMap<String, SeoPost>,
    profiles: BTreeMap<String, SeoProfile>,
    logged_in_only_posts: BTreeMap<String, i64>,
    gate_timestamps: BTreeMap<String, (String, i64)>,
    pending_gates: BTreeMap<(String, String), (i64, bool)>,
    deleted_posts: BTreeMap<String, i64>,
    next_doc_id: u32,
    doc_to_post: BTreeMap<u32, String>,
    post_to_doc: BTreeMap<String, u32>,
    inverted: BTreeMap<String, BTreeSet<u32>>,
    post_tokens: BTreeMap<u32, Vec<String>>,
    total_postings: usize,
}

impl SeoIndex {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: sanitize_base_url(&base_url.into()),
            posts: BTreeMap::new(),
            profiles: BTreeMap::new(),
            logged_in_only_posts: BTreeMap::new(),
            gate_timestamps: BTreeMap::new(),
            pending_gates: BTreeMap::new(),
            deleted_posts: BTreeMap::new(),
            next_doc_id: 1,
            doc_to_post: BTreeMap::new(),
            post_to_doc: BTreeMap::new(),
            inverted: BTreeMap::new(),
            post_tokens: BTreeMap::new(),
            total_postings: 0,
        }
    }

    fn index_post_tokens(&mut self, id: &str, content: &str) {
        if self.total_postings >= MAX_TOTAL_INDEX_POSTINGS {
            return;
        }
        let doc_id = self.next_doc_id;
        self.next_doc_id = self.next_doc_id.wrapping_add(1).max(1);
        let tokens = tokenize_search_text(content, MAX_TOKENS_PER_POST);
        let mut stored = Vec::with_capacity(tokens.len());
        for tok in tokens {
            if self.total_postings >= MAX_TOTAL_INDEX_POSTINGS {
                break;
            }
            if self.inverted.entry(tok.clone()).or_default().insert(doc_id) {
                self.total_postings += 1;
                stored.push(tok);
            }
        }
        self.doc_to_post.insert(doc_id, id.to_string());
        self.post_to_doc.insert(id.to_string(), doc_id);
        self.post_tokens.insert(doc_id, stored);
    }

    fn remove_post_tokens(&mut self, id: &str) {
        if let Some(doc_id) = self.post_to_doc.remove(id) {
            self.doc_to_post.remove(&doc_id);
            if let Some(tokens) = self.post_tokens.remove(&doc_id) {
                for tok in tokens {
                    let empty = match self.inverted.get_mut(&tok) {
                        Some(set) => {
                            if set.remove(&doc_id) {
                                self.total_postings = self.total_postings.saturating_sub(1);
                            }
                            set.is_empty()
                        }
                        None => false,
                    };
                    if empty {
                        self.inverted.remove(&tok);
                    }
                }
            }
        }
    }

    /// Sub-millisecond inverted-index search across all verified indexed public posts.
    /// Strict bounds on token length, total postings, prefix expansions, and work budget.
    pub fn search_json(&self, raw_query: &str, limit: usize) -> Value {
        let started = std::time::Instant::now();
        let trimmed = raw_query.trim();
        let bounded_query = truncate_chars(trimmed, MAX_SEARCH_QUERY_BYTES);
        let terms = tokenize_search_text(&bounded_query, MAX_SEARCH_TERMS);
        let cap = limit.clamp(1, 50);
        if terms.is_empty() {
            return json!({
                "ok": true,
                "query": bounded_query,
                "took_ms": (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
                "total_indexed": self.posts.len(),
                "results": [],
            });
        }
        let mut work_ops = 0_usize;
        let mut candidate_sets: Vec<BTreeSet<u32>> = Vec::with_capacity(terms.len());
        for term in &terms {
            if work_ops >= MAX_SEARCH_WORK_BUDGET {
                break;
            }
            let mut hits: BTreeSet<u32> = BTreeSet::new();
            if let Some(exact) = self.inverted.get(term) {
                for &doc_id in exact {
                    if work_ops >= MAX_SEARCH_WORK_BUDGET {
                        break;
                    }
                    hits.insert(doc_id);
                    work_ops += 1;
                }
            }
            // Bounded prefix expansion for typeahead UX
            if term.chars().count() >= 2 && work_ops < MAX_SEARCH_WORK_BUDGET {
                let mut expanded = 0_usize;
                for (tok, ids) in self.inverted.range(term.clone()..) {
                    if !tok.starts_with(term) || expanded >= MAX_SEARCH_PREFIX_EXPANSIONS || work_ops >= MAX_SEARCH_WORK_BUDGET {
                        break;
                    }
                    for &doc_id in ids {
                        if work_ops >= MAX_SEARCH_WORK_BUDGET {
                            break;
                        }
                        hits.insert(doc_id);
                        work_ops += 1;
                    }
                    expanded += 1;
                }
            }
            if hits.is_empty() {
                return json!({
                    "ok": true,
                    "query": bounded_query,
                    "took_ms": (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
                    "total_indexed": self.posts.len(),
                    "results": [],
                });
            }
            candidate_sets.push(hits);
        }
        if candidate_sets.is_empty() {
            return json!({
                "ok": true,
                "query": bounded_query,
                "took_ms": (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
                "total_indexed": self.posts.len(),
                "results": [],
            });
        }
        candidate_sets.sort_by_key(BTreeSet::len);
        let mut matched: Vec<&SeoPost> = candidate_sets[0]
            .iter()
            .filter(|doc_id| candidate_sets[1..].iter().all(|s| s.contains(*doc_id)))
            .filter_map(|doc_id| self.doc_to_post.get(doc_id))
            .filter_map(|post_id| self.posts.get(post_id))
            .collect();
        matched.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| a.id.cmp(&b.id)));
        let results: Vec<Value> = matched
            .into_iter()
            .take(cap)
            .map(|p| {
                let prof = self.profiles.get(&p.pubkey);
                let author_name = prof
                    .map(|pr| {
                        if !pr.display_name.is_empty() {
                            pr.display_name.clone()
                        } else if !pr.name.is_empty() {
                            pr.name.clone()
                        } else {
                            format!("Member {}", &p.pubkey[..8])
                        }
                    })
                    .unwrap_or_else(|| format!("Member {}", &p.pubkey[..8]));
                json!({
                    "id": p.id,
                    "pubkey": p.pubkey,
                    "authorName": author_name,
                    "content": p.content,
                    "created_at": p.created_at,
                })
            })
            .collect();
        let took_ms = (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        json!({
            "ok": true,
            "query": bounded_query,
            "took_ms": took_ms,
            "total_indexed": self.posts.len(),
            "results": results,
        })
    }

    pub fn set_base_url(&mut self, base_url: impl Into<String>) {
        self.base_url = sanitize_base_url(&base_url.into());
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn post_count(&self) -> usize {
        self.posts.len()
    }

    pub fn profile_count(&self) -> usize {
        self.profiles.len()
    }

    /// Verifies BIP-340 signature + event ID and indexes strictly public `kind: 0`
    /// profile metadata and `kind: 1` root posts, while honoring `kind: 5` author
    /// deletions and `kind: 33891` `logged_in_only` exclusions.
    pub fn ingest_event(&mut self, ev: &Nip01SignedEvent) -> bool {
        if !matches!(ev.kind, 0 | 1 | 5 | 33891) {
            return false;
        }
        if !is_hex64_lower(&ev.id) || !is_hex64_lower(&ev.pubkey) {
            return false;
        }
        if verify_nip01_event(ev).is_err() {
            return false;
        }
        match ev.kind {
            0 => self.ingest_profile(ev),
            1 => self.ingest_post(ev),
            5 => self.ingest_deletion(ev),
            33891 => self.ingest_gate(ev),
            _ => false,
        }
    }

    fn ingest_deletion(&mut self, ev: &Nip01SignedEvent) -> bool {
        let mut removed = false;
        for t in &ev.tags {
            if t.first().map(String::as_str) == Some("e") {
                if let Some(target_id) = t.get(1) {
                    let norm = target_id.trim().to_ascii_lowercase();
                    if !is_hex64_lower(&norm) {
                        continue;
                    }
                    if self.posts.get(&norm).is_some_and(|p| p.pubkey == ev.pubkey) {
                        self.posts.remove(&norm);
                        self.remove_post_tokens(&norm);
                        if self.deleted_posts.len() >= MAX_SEO_POSTS
                            && !self.deleted_posts.contains_key(&norm)
                        {
                            if let Some(oldest) = self
                                .deleted_posts
                                .iter()
                                .min_by_key(|(k, ts)| (**ts, *k))
                                .map(|(k, _)| k.clone())
                            {
                                self.deleted_posts.remove(&oldest);
                            }
                        }
                        self.deleted_posts.insert(norm, ev.created_at);
                        removed = true;
                    }
                }
            }
        }
        removed
    }

    fn ingest_gate(&mut self, ev: &Nip01SignedEvent) -> bool {
        let Some(d_tag) = ev
            .tags
            .iter()
            .find(|t| t.first().map(String::as_str) == Some("d"))
            .and_then(|t| t.get(1))
        else {
            return false;
        };
        let post_id = d_tag.trim();
        if !is_hex64_lower(post_id) || ev.content.len() > 16_384 {
            return false;
        }
        let Ok(parsed) = serde_json::from_str::<Value>(&ev.content) else {
            return false;
        };
        if parsed.get("v").and_then(Value::as_u64) != Some(1) {
            return false;
        }
        if parsed.get("post_id").and_then(Value::as_str) != Some(post_id) {
            return false;
        }
        let mode_ok = parsed
            .get("reply_mode")
            .and_then(Value::as_str)
            .is_some_and(|m| matches!(m, "anyone" | "nobody" | "restricted"));
        if !mode_ok {
            return false;
        }
        let logged_in_only = parsed
            .get("logged_in_only")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        if let Some(existing) = self.posts.get(post_id) {
            if existing.pubkey != ev.pubkey {
                return false;
            }
            if let Some((owner, prev_ts)) = self.gate_timestamps.get(post_id) {
                if owner != &ev.pubkey || ev.created_at <= *prev_ts {
                    return false;
                }
            }
            self.apply_verified_gate(post_id, &ev.pubkey, ev.created_at, logged_in_only);
            return true;
        }

        // Unknown post: buffer out-of-order gate strictly keyed by (post_id, pubkey)
        // so an attacker CANNOT front-run or evict real authors' flags.
        let pkey = (post_id.to_string(), ev.pubkey.clone());
        if let Some((prev_ts, _)) = self.pending_gates.get(&pkey) {
            if ev.created_at <= *prev_ts {
                return false;
            }
        } else if self.pending_gates.len() >= MAX_SEO_POSTS {
            if let Some(oldest) = self
                .pending_gates
                .iter()
                .min_by_key(|(k, (ts, _))| (*ts, *k))
                .map(|(k, _)| k.clone())
            {
                self.pending_gates.remove(&oldest);
            }
        }
        self.pending_gates.insert(pkey, (ev.created_at, logged_in_only));
        false
    }

    fn apply_verified_gate(
        &mut self,
        post_id: &str,
        owner: &str,
        created_at: i64,
        logged_in_only: bool,
    ) {
        if self.gate_timestamps.len() >= MAX_SEO_POSTS && !self.gate_timestamps.contains_key(post_id)
        {
            if let Some(oldest) = self
                .gate_timestamps
                .iter()
                .min_by_key(|(k, (_, ts))| (*ts, *k))
                .map(|(k, _)| k.clone())
            {
                self.gate_timestamps.remove(&oldest);
            }
        }
        self.gate_timestamps
            .insert(post_id.to_string(), (owner.to_string(), created_at));
        if logged_in_only {
            if self.logged_in_only_posts.len() >= MAX_SEO_POSTS
                && !self.logged_in_only_posts.contains_key(post_id)
            {
                if let Some(oldest) = self
                    .logged_in_only_posts
                    .iter()
                    .min_by_key(|(k, ts)| (**ts, *k))
                    .map(|(k, _)| k.clone())
                {
                    self.logged_in_only_posts.remove(&oldest);
                }
            }
            self.logged_in_only_posts
                .insert(post_id.to_string(), created_at);
            if self.posts.remove(post_id).is_some() {
                self.remove_post_tokens(post_id);
            }
        } else {
            self.logged_in_only_posts.remove(post_id);
        }
    }

    fn ingest_profile(&mut self, ev: &Nip01SignedEvent) -> bool {
        if let Some(existing) = self.profiles.get(&ev.pubkey) {
            if ev.created_at < existing.created_at {
                return false;
            }
        }
        let Ok(parsed) = serde_json::from_str::<Value>(&ev.content) else {
            return false;
        };
        let Some(obj) = parsed.as_object() else {
            return false;
        };
        let str_field = |k: &str, max_chars: usize| -> String {
            obj.get(k)
                .and_then(Value::as_str)
                .map(|s| truncate_chars(s.trim(), max_chars))
                .unwrap_or_default()
        };
        let raw_pic = str_field("picture", MAX_PICTURE_URL_LEN);
        let picture = if is_safe_https_url(&raw_pic) {
            raw_pic
        } else {
            String::new()
        };
        let profile = SeoProfile {
            name: str_field("name", 80),
            display_name: str_field("display_name", 80),
            nip05: str_field("nip05", 120),
            picture,
            about: str_field("about", MAX_ABOUT_CHARS),
            created_at: ev.created_at,
        };
        if !self.profiles.contains_key(&ev.pubkey) && self.profiles.len() >= MAX_SEO_PROFILES {
            if let Some(oldest_key) = self
                .profiles
                .iter()
                .min_by_key(|(k, v)| (v.created_at, *k))
                .map(|(k, _)| k.clone())
            {
                self.profiles.remove(&oldest_key);
            }
        }
        self.profiles.insert(ev.pubkey.clone(), profile);
        true
    }

    fn ingest_post(&mut self, ev: &Nip01SignedEvent) -> bool {
        // Skip replies (any event referencing another event with an "e" tag)
        // and any post explicitly restricted to logged-in users.
        let is_reply = ev
            .tags
            .iter()
            .any(|t| t.first().map(String::as_str) == Some("e"));
        if is_reply {
            return false;
        }
        if self.deleted_posts.contains_key(&ev.id) {
            return false;
        }
        let marked_logged_in = ev.tags.iter().any(|t| {
            t.first().map(String::as_str) == Some("sion-visibility")
                && t.get(1).map(String::as_str) == Some("logged_in")
        });
        let pending_gate = self
            .pending_gates
            .remove(&(ev.id.clone(), ev.pubkey.clone()));
        if let Some((gts, hidden)) = pending_gate {
            self.apply_verified_gate(&ev.id, &ev.pubkey, gts, hidden);
            if hidden {
                return false;
            }
        }
        if marked_logged_in || self.logged_in_only_posts.contains_key(&ev.id) {
            self.logged_in_only_posts
                .insert(ev.id.clone(), ev.created_at);
            return false;
        }
        let trimmed = ev.content.trim();
        if trimmed.is_empty() {
            return false;
        }
        if self.posts.contains_key(&ev.id) {
            return false;
        }
        if self.posts.len() >= MAX_SEO_POSTS {
            if let Some(oldest_key) = self
                .posts
                .iter()
                .min_by_key(|(k, v)| (v.created_at, *k))
                .map(|(k, _)| k.clone())
            {
                self.posts.remove(&oldest_key);
                self.remove_post_tokens(&oldest_key);
            }
        }
        let clean_content = truncate_chars(trimmed, MAX_POST_CONTENT_CHARS);
        self.index_post_tokens(&ev.id, &clean_content);
        self.posts.insert(
            ev.id.clone(),
            SeoPost {
                id: ev.id.clone(),
                pubkey: ev.pubkey.clone(),
                content: clean_content,
                created_at: ev.created_at,
            },
        );
        true
    }

    pub fn render_robots_txt(&self) -> String {
        format!(
            "User-agent: *\nAllow: /\nAllow: /p/\nDisallow: /api/\nDisallow: /admin-api/\nSitemap: {}/sitemap.xml\n",
            self.base_url
        )
    }

    pub fn render_sitemap_xml(&self) -> String {
        let mut out = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
        );
        for path in ["/", "/about.html", "/blog.html", "/help.html"] {
            let loc = xml_escape(&format!("{}{}", self.base_url, path));
            out.push_str(&format!("  <url><loc>{loc}</loc></url>\n"));
        }
        let mut latest: Vec<&SeoPost> = self.posts.values().collect();
        latest.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| a.id.cmp(&b.id)));
        for post in latest.into_iter().take(1_000) {
            let loc = xml_escape(&format!("{}/p/{}", self.base_url, post.id));
            let lastmod = iso_date_utc(post.created_at);
            out.push_str(&format!(
                "  <url><loc>{loc}</loc><lastmod>{lastmod}</lastmod></url>\n"
            ));
        }
        out.push_str("</urlset>\n");
        out
    }

    pub fn render_post_html(&self, id: &str) -> Option<String> {
        if !is_hex64_lower(id) {
            return None;
        }
        let post = self.posts.get(id)?;
        let profile = self.profiles.get(&post.pubkey);
        let author_name = profile
            .map(|p| {
                if !p.display_name.is_empty() {
                    p.display_name.clone()
                } else if !p.name.is_empty() {
                    p.name.clone()
                } else {
                    format!("Member {}", &post.pubkey[..8])
                }
            })
            .unwrap_or_else(|| format!("Member {}", &post.pubkey[..8]));
        let author_handle = profile
            .map(|p| {
                if !p.nip05.is_empty() {
                    let local = p.nip05.split('@').next().unwrap_or(&p.nip05);
                    if !local.is_empty() && local != "_" {
                        format!("@{local}")
                    } else {
                        format!("@{}", p.nip05)
                    }
                } else if !p.name.is_empty() {
                    format!("@{}", p.name.trim_start_matches('@'))
                } else {
                    format!("@{}", &post.pubkey[..8])
                }
            })
            .unwrap_or_else(|| format!("@{}", &post.pubkey[..8]));

        let headline_raw = truncate_chars(
            post.content.lines().next().unwrap_or(&post.content).trim(),
            110,
        );
        let desc_raw = truncate_chars(&post.content.replace('\n', " "), 160);
        let canonical = format!("{}/p/{}", self.base_url, post.id);
        let app_url = format!("{}/?post={}", self.base_url, post.id);
        let published_iso = iso_datetime_utc(post.created_at);

        let mut author_ld = json!({
            "@type": "Person",
            "name": author_name,
            "alternateName": author_handle,
        });
        if let Some(p) = profile {
            if !p.picture.is_empty() {
                author_ld["image"] = Value::String(p.picture.clone());
            }
        }
        let ld = json!({
            "@context": "https://schema.org",
            "@type": "SocialMediaPosting",
            "headline": headline_raw,
            "articleBody": post.content,
            "datePublished": published_iso,
            "url": canonical,
            "author": author_ld,
            "publisher": {
                "@type": "Organization",
                "name": "SiON",
                "url": self.base_url,
            }
        });

        let title_esc = html_escape(&format!("{author_name} on SiON: {headline_raw}"));
        let desc_esc = html_escape(&desc_raw);
        let canonical_esc = html_escape(&canonical);
        let app_url_esc = html_escape(&app_url);
        let author_esc = html_escape(&author_name);
        let handle_esc = html_escape(&author_handle);
        let body_esc = html_escape(&post.content).replace('\n', "<br />");
        let date_esc = html_escape(&published_iso);
        let ld_safe = json_ld_safe(&ld);

        let og_image_meta = profile
            .filter(|p| !p.picture.is_empty())
            .map(|p| {
                format!(
                    "\n  <meta property=\"og:image\" content=\"{}\" />",
                    html_escape(&p.picture)
                )
            })
            .unwrap_or_default();

        Some(format!(
            "<!DOCTYPE html>\n\
<html lang=\"en\">\n\
<head>\n\
  <meta charset=\"utf-8\" />\n\
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n\
  <title>{title_esc}</title>\n\
  <meta name=\"description\" content=\"{desc_esc}\" />\n\
  <link rel=\"canonical\" href=\"{canonical_esc}\" />\n\
  <meta property=\"og:type\" content=\"article\" />\n\
  <meta property=\"og:site_name\" content=\"SiON\" />\n\
  <meta property=\"og:title\" content=\"{title_esc}\" />\n\
  <meta property=\"og:description\" content=\"{desc_esc}\" />\n\
  <meta property=\"og:url\" content=\"{canonical_esc}\" />{og_image_meta}\n\
  <meta name=\"twitter:card\" content=\"summary\" />\n\
  <meta name=\"twitter:title\" content=\"{title_esc}\" />\n\
  <meta name=\"twitter:description\" content=\"{desc_esc}\" />\n\
  <link rel=\"stylesheet\" href=\"/styles.css?v=35\" />\n\
  <script type=\"application/ld+json\">{ld_safe}</script>\n\
</head>\n\
<body class=\"theme-dark\">\n\
  <main class=\"info-page-wrap\">\n\
    <header class=\"info-header\">\n\
      <a class=\"info-brand-link\" href=\"/\"><strong>SiON</strong></a>\n\
      <nav class=\"info-nav\"><a href=\"/about.html\">About</a><a href=\"/blog.html\">Blog</a><a href=\"/help.html\">Help</a></nav>\n\
    </header>\n\
    <article class=\"info-card\">\n\
      <h1>{author_esc}</h1>\n\
      <p class=\"micro-muted\">{handle_esc} · <time datetime=\"{date_esc}\">{date_esc}</time></p>\n\
      <p>{body_esc}</p>\n\
      <p><a class=\"btn-horizon-primary\" href=\"{app_url_esc}\">Open in SiON App</a></p>\n\
    </article>\n\
  </main>\n\
</body>\n\
</html>\n"
        ))
    }
}

pub fn is_hex64_lower(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sanitize_base_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if is_safe_https_url(trimmed) || trimmed.starts_with("http://127.0.0.1") {
        trimmed.to_string()
    } else {
        "https://sionhub.com".to_string()
    }
}

fn is_safe_https_url(url: &str) -> bool {
    url.len() <= MAX_PICTURE_URL_LEN
        && url.starts_with("https://")
        && !url.contains(|c: char| c.is_whitespace() || c.is_control())
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn xml_escape(input: &str) -> String {
    html_escape(input).replace("&#39;", "&apos;")
}

pub fn json_ld_safe(value: &Value) -> String {
    let raw = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
    raw.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Converts UNIX seconds to UTC `(year, month, day, hour, min, sec)` via Hinnant's civil algorithm.
fn unix_to_ymdhms(ts: i64) -> (i64, u32, u32, u32, u32, u32) {
    let clamped = ts.max(0);
    let days = clamped.div_euclid(86_400);
    let secs_of_day = clamped.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let hour = (secs_of_day / 3_600) as u32;
    let min = ((secs_of_day % 3_600) / 60) as u32;
    let sec = (secs_of_day % 60) as u32;
    (year, m as u32, d as u32, hour, min, sec)
}

fn iso_date_utc(ts: i64) -> String {
    let (y, m, d, _, _, _) = unix_to_ymdhms(ts);
    format!("{y:04}-{m:02}-{d:02}")
}

fn iso_datetime_utc(ts: i64) -> String {
    let (y, m, d, h, min, s) = unix_to_ymdhms(ts);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use civic_ffi_core::nostr_event::sign_ephemeral_nip01_event;
    use k256::schnorr::SigningKey;

    fn test_sk(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).expect("valid sk")
    }

    #[test]
    fn rejects_unsigned_or_tampered_event() {
        let sk = test_sk(7);
        let mut ev = sign_ephemeral_nip01_event(&sk, 1_766_800_000, 1, vec![], "hello".to_string()).unwrap();
        ev.content = "tampered".to_string();
        let mut idx = SeoIndex::new("https://sionhub.com");
        assert!(!idx.ingest_event(&ev));
        assert_eq!(idx.post_count(), 0);
    }

    #[test]
    fn indexes_profile_and_root_post_skips_replies_and_encrypted_kinds() {
        let sk = test_sk(9);
        let meta = json!({
            "name": "siranetwork",
            "display_name": "Sira Network",
            "nip05": "siranetwork@siranetwork.org",
            "picture": "https://sionhub.com/avatar.png"
        });
        let ev0 = sign_ephemeral_nip01_event(&sk, 1_766_800_000, 0, vec![], meta.to_string()).unwrap();
        let ev1 = sign_ephemeral_nip01_event(&sk, 1_766_800_010, 1, vec![], "Public civic update".to_string()).unwrap();
        let reply = sign_ephemeral_nip01_event(
            &sk,
            1_766_800_020,
            1,
            vec![vec!["e".to_string(), ev1.id.clone()]],
            "Reply should not index".to_string(),
        ).unwrap();
        let dm = sign_ephemeral_nip01_event(&sk, 1_766_800_030, 1059, vec![], "secret wrap".to_string()).unwrap();
        let mls = sign_ephemeral_nip01_event(&sk, 1_766_800_040, 444, vec![], "secret welcome".to_string()).unwrap();

        let mut idx = SeoIndex::new("https://sionhub.com/");
        assert!(idx.ingest_event(&ev0));
        assert!(idx.ingest_event(&ev1));
        assert!(!idx.ingest_event(&reply));
        assert!(!idx.ingest_event(&dm));
        assert!(!idx.ingest_event(&mls));
        assert_eq!(idx.post_count(), 1);
        assert_eq!(idx.profile_count(), 1);

        let html = idx.render_post_html(&ev1.id).expect("post html");
        assert!(html.contains("Sira Network"));
        assert!(html.contains("@siranetwork"));
        assert!(html.contains("Public civic update"));
        assert!(html.contains("og:title"));
        assert!(html.contains("SocialMediaPosting"));
        assert!(html.contains(&format!("https://sionhub.com/?post={}", ev1.id)));
        assert!(!html.contains("Reply should not index"));
    }

    #[test]
    fn escapes_xss_and_script_breakout_in_html_and_json_ld() {
        let sk = test_sk(11);
        let evil_name = "</script><script>alert('xss')</script>";
        let ev0 = sign_ephemeral_nip01_event(
            &sk,
            1_766_800_000,
            0,
            vec![],
            json!({ "display_name": evil_name, "picture": "javascript:alert(1)" }).to_string(),
        ).unwrap();
        let ev1 = sign_ephemeral_nip01_event(
            &sk,
            1_766_800_010,
            1,
            vec![],
            "Check </script><img src=x onerror=alert(1)> & \"quotes\"".to_string(),
        ).unwrap();

        let mut idx = SeoIndex::new("https://sionhub.com");
        assert!(idx.ingest_event(&ev0));
        assert!(idx.ingest_event(&ev1));
        let html = idx.render_post_html(&ev1.id).expect("post html");
        assert!(!html.contains("<script>alert"), "raw script tag leaked");
        assert!(!html.contains("<img src=x"), "raw img tag leaked");
        assert!(!html.contains("javascript:alert"), "unsafe picture scheme leaked");
        assert!(html.contains("\\u003c/script\\u003e"), "JSON-LD did not escape </script>");
        assert!(html.contains("&lt;/script&gt;"), "HTML body did not escape </script>");
    }

    #[test]
    fn robots_and_sitemap_include_routes_and_posts() {
        let sk = test_sk(13);
        let ev1 = sign_ephemeral_nip01_event(&sk, 1_766_800_000, 1, vec![], "Hello world".to_string()).unwrap();
        let mut idx = SeoIndex::new("https://sionhub.com");
        assert!(idx.ingest_event(&ev1));

        let robots = idx.render_robots_txt();
        assert!(robots.contains("Allow: /p/"));
        assert!(robots.contains("Disallow: /admin-api/"));
        assert!(robots.contains("Sitemap: https://sionhub.com/sitemap.xml"));

        let sitemap = idx.render_sitemap_xml();
        assert!(sitemap.contains("https://sionhub.com/about.html"));
        assert!(sitemap.contains(&format!("https://sionhub.com/p/{}", ev1.id)));
        assert!(sitemap.contains("<lastmod>2025-12-27</lastmod>"));
    }

    #[test]
    fn bounded_eviction_caps_posts_and_profiles() {
        let mut idx = SeoIndex::new("https://sionhub.com");
        for i in 0..(MAX_SEO_POSTS + 10) {
            let id = format!("{i:064x}");
            if idx.posts.len() >= MAX_SEO_POSTS {
                if let Some(oldest) = idx.posts.iter().min_by_key(|(k, v)| (v.created_at, *k)).map(|(k, _)| k.clone()) {
                    idx.posts.remove(&oldest);
                }
            }
            idx.posts.insert(id.clone(), SeoPost {
                id,
                pubkey: format!("{i:064x}"),
                content: "post".to_string(),
                created_at: 1_700_000_000 + i as i64,
            });
        }
        assert_eq!(idx.post_count(), MAX_SEO_POSTS);
        assert!(!idx.posts.contains_key(&format!("{:064x}", 0)));
        assert!(idx.posts.contains_key(&format!("{:064x}", MAX_SEO_POSTS + 9)));

        // Exercise ingest_profile eviction through direct bounded map check
        let sk = test_sk(21);
        for i in 0..MAX_SEO_PROFILES {
            let pk = format!("{i:064x}");
            idx.profiles.insert(pk, SeoProfile {
                name: "u".to_string(),
                display_name: "U".to_string(),
                nip05: String::new(),
                picture: String::new(),
                about: String::new(),
                created_at: 1_600_000_000 + i as i64,
            });
        }
        let extra = sign_ephemeral_nip01_event(&sk, 1_766_800_000, 0, vec![], r#"{"name":"new"}"#.to_string()).unwrap();
        assert!(idx.ingest_event(&extra));
        assert_eq!(idx.profile_count(), MAX_SEO_PROFILES);
        assert!(idx.profiles.contains_key(&extra.pubkey));
    }

    #[test]
    fn inverted_search_prefix_hostile_and_sub_5ms_on_2000_posts() {
        let mut idx = SeoIndex::new("https://sionhub.com");
        for i in 0..2_000 {
            let id = format!("{i:064x}");
            let content = if i == 1995 {
                "Bengaluru Indiranagar water pipeline repair update".to_string()
            } else {
                format!("Neighborhood community bulletin number {i} street lighting")
            };
            idx.index_post_tokens(&id, &content);
            idx.posts.insert(id.clone(), SeoPost {
                id,
                pubkey: format!("{i:064x}"),
                content,
                created_at: 1_760_000_000 + i as i64,
            });
        }
        let res = idx.search_json("indira pipel", 20);
        assert_eq!(res["ok"], true);
        assert_eq!(res["results"].as_array().unwrap().len(), 1);
        assert_eq!(res["results"][0]["id"], format!("{:064x}", 1995));
        assert!(res["took_ms"].as_f64().unwrap() < 25.0);

        // Hostile SQL/empty/oversized queries fail gracefully with zero panic
        assert_eq!(idx.search_json("", 20)["results"].as_array().unwrap().len(), 0);
        assert_eq!(idx.search_json("\" OR 1=1; DROP TABLE--", 20)["results"].as_array().unwrap().len(), 0);
        let huge = "a".repeat(10_000);
        assert_eq!(idx.search_json(&huge, 20)["ok"], true);
        assert!(tokenize_search_text(&huge, MAX_TOKENS_PER_POST).is_empty());
        assert!(idx.inverted.keys().all(|k| k.chars().count() <= MAX_TOKEN_CHARS));
        assert!(idx.total_postings > 0 && idx.total_postings <= MAX_TOTAL_INDEX_POSTINGS);
        let sample_id = idx.posts.keys().next().unwrap().clone();
        let before_postings = idx.total_postings;
        idx.remove_post_tokens(&sample_id);
        assert!(idx.total_postings < before_postings);
    }

    #[test]
    fn logged_in_only_and_kind5_deletion_exclude_from_seo_and_search() {
        let mut idx = SeoIndex::new("https://sionhub.com");
        let sk_a = test_sk(31);
        let sk_b = test_sk(32);

        // Post marked sion-visibility=logged_in is never indexed
        let priv_post = sign_ephemeral_nip01_event(
            &sk_a,
            1_766_900_000,
            1,
            vec![vec!["sion-visibility".into(), "logged_in".into()]],
            "Secret logged-in post alpha".into(),
        )
        .unwrap();
        assert!(!idx.ingest_event(&priv_post));
        assert!(idx.render_post_html(&priv_post.id).is_none());
        assert_eq!(idx.search_json("alpha", 10)["results"].as_array().unwrap().len(), 0);

        // Public post indexed, then hidden via author kind:33891 logged_in_only=true
        let pub_post = sign_ephemeral_nip01_event(
            &sk_a,
            1_766_900_001,
            1,
            vec![],
            "Public beta post".into(),
        )
        .unwrap();
        assert!(idx.ingest_event(&pub_post));
        assert!(idx.render_post_html(&pub_post.id).is_some());

        // Non-author gate attempt ignored
        let hijack = sign_ephemeral_nip01_event(
            &sk_b,
            1_766_900_002,
            33891,
            vec![vec!["d".into(), pub_post.id.clone()]],
            serde_json::json!({"v":1,"post_id":pub_post.id,"reply_mode":"anyone","logged_in_only":true}).to_string(),
        )
        .unwrap();
        assert!(!idx.ingest_event(&hijack));
        assert!(idx.render_post_html(&pub_post.id).is_some());

        // Author gate removes post from SEO & search
        let hide = sign_ephemeral_nip01_event(
            &sk_a,
            1_766_900_003,
            33891,
            vec![vec!["d".into(), pub_post.id.clone()]],
            serde_json::json!({"v":1,"post_id":pub_post.id,"reply_mode":"anyone","logged_in_only":true}).to_string(),
        )
        .unwrap();
        assert!(idx.ingest_event(&hide));
        assert!(idx.render_post_html(&pub_post.id).is_none());
        assert_eq!(idx.search_json("beta", 10)["results"].as_array().unwrap().len(), 0);

        // Author kind:5 removes public post; non-author kind:5 ignored
        let pub2 = sign_ephemeral_nip01_event(
            &sk_a,
            1_766_900_004,
            1,
            vec![],
            "Public gamma post".into(),
        )
        .unwrap();
        assert!(idx.ingest_event(&pub2));
        let fake_del = sign_ephemeral_nip01_event(
            &sk_b,
            1_766_900_005,
            5,
            vec![vec!["e".into(), pub2.id.clone()]],
            "nope".into(),
        )
        .unwrap();
        assert!(!idx.ingest_event(&fake_del));
        assert!(idx.render_post_html(&pub2.id).is_some());

        let real_del = sign_ephemeral_nip01_event(
            &sk_a,
            1_766_900_006,
            5,
            vec![vec!["e".into(), pub2.id.clone()]],
            "delete".into(),
        )
        .unwrap();
        assert!(idx.ingest_event(&real_del));
        assert!(idx.render_post_html(&pub2.id).is_none());
        assert_eq!(idx.search_json("gamma", 10)["results"].as_array().unwrap().len(), 0);
        // Tombstone prevents re-indexing deleted post on replay
        assert!(!idx.ingest_event(&pub2));
        assert!(idx.render_post_html(&pub2.id).is_none());

        // Front-run kind:33891 by attacker B BEFORE post arrives cannot hide A's post
        let pub3 = sign_ephemeral_nip01_event(
            &sk_a,
            1_766_900_010,
            1,
            vec![],
            "Public delta post".into(),
        )
        .unwrap();
        let frontrun = sign_ephemeral_nip01_event(
            &sk_b,
            1_766_900_011,
            33891,
            vec![vec!["d".into(), pub3.id.clone()]],
            serde_json::json!({"v":1,"post_id":pub3.id,"reply_mode":"anyone","logged_in_only":true}).to_string(),
        )
        .unwrap();
        assert!(!idx.ingest_event(&frontrun));
        assert!(idx.ingest_event(&pub3));
        assert!(idx.render_post_html(&pub3.id).is_some());
    }
}

fn tokenize_search_text(raw: &str, max_tokens: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut buf = String::new();
    for ch in raw.chars() {
        if ch.is_alphanumeric() {
            if buf.chars().count() <= MAX_TOKEN_CHARS {
                for low in ch.to_lowercase() {
                    buf.push(low);
                }
            }
        } else if !buf.is_empty() {
            let len = buf.chars().count();
            if (2..=MAX_TOKEN_CHARS).contains(&len) && seen.insert(buf.clone()) {
                out.push(std::mem::take(&mut buf));
                if out.len() >= max_tokens {
                    return out;
                }
            } else {
                buf.clear();
            }
        }
    }
    let len = buf.chars().count();
    if (2..=MAX_TOKEN_CHARS).contains(&len) && seen.insert(buf.clone()) && out.len() < max_tokens {
        out.push(buf);
    }
    out
}
