use crate::errors::LegalRtiError;
use civic_types::issue::{GroundIssueRecord, IssueStage};
use civic_types::legal::LegalRegister;
use civic_types::time_utc::UtcDateTime;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Standardized, cryptographically verifiable press & opposition dossier generated when an
/// issue breaches its Right-to-Service SLA or is vetoed as a fraudulent official closure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CivicFailureBrief {
    pub brief_id: String,
    pub issue_id: String,
    pub ward_id: String,
    pub geohash_7: String,
    pub stage: IssueStage,
    pub headline: String,
    pub narrative_summary: String,
    pub constitutional_anchor: String,
    pub accountable_entities: Vec<String>,
    pub bottleneck_desk: Option<String>,
    pub cosign_count: u32,
    pub cosign_merkle_root_hex: String,
    pub blossom_evidence_sha256_hex: String,
    pub canonical_verify_url: String,
    pub published_at_utc: i64,
}

/// Builds a `CivicFailureBrief` from an escalated or fraudulent `GroundIssueRecord`.
pub fn build_civic_failure_brief(
    issue: &GroundIssueRecord,
    register: &LegalRegister,
    public_nsite_gateway_base: &str,
    published_at_utc: i64,
) -> Result<CivicFailureBrief, LegalRtiError> {
    let rule = register
        .find_rule(&issue.statutory_rule_id)
        .ok_or_else(|| LegalRtiError::RuleNotFound(issue.statutory_rule_id.clone()))?;

    let accountable_entities: Vec<String> = issue
        .jurisdictions
        .iter()
        .filter(|d| d.active_liability)
        .map(|d| d.entity_code.clone())
        .collect();

    let status_badge = match issue.stage {
        IssueStage::FlaggedFraudulent => "FRAUDULENT CLOSURE VETOED BY NEIGHBORS",
        IssueStage::BreachedEscalated if issue.official_silent_on_breach => {
            "STATUTORY SLA BREACHED (TOTAL ADMINISTRATIVE SILENCE)"
        }
        _ => "STATUTORY SLA BREACHED",
    };

    let headline = format!(
        "[{}] Ward {}: {} ({} Verified Residents Co-Signed)",
        status_badge, issue.ward_id, issue.title, issue.cosign_count
    );

    let base = public_nsite_gateway_base.trim_end_matches('/');
    let canonical_verify_url = format!("{base}/ward/{}/issue/{}", issue.ward_id, issue.issue_id);

    let narrative_summary = format!(
        "{} | Anchor: {} | Accountable: {} | Merkle Root: {} | Blossom SHA-256: {}",
        issue.summary,
        rule.constitutional_anchor,
        accountable_entities.join(", "),
        &issue.cosign_merkle_root_hex[..16.min(issue.cosign_merkle_root_hex.len())],
        &issue.primary_media_sha256_hex[..16.min(issue.primary_media_sha256_hex.len())],
    );

    Ok(CivicFailureBrief {
        brief_id: format!("brief-{}-{published_at_utc}", issue.issue_id),
        issue_id: issue.issue_id.clone(),
        ward_id: issue.ward_id.clone(),
        geohash_7: issue.geohash_7.clone(),
        stage: issue.stage,
        headline,
        narrative_summary,
        constitutional_anchor: rule.constitutional_anchor.clone(),
        accountable_entities,
        bottleneck_desk: issue
            .current_bottleneck
            .as_ref()
            .map(|b| format!("{} ({})", b.desk_designation, b.file_reference_code)),
        cosign_count: issue.cosign_count,
        cosign_merkle_root_hex: issue.cosign_merkle_root_hex.clone(),
        blossom_evidence_sha256_hex: issue.primary_media_sha256_hex.clone(),
        canonical_verify_url,
        published_at_utc,
    })
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Renders a valid **RSS 2.0 XML** feed subscribed to by local journalists, civic watchdogs,
/// and opposition research cells.
pub fn render_rss20_feed(
    channel_title: &str,
    channel_link: &str,
    briefs: &[CivicFailureBrief],
) -> String {
    let mut xml = String::with_capacity(1024 + briefs.len() * 512);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<rss version=\"2.0\">\n<channel>\n");
    xml.push_str(&format!("  <title>{}</title>\n", xml_escape(channel_title)));
    xml.push_str(&format!("  <link>{}</link>\n", xml_escape(channel_link)));
    xml.push_str("  <description>Cryptographically Verified Ground-Level Civic SLA Breaches</description>\n");

    for b in briefs {
        let pub_date = UtcDateTime::from_unix_timestamp(b.published_at_utc)
            .map(UtcDateTime::format_rfc2822)
            .unwrap_or_else(|| b.published_at_utc.to_string());

        xml.push_str("  <item>\n");
        xml.push_str(&format!("    <guid isPermaLink=\"false\">{}</guid>\n", xml_escape(&b.brief_id)));
        xml.push_str(&format!("    <title>{}</title>\n", xml_escape(&b.headline)));
        xml.push_str(&format!("    <link>{}</link>\n", xml_escape(&b.canonical_verify_url)));
        xml.push_str(&format!(
            "    <description>{}</description>\n",
            xml_escape(&b.narrative_summary)
        ));
        xml.push_str(&format!("    <category>{}</category>\n", xml_escape(&b.ward_id)));
        xml.push_str(&format!("    <pubDate>{}</pubDate>\n", xml_escape(&pub_date)));
        xml.push_str("  </item>\n");
    }

    xml.push_str("</channel>\n</rss>\n");
    xml
}

/// Renders a W3C **ActivityPub / ActivityStreams 2.0 JSON-LD** `Create(Article)` object
/// so Fediverse / Mastodon newsroom accounts receive automated accountability dossiers.
pub fn render_activitypub_create_article_json(
    actor_uri: &str,
    brief: &CivicFailureBrief,
) -> Value {
    let published_iso = UtcDateTime::from_unix_timestamp(brief.published_at_utc)
        .map(UtcDateTime::format_rfc3339)
        .unwrap_or_else(|| brief.published_at_utc.to_string());

    let ward_tag = format!("#{}", brief.ward_id.replace('-', "_"));
    json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{actor_uri}/activities/{}", brief.brief_id),
        "type": "Create",
        "actor": actor_uri,
        "published": published_iso,
        "to": ["https://www.w3.org/ns/activitystreams#Public"],
        "object": {
            "id": brief.canonical_verify_url,
            "type": "Article",
            "attributedTo": actor_uri,
            "name": brief.headline,
            "content": format!("<p>{}</p>", xml_escape(&brief.narrative_summary)),
            "url": brief.canonical_verify_url,
            "published": published_iso,
            "tag": [
                { "type": "Hashtag", "name": ward_tag },
                { "type": "Hashtag", "name": "#CivicAccountability" }
            ],
            "attachment": [
                {
                    "type": "Document",
                    "mediaType": "image/webp",
                    "name": "Blossom SHA-256 Verified Street Proof",
                    "digestMultibase": format!("f{}", brief.blossom_evidence_sha256_hex)
                }
            ]
        }
    })
}
