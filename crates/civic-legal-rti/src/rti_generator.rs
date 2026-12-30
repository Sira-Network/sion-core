use crate::errors::LegalRtiError;
use civic_types::issue::{GroundIssueRecord, IssueStage};
use civic_types::legal::LegalRegister;
use civic_types::time_utc::UtcDateTime;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Determines whether the RTI draft is filed directly by a named resident or routed via an
/// empaneled Legal-Aid NGO / Community Whistleblower Clinic to shield the reporter from retaliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RtiApplicantMode {
    NamedCitizen {
        full_name: String,
        postal_address: String,
    },
    LegalAidClinicProxy {
        ngo_name: String,
        ngo_registration_ref: String,
        filing_address: String,
    },
}

/// Complete statutory Right to Information Act, 2005 (Section 6(1) & Section 4(1)(d)) filing
/// auto-generated upon Right-to-Service SLA expiry or fraudulent closure veto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatutoryRtiDraft {
    pub rti_reference_id: String,
    pub template_id: String,
    pub issue_id: String,
    pub ward_id: String,
    pub addressed_pio_entities: Vec<String>,
    pub subject_line: String,
    pub body_text: String,
    pub evidence_blossom_sha256_hex: String,
    pub draft_sha256_hex: String,
}

/// Generates a legally structured Section 6(1) & Section 4(1)(d) RTI application from a
/// `BreachedEscalated` or `FlaggedFraudulent` `GroundIssueRecord`.
pub fn draft_statutory_rti_application(
    issue: &GroundIssueRecord,
    register: &LegalRegister,
    applicant: &RtiApplicantMode,
    generated_at_utc: i64,
) -> Result<StatutoryRtiDraft, LegalRtiError> {
    if !matches!(
        issue.stage,
        IssueStage::BreachedEscalated | IssueStage::FlaggedFraudulent
    ) {
        return Err(LegalRtiError::IssueNotEligibleForStatutoryRti(
            issue.stage.as_str().to_string(),
        ));
    }

    let rule = register
        .find_rule(&issue.statutory_rule_id)
        .ok_or_else(|| LegalRtiError::RuleNotFound(issue.statutory_rule_id.clone()))?;

    let date_str = UtcDateTime::from_unix_timestamp(generated_at_utc)
        .map(UtcDateTime::format_ymd_hm_utc)
        .unwrap_or_else(|| generated_at_utc.to_string());

    let addressed_pio_entities: Vec<String> = issue
        .jurisdictions
        .iter()
        .filter(|d| d.active_liability)
        .map(|d| format!("Public Information Officer (PIO), {}", d.entity_code))
        .collect();

    let (applicant_name, applicant_addr) = match applicant {
        RtiApplicantMode::NamedCitizen {
            full_name,
            postal_address,
        } => (full_name.clone(), postal_address.clone()),
        RtiApplicantMode::LegalAidClinicProxy {
            ngo_name,
            ngo_registration_ref,
            filing_address,
        } => (
            format!("{ngo_name} (Public-Interest Legal Aid Proxy, Reg: {ngo_registration_ref})"),
            filing_address.clone(),
        ),
    };

    let acts_joined = rule.statutory_acts.join("; ");
    let pio_joined = addressed_pio_entities.join(" / ");
    let bottleneck_clause = match &issue.current_bottleneck {
        Some(b) => format!(
            "Tagged Stalling Desk: {} (File Ref: {})",
            b.desk_designation, b.file_reference_code
        ),
        None => "Administrative Silence Recorded: Zero desk movement logged prior to SLA expiry."
            .to_string(),
    };

    let subject_line = format!(
        "Application under Section 6(1) & Section 4(1)(d) of the Right to Information Act, 2005 regarding Statutory SLA Breach in Ward {} (Ref: {})",
        issue.ward_id, issue.issue_id
    );

    let body_text = format!(
        "FORM OF APPLICATION FOR SEEKING INFORMATION (RTI ACT, 2005)\n\
Date: {date_str}\n\
To: {pio_joined}\n\
Jurisdiction Scope: {} | Ward: {}\n\n\
1. Applicant Details:\n\
   Name: {applicant_name}\n\
   Postal Address for Reply: {applicant_addr}\n\n\
2. Subject:\n\
   {subject_line}\n\n\
3. Constitutional & Statutory Anchor:\n\
   - Constitutional Guarantee: {}\n\
   - Applicable Statutes: {acts_joined}\n\
   - Prescribed Statutory SLA: {} hours (Current Status: {})\n\
   - {bottleneck_clause}\n\n\
4. Verifiable Public Ledger Particulars:\n\
   - Canonical Issue ID: {}\n\
   - Street Block Geohash-7: {}\n\
   - Issue Summary: {} — {}\n\
   - Corroborated Affected Residents (Merkle Co-Signs): {} (Root: {})\n\
   - Cryptographic Photo Evidence SHA-256: {}\n\n\
5. Specific Information Requested under Section 6(1) & Section 4(1)(d):\n\
   (a) Certified copies of all daily file-notings, inspection reports, and movement registers pertaining to the above hazard since timestamp {}.\n\
   (b) Name, designation, and official contact of the specific officer(s) responsible for executing repairs within the {} hour statutory Right-to-Service timeline.\n\
   (c) Administrative and financial reasons recorded under Section 4(1)(d) of the RTI Act, 2005 for failing to remedy the hazard within the statutory period.\n\
   (d) Sanctioned work-order numbers, contractor allocations, and scheduled completion date for permanent rectification.\n\
   (e) Note on Proviso to Section 7(1): Where the hazard implicates life and public health ({}), information is requested within 48 hours.\n",
        register.jurisdiction_scope,
        issue.ward_id,
        rule.constitutional_anchor,
        rule.sla_hours,
        issue.stage.as_str(),
        issue.issue_id,
        issue.geohash_7,
        issue.title,
        issue.summary,
        issue.cosign_count,
        issue.cosign_merkle_root_hex,
        issue.primary_media_sha256_hex,
        issue.created_at_utc,
        rule.sla_hours,
        rule.constitutional_anchor,
    );

    let draft_sha256_hex = hex::encode(Sha256::digest(body_text.as_bytes()));
    let rti_reference_id = format!("rti-{}-{}", issue.issue_id, &draft_sha256_hex[..8]);

    Ok(StatutoryRtiDraft {
        rti_reference_id,
        template_id: rule.auto_rti_template_id.clone(),
        issue_id: issue.issue_id.clone(),
        ward_id: issue.ward_id.clone(),
        addressed_pio_entities,
        subject_line,
        body_text,
        evidence_blossom_sha256_hex: issue.primary_media_sha256_hex.clone(),
        draft_sha256_hex,
    })
}

fn escape_pdf_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        match ch {
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\\' => out.push_str("\\\\"),
            // Normalize non-ASCII em-dash or symbols to clean printable ASCII for Type1 Helvetica
            '—' | '–' => out.push('-'),
            c if c.is_ascii_graphic() || c == ' ' => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

fn wrap_lines(text: &str, max_cols: usize) -> Vec<String> {
    let mut wrapped = Vec::new();
    for raw_line in text.lines() {
        if raw_line.trim().is_empty() {
            wrapped.push(String::new());
            continue;
        }
        let mut current = String::new();
        for word in raw_line.split_whitespace() {
            if current.is_empty() {
                current.push_str(word);
            } else if current.len() + 1 + word.len() <= max_cols {
                current.push(' ');
                current.push_str(word);
            } else {
                wrapped.push(current);
                current = word.to_string();
            }
        }
        if !current.is_empty() {
            wrapped.push(current);
        }
    }
    wrapped
}

/// Compiles a `StatutoryRtiDraft` into a self-contained, standards-compliant **ISO 32000-1 PDF 1.4**
/// binary document (`%PDF-1.4 ... %%EOF`) with exact byte-offset `xref` entries and A4 pagination.
/// Zero external C/C++ libraries required—works natively on Android Go, iOS, and WASM PWAs.
pub fn render_minimal_pdf_bytes(draft: &StatutoryRtiDraft) -> Vec<u8> {
    let all_lines = wrap_lines(&draft.body_text, 86);
    const LINES_PER_PAGE: usize = 54;
    let chunks: Vec<&[String]> = if all_lines.is_empty() {
        vec![&[]]
    } else {
        all_lines.chunks(LINES_PER_PAGE).collect()
    };

    // Object ID layout:
    // 1 = Catalog, 2 = Pages, 3 = Font (Helvetica)
    // For page i (0..N): page_obj_id = 4 + i*2, content_obj_id = 5 + i*2
    let page_count = chunks.len();
    let total_objects = 3 + page_count * 2;
    let mut objects: Vec<Vec<u8>> = Vec::with_capacity(total_objects);

    // Obj 1: Catalog
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());

    // Obj 2: Pages root
    let kids_refs: Vec<String> = (0..page_count)
        .map(|i| format!("{} 0 R", 4 + i * 2))
        .collect();
    let pages_dict = format!(
        "<< /Type /Pages /Kids [{}] /Count {} >>",
        kids_refs.join(" "),
        page_count
    );
    objects.push(pages_dict.into_bytes());

    // Obj 3: Standard Type1 Helvetica Font
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec());

    for (i, page_lines) in chunks.iter().enumerate() {
        let page_obj_id = 4 + i * 2;
        let content_obj_id = page_obj_id + 1;

        let mut stream = String::from("BT\n/F1 10 Tf\n13 TL\n46 792 Td\n");
        for line in *page_lines {
            let escaped = escape_pdf_literal(line);
            stream.push_str(&format!("({escaped}) Tj\nT*\n"));
        }
        stream.push_str("ET\n");
        let stream_bytes = stream.into_bytes();

        let page_dict = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {} 0 R >>",
            content_obj_id
        );
        objects.push(page_dict.into_bytes());

        let mut content_obj = format!("<< /Length {} >>\nstream\n", stream_bytes.len()).into_bytes();
        content_obj.extend_from_slice(&stream_bytes);
        content_obj.extend_from_slice(b"endstream");
        objects.push(content_obj);
    }

    let mut pdf = Vec::with_capacity(4096);
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    let mut offsets = Vec::with_capacity(objects.len() + 1);
    offsets.push(0_usize); // Object 0 free head

    for (idx, body) in objects.iter().enumerate() {
        let obj_num = idx + 1;
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{obj_num} 0 obj\n").as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }

    let xref_offset = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", offsets.len()).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for &off in &offsets[1..] {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }

    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
            offsets.len(),
            xref_offset
        )
        .as_bytes(),
    );
    pdf
}
