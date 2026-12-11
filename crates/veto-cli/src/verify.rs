use std::fs;
use std::path::Path;

use anyhow::{bail, Context};

#[derive(Debug, PartialEq, Eq)]
pub struct AuditSummary {
    pub entries: u64,
    pub allow_count: u64,
    pub deny_count: u64,
    pub tree_size: u64,
    pub root_hash: String,
    pub slh_dsa_pk: String,
}

fn extract_u64(line: &str, key: &str) -> Option<u64> {
    let rest = line.split_once(key)?.1;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

fn extract_bool(line: &str, key: &str) -> Option<bool> {
    let rest = line.split_once(key)?.1;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn extract_str(line: &str, key: &str) -> Option<String> {
    let rest = line.split_once(key)?.1;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn is_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn verify_audit_str(content: &str) -> anyhow::Result<AuditSummary> {
    let lines: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    if lines.is_empty() {
        bail!("audit bundle is empty");
    }

    let mut expected_leaf = 0u64;
    let mut allow_count = 0u64;
    let mut deny_count = 0u64;
    let mut sth_seen: Option<(u64, String, String)> = None;

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let rec_type = extract_str(line, "\"type\":\"")
            .with_context(|| format!("line {line_no}: missing type field"))?;

        match rec_type.as_str() {
            "audit" => {
                if sth_seen.is_some() {
                    bail!("line {line_no}: audit entry found after final STH checkpoint");
                }
                let leaf_index = extract_u64(line, "\"leaf_index\":")
                    .with_context(|| format!("line {line_no}: missing leaf_index"))?;
                if leaf_index != expected_leaf {
                    bail!(
                        "line {line_no}: leaf continuity broken (expected {expected_leaf}, got {leaf_index})"
                    );
                }

                let sig_ok = extract_bool(line, "\"sig_ok\":")
                    .with_context(|| format!("line {line_no}: missing sig_ok"))?;
                if !sig_ok {
                    bail!("line {line_no}: SLH-DSA signature check failed at leaf {leaf_index}");
                }

                let proof_ok = extract_bool(line, "\"proof_ok\":")
                    .with_context(|| format!("line {line_no}: missing proof_ok"))?;
                if !proof_ok {
                    bail!("line {line_no}: RFC 6962 inclusion proof failed at leaf {leaf_index}");
                }

                let action = extract_str(line, "\"action\":\"")
                    .with_context(|| format!("line {line_no}: missing action"))?;
                match action.as_str() {
                    "ALLOW" => allow_count += 1,
                    "DENY" => deny_count += 1,
                    other => bail!("line {line_no}: unknown action '{other}'"),
                }

                expected_leaf += 1;
            }
            "sth" => {
                if sth_seen.is_some() {
                    bail!("line {line_no}: duplicate STH record");
                }
                let tree_size = extract_u64(line, "\"tree_size\":")
                    .with_context(|| format!("line {line_no}: missing tree_size"))?;
                let root_hash = extract_str(line, "\"root_hash\":\"")
                    .with_context(|| format!("line {line_no}: missing root_hash"))?;
                let slh_dsa_pk = extract_str(line, "\"slh_dsa_pk\":\"")
                    .with_context(|| format!("line {line_no}: missing slh_dsa_pk"))?;

                if !is_hex_len(&root_hash, 64) {
                    bail!("line {line_no}: invalid 32-byte hex root_hash");
                }
                if !is_hex_len(&slh_dsa_pk, 64) {
                    bail!("line {line_no}: invalid 32-byte hex slh_dsa_pk");
                }
                sth_seen = Some((tree_size, root_hash, slh_dsa_pk));
            }
            other => bail!("line {line_no}: unexpected record type '{other}'"),
        }
    }

    let Some((tree_size, root_hash, slh_dsa_pk)) = sth_seen else {
        bail!("audit bundle missing final STH checkpoint");
    };

    if tree_size != expected_leaf {
        bail!("STH tree_size mismatch (STH={tree_size}, audit_entries={expected_leaf})");
    }

    Ok(AuditSummary {
        entries: expected_leaf,
        allow_count,
        deny_count,
        tree_size,
        root_hash,
        slh_dsa_pk,
    })
}

pub fn run_verify_audit(path: &Path) -> anyhow::Result<()> {
    let body = fs::read_to_string(path)
        .with_context(|| format!("failed to read audit file {}", path.display()))?;
    let summary = verify_audit_str(&body)?;
    println!(
        "audit_valid=true entries={} allow={} deny={} tree_size={} root={} pk={}",
        summary.entries,
        summary.allow_count,
        summary.deny_count,
        summary.tree_size,
        &summary.root_hash[..16],
        &summary.slh_dsa_pk[..16]
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_audit_accepts_valid_bundle() {
        let sample = concat!(
            "{\"type\":\"audit\",\"leaf_index\":0,\"event_id\":1,\"action\":\"ALLOW\",\"hook\":\"BPRM_EXEC\",\"target\":\"/usr/bin/curl\",\"sig_ok\":true,\"proof_ok\":true,\"proof_len\":0}\n",
            "{\"type\":\"audit\",\"leaf_index\":1,\"event_id\":2,\"action\":\"DENY\",\"hook\":\"FILE_OPEN\",\"target\":\"/etc/shadow\",\"sig_ok\":true,\"proof_ok\":true,\"proof_len\":1}\n",
            "{\"type\":\"sth\",\"tree_size\":2,\"root_hash\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"slh_dsa_pk\":\"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\"}\n"
        );
        let summary = verify_audit_str(sample).expect("valid audit bundle should verify");
        assert_eq!(summary.entries, 2);
        assert_eq!(summary.allow_count, 1);
        assert_eq!(summary.deny_count, 1);
        assert_eq!(summary.tree_size, 2);
    }

    #[test]
    fn verify_audit_rejects_leaf_gap_or_bad_sig() {
        let bad_gap = concat!(
            "{\"type\":\"audit\",\"leaf_index\":1,\"event_id\":2,\"action\":\"DENY\",\"hook\":\"FILE_OPEN\",\"target\":\"/etc/shadow\",\"sig_ok\":true,\"proof_ok\":true,\"proof_len\":1}\n",
            "{\"type\":\"sth\",\"tree_size\":1,\"root_hash\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"slh_dsa_pk\":\"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\"}\n"
        );
        assert!(verify_audit_str(bad_gap).is_err());

        let bad_sig = concat!(
            "{\"type\":\"audit\",\"leaf_index\":0,\"event_id\":1,\"action\":\"ALLOW\",\"hook\":\"BPRM_EXEC\",\"target\":\"/usr/bin/curl\",\"sig_ok\":false,\"proof_ok\":true,\"proof_len\":0}\n",
            "{\"type\":\"sth\",\"tree_size\":1,\"root_hash\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"slh_dsa_pk\":\"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\"}\n"
        );
        assert!(verify_audit_str(bad_sig).is_err());
    }
}
