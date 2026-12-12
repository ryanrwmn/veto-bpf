use std::collections::HashSet;
use thiserror::Error;
use veto_crypto::{
    attestation_signing_digest, build_verdict, canonical_syscall_digest, sign_digest, verify_digest,
    AttestationPublicKey, AttestationSecretKey, AttestationSignature, CryptoError, VetoAction,
    VetoEvent, VetoHookType, VetoVerdict, VETO_DIGEST_LEN,
};
use veto_merkle::{verify_inclusion_proof, Digest32, InclusionProof, Rfc6962MerkleLog, SignedTreeHead};

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("attestation signature verification failed for event {event_id}")]
    InvalidSignature { event_id: u64 },
    #[error("merkle proof verification failed for event {event_id} at index {leaf_index}")]
    InvalidMerkleProof { event_id: u64, leaf_index: usize },
}

#[derive(Debug, Clone, Default)]
pub struct PolicyEngine {
    pub denied_paths: HashSet<String>,
    pub hitl_required_hooks: HashSet<u32>,
}

impl PolicyEngine {
    pub fn evaluate(&self, event: &VetoEvent) -> (VetoAction, u32) {
        let target = c_bytes_to_str(&event.target_path);
        if self.denied_paths.contains(target) {
            return (VetoAction::Deny, 1001);
        }
        if self.hitl_required_hooks.contains(&event.hook_type) {
            return (VetoAction::RequireHitl, 2001);
        }
        (VetoAction::Allow, 0)
    }
}

#[derive(Debug, Clone)]
pub struct AttestedAuditRecord {
    pub leaf_index: usize,
    pub event: VetoEvent,
    pub verdict: VetoVerdict,
    pub signing_digest: [u8; VETO_DIGEST_LEN],
    pub signature: AttestationSignature,
    pub sth: SignedTreeHead,
    pub proof: InclusionProof,
}

pub struct VetoAuditCoordinator {
    pk: AttestationPublicKey,
    sk: AttestationSecretKey,
    policy: PolicyEngine,
    merkle_log: Rfc6962MerkleLog,
    epoch: u64,
    hedged_signing: bool,
}

impl VetoAuditCoordinator {
    pub fn new(
        pk: AttestationPublicKey,
        sk: AttestationSecretKey,
        policy: PolicyEngine,
        hedged_signing: bool,
    ) -> Self {
        Self {
            pk,
            sk,
            policy,
            merkle_log: Rfc6962MerkleLog::new(),
            epoch: 1,
            hedged_signing,
        }
    }

    pub fn public_key(&self) -> &AttestationPublicKey {
        &self.pk
    }

    pub fn merkle_log(&self) -> &Rfc6962MerkleLog {
        &self.merkle_log
    }

    pub fn process_event(
        &mut self,
        event: VetoEvent,
        hitl_override: Option<VetoAction>,
    ) -> Result<AttestedAuditRecord, DaemonError> {
        let (mut action, mut reason_code) = self.policy.evaluate(&event);
        if action == VetoAction::RequireHitl {
            if let Some(decision) = hitl_override {
                action = decision;
                reason_code = if decision == VetoAction::Allow {
                    2100
                } else {
                    2101
                };
            } else {
                action = VetoAction::Deny;
                reason_code = 2002;
            }
        }

        let sys_digest = canonical_syscall_digest(&event);
        let sign_digest_bytes = attestation_signing_digest(&sys_digest, action, self.epoch);
        let signature = sign_digest(&self.sk, &sign_digest_bytes, self.hedged_signing)?;

        if !verify_digest(&self.pk, &sign_digest_bytes, &signature) {
            return Err(DaemonError::InvalidSignature {
                event_id: event.event_id,
            });
        }

        let verdict = build_verdict(
            event.event_id,
            self.epoch,
            action,
            reason_code,
            &sign_digest_bytes,
            &signature,
        );

        let leaf_index = self.merkle_log.append_audit_entry(&event, &verdict);
        let sth = self.merkle_log.signed_tree_head();
        let proof = self
            .merkle_log
            .inclusion_proof(leaf_index, sth.tree_size as usize)
            .map_err(|_| DaemonError::InvalidMerkleProof {
                event_id: event.event_id,
                leaf_index,
            })?;

        let leaf_hash: Digest32 = self
            .merkle_log
            .leaf_hash(leaf_index)
            .ok_or(DaemonError::InvalidMerkleProof {
                event_id: event.event_id,
                leaf_index,
            })?;

        if !verify_inclusion_proof(&leaf_hash, &proof, &sth.root_hash) {
            return Err(DaemonError::InvalidMerkleProof {
                event_id: event.event_id,
                leaf_index,
            });
        }

        self.epoch = self.epoch.saturating_add(1);

        Ok(AttestedAuditRecord {
            leaf_index,
            event,
            verdict,
            signing_digest: sign_digest_bytes,
            signature,
            sth,
            proof,
        })
    }
}

fn c_bytes_to_str(buf: &[u8]) -> &str {
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..nul_pos]).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytemuck::Zeroable;
    use veto_crypto::{generate_keypair, VETO_TARGET_PATH_LEN};

    fn make_event(id: u64, hook: VetoHookType, path: &str) -> VetoEvent {
        let mut ev = VetoEvent::zeroed();
        ev.event_id = id;
        ev.pid = 1200 + id as u32;
        ev.tid = 1200 + id as u32;
        ev.uid = 1000;
        ev.gid = 1000;
        ev.hook_type = hook as u32;
        let bytes = path.as_bytes();
        let n = bytes.len().min(VETO_TARGET_PATH_LEN - 1);
        ev.target_path[..n].copy_from_slice(&bytes[..n]);
        ev
    }

    #[test]
    fn coordinator_attests_and_verifies_merkle_inclusion() {
        let (pk, sk) = generate_keypair().expect("keygen should succeed");
        let mut policy = PolicyEngine::default();
        policy.denied_paths.insert("/etc/shadow".to_string());
        policy.hitl_required_hooks.insert(VetoHookType::BprmCheck as u32);

        let mut coord = VetoAuditCoordinator::new(pk, sk, policy, false);

        let rec1 = coord
            .process_event(
                make_event(1, VetoHookType::FileOpen, "/etc/shadow"),
                None,
            )
            .expect("denied event should attest");
        assert_eq!(rec1.verdict.action, VetoAction::Deny as u32);
        assert_eq!(rec1.sth.tree_size, 1);

        let rec2 = coord
            .process_event(
                make_event(2, VetoHookType::BprmCheck, "/usr/bin/python3"),
                Some(VetoAction::Allow),
            )
            .expect("hitl-approved exec should attest");
        assert_eq!(rec2.verdict.action, VetoAction::Allow as u32);
        assert_eq!(rec2.sth.tree_size, 2);
        assert!(verify_digest(&pk, &rec2.signing_digest, &rec2.signature));
    }

    #[test]
    fn policy_engine_requires_hitl_for_socket_connect_and_file_open() {
        let mut engine = PolicyEngine::default();
        engine.hitl_required_hooks.insert(VetoHookType::SocketConnect as u32);
        engine.hitl_required_hooks.insert(VetoHookType::FileOpen as u32);

        let ev_sock = make_event(10, VetoHookType::SocketConnect, "/var/log/syslog");
        assert_eq!(engine.evaluate(&ev_sock).0, VetoAction::RequireHitl);

        let ev_file = make_event(11, VetoHookType::FileOpen, "/var/log/syslog");
        assert_eq!(engine.evaluate(&ev_file).0, VetoAction::RequireHitl);
    }

}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct DaemonPolicyConfig {
    #[serde(default)]
    pub denied_paths: Vec<String>,
    #[serde(default)]
    pub hitl_bprm_check: bool,
    #[serde(default)]
    pub hitl_socket_connect: bool,
    #[serde(default)]
    pub hitl_file_open: bool,
}

impl DaemonPolicyConfig {
    pub fn from_toml_str(raw: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(raw)
    }

    pub fn into_policy_engine(self) -> PolicyEngine {
        let mut engine = PolicyEngine::default();
        for path in self.denied_paths {
            engine.denied_paths.insert(path);
        }
        if self.hitl_bprm_check {
            engine.hitl_required_hooks.insert(VetoHookType::BprmCheck as u32);
        }
        if self.hitl_socket_connect {
            engine
                .hitl_required_hooks
                .insert(VetoHookType::SocketConnect as u32);
        }
        if self.hitl_file_open {
            engine
                .hitl_required_hooks
                .insert(VetoHookType::FileOpen as u32);
        }
        engine
    }
}

#[cfg(test)]
mod toml_policy_tests {
    use super::*;

    #[test]
    fn parses_toml_policy_and_builds_engine() {
        let raw = r#"
denied_paths = ["/etc/shadow", "/root/.ssh/id_ed25519"]
hitl_bprm_check = true
"#;
        let cfg = DaemonPolicyConfig::from_toml_str(raw).expect("valid TOML config");
        let engine = cfg.into_policy_engine();
        assert!(engine.denied_paths.contains("/etc/shadow"));
        assert!(engine.hitl_required_hooks.contains(&(VetoHookType::BprmCheck as u32)));
    }

    #[test]
    fn parses_all_hitl_hook_flags_from_toml() {
        let raw = r#"
denied_paths = ["/etc/shadow"]
hitl_bprm_check = true
hitl_socket_connect = true
hitl_file_open = true
"#;
        let cfg = DaemonPolicyConfig::from_toml_str(raw).expect("valid full TOML config");
        let engine = cfg.into_policy_engine();
        assert!(engine.hitl_required_hooks.contains(&(VetoHookType::BprmCheck as u32)));
        assert!(engine.hitl_required_hooks.contains(&(VetoHookType::SocketConnect as u32)));
        assert!(engine.hitl_required_hooks.contains(&(VetoHookType::FileOpen as u32)));
    }
}
