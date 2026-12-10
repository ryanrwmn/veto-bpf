use bytemuck::{Pod, Zeroable};
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{SerDes, Signer, Verifier};
use sha2::{Digest, Sha256};
use std::mem::{align_of, offset_of, size_of};
use thiserror::Error;

pub const VETO_DIGEST_LEN: usize = 32;
pub const VETO_ADDR_LEN: usize = 16;
pub const VETO_COMM_LEN: usize = 16;
pub const VETO_TARGET_PATH_LEN: usize = 128;

pub const SYSCALL_DIGEST_DOMAIN: &[u8] = b"veto-bpf:syscall-digest:v1";
pub const HITL_SIGNATURE_CONTEXT: &[u8] = b"veto-bpf:hitl-attestation:v1";

pub const SLH_DSA_SHA2_128S_PK_LEN: usize = slh_dsa_sha2_128s::PK_LEN;
pub const SLH_DSA_SHA2_128S_SK_LEN: usize = slh_dsa_sha2_128s::SK_LEN;
pub const SLH_DSA_SHA2_128S_SIG_LEN: usize = slh_dsa_sha2_128s::SIG_LEN;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VetoHookType {
    BprmCheck = 1,
    SocketConnect = 2,
    FileOpen = 3,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VetoAction {
    Deny = 0,
    Allow = 1,
    RequireHitl = 2,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Pod, Zeroable)]
pub struct VetoEvent {
    pub event_id: u64,
    pub timestamp_ns: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    pub tid: u32,
    pub uid: u32,
    pub gid: u32,
    pub hook_type: u32,
    pub open_flags: u32,
    pub dst_port: u16,
    pub addr_family: u16,
    pub _pad0: u32,
    pub payload_digest: [u8; VETO_DIGEST_LEN],
    pub dst_addr: [u8; VETO_ADDR_LEN],
    pub comm: [u8; VETO_COMM_LEN],
    pub target_path: [u8; VETO_TARGET_PATH_LEN],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Pod, Zeroable)]
pub struct VetoVerdictKey {
    pub event_id: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Pod, Zeroable)]
pub struct VetoVerdict {
    pub event_id: u64,
    pub epoch: u64,
    pub action: u32,
    pub reason_code: u32,
    pub attestation_digest: [u8; VETO_DIGEST_LEN],
    pub _pad0: [u8; 8],
}

const _: () = {
    assert!(size_of::<VetoEvent>() == 248);
    assert!(align_of::<VetoEvent>() == 8);
    assert!(offset_of!(VetoEvent, event_id) == 0);
    assert!(offset_of!(VetoEvent, timestamp_ns) == 8);
    assert!(offset_of!(VetoEvent, cgroup_id) == 16);
    assert!(offset_of!(VetoEvent, pid) == 24);
    assert!(offset_of!(VetoEvent, tid) == 28);
    assert!(offset_of!(VetoEvent, uid) == 32);
    assert!(offset_of!(VetoEvent, gid) == 36);
    assert!(offset_of!(VetoEvent, hook_type) == 40);
    assert!(offset_of!(VetoEvent, open_flags) == 44);
    assert!(offset_of!(VetoEvent, dst_port) == 48);
    assert!(offset_of!(VetoEvent, addr_family) == 50);
    assert!(offset_of!(VetoEvent, _pad0) == 52);
    assert!(offset_of!(VetoEvent, payload_digest) == 56);
    assert!(offset_of!(VetoEvent, dst_addr) == 88);
    assert!(offset_of!(VetoEvent, comm) == 104);
    assert!(offsetof!(VetoEvent, target_path) == 120);

    assert!(size_of::<VetoVerdictKey>() == 8);
    assert!(align_of::<VetoVerdictKey>() == 8);

    assert!(size_of::<VetoVerdict>() == 64);
    assert!(align_of::<VetoVerdict>() == 8);
    assert!(offset_of!(VetoVerdict, event_id) == 0);
    assert!(offset_of!(VetoVerdict, epoch) == 8);
    assert!(offset_of!(VetoVerdict, action) == 16);
    assert!(offset_of!(VetoVerdict, reason_code) == 20);
    assert!(offset_of!(VetoVerdict, attestation_digest) == 24);
    assert!(offset_of!(VetoVerdict, _pad0) == 56);
};

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("fips205 key generation failed")]
    KeyGenFailed,
    #[error("fips205 signing failed")]
    SigningFailed,
    #[error("invalid public key length: expected {expected}, got {actual}")]
    InvalidPublicKeyLen { expected: usize, actual: usize },
    #[error("invalid secret key length: expected {expected}, got {actual}")]
    InvalidSecretKeyLen { expected: usize, actual: usize },
    #[error("invalid signature length: expected {expected}, got {actual}")]
    InvalidSignatureLen { expected: usize, actual: usize },
    #[error("malformed public key bytes")]
    MalformedPublicKey,
    #[error("malformed secret key bytes")]
    MalformedSecretKey,
    #[error("malformed signature bytes")]
    MalformedSignature,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttestationPublicKey(pub [u8; SLH_DSA_SHA2_128S_PK_LEN]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationSecretKey(pub [u8; SLH_DSA_SHA2_128S_SK_LEN]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationSignature(pub [u8; SLH_DSA_SHA2_128S_SIG_LEN]);

impl AttestationPublicKey {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != SLH_DSA_SHA2_128S_PK_LEN {
            return Err(CryptoError::InvalidPublicKeyLen {
                expected: SLH_DSA_SHA2_128S_PK_LEN,
                actual: bytes.len(),
            });
        }
        let mut arr = [0u8; SLH_DSA_SHA2_128S_PK_LEN];
        arr.copy_from_slice(bytes);
        let _ = slh_dsa_sha2_128s::PublicKey::try_from_bytes(&arr)
            .map_err(|_| CryptoError::MalformedPublicKey)?;
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; SLH_DSA_SHA2_128S_PK_LEN] {
        &self.0
    }
}

impl AttestationSecretKey {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != SLH_DSA_SHA2_128S_SK_LEN {
            return Err(CryptoError::InvalidSecretKeyLen {
                expected: SLH_DSA_SHA2_128S_SK_LEN,
                actual: bytes.len(),
            });
        }
        let mut arr = [0u8; SLH_DSA_SHA2_128S_SK_LEN];
        arr.copy_from_slice(bytes);
        let _ = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(&arr)
            .map_err(|_| CryptoError::MalformedSecretKey)?;
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; SLH_DSA_SHA2_128S_SK_LEN] {
        &self.0
    }
}

impl AttestationSignature {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != SLH_DSA_SHA2_128S_SIG_LEN {
            return Err(CryptoError::InvalidSignatureLen {
                expected: SLH_DSA_SHA2_128S_SIG_LEN,
                actual: bytes.len(),
            });
        }
        let mut arr = [0u8; SLH_DSA_SHA2_128S_SIG_LEN];
        arr.copy_from_slice(bytes);
        let _ = slh_dsa_sha2_128s::Signature::try_from_bytes(&arr)
            .map_err(|_| CryptoError::MalformedSignature)?;
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; SLH_DSA_SHA2_128S_SIG_LEN] {
        &self.0
    }
}

impl Drop for AttestationSecretKey {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
    }
}

pub fn generate_keypair() -> Result<(AttestationPublicKey, AttestationSecretKey), CryptoError> {
    let (pk, sk) = slh_dsa_sha2_128s::try_keygen().map_err(|_| CryptoError::KeyGenFailed)?;
    Ok((
        AttestationPublicKey(pk.into_bytes()),
        AttestationSecretKey(sk.into_bytes()),
    ))
}

pub fn canonical_syscall_digest(event: &VetoEvent) -> [u8; VETO_DIGEST_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(SYSCALL_DIGEST_DOMAIN);
    hasher.update(event.event_id.to_le_bytes());
    hasher.update(event.cgroup_id.to_le_bytes());
    hasher.update(event.pid.to_le_bytes());
    hasher.update(event.tid.to_le_bytes());
    hasher.update(event.uid.to_le_bytes());
    hasher.update(event.gid.to_le_bytes());
    hasher.update(event.hook_type.to_le_bytes());
    hasher.update(event.open_flags.to_le_bytes());
    hasher.update(event.dst_port.to_le_bytes());
    hasher.update(event.addr_family.to_le_bytes());
    hasher.update(event.payload_digest);
    hasher.update(event.dst_addr);
    hasher.update(event.comm);
    hasher.update(event.target_path);

    let result = hasher.finalize();
    let mut digest = [0u8; VETO_DIGEST_LEN];
    digest.copy_from_slice(&result);
    digest
}

pub fn attestation_signing_digest(
    syscall_digest: &[u8; VETO_DIGEST_LEN],
    action: VetoAction,
    epoch: u64,
) -> [u8; VETO_DIGEST_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(SYSCALL_DIGEST_DOMAIN);
    hasher.update(syscall_digest);
    hasher.update((action as u32).to_le_bytes());
    hasher.update(epoch.to_le_bytes());

    let result = hasher.finalize();
    let mut out = [0u8; VETO_DIGEST_LEN];
    out.copy_from_slice(&result);
    out
}

pub fn sign_digest(
    sk: &AttestationSecretKey,
    digest: &[u8; VETO_DIGEST_LEN],
    hedged: bool,
) -> Result<AttestationSignature, CryptoError> {
    let private_key = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(&sk.0)
        .map_err(|_| CryptoError::MalformedSecretKey)?;
    let sig = private_key
        .try_sign(digest, HITL_SIGNATURE_CONTEXT, hedged)
        .map_err(|_| CryptoError::SigningFailed)?;
    Ok(AttestationSignature(sig.into_bytes()))
}

pub fn verify_digest(
    pk: &AttestationPublicKey,
    digest: &[u8; VETO_DIGEST_LEN],
    signature: &AttestationSignature,
) -> bool {
    let Ok(public_key) = slh_dsa_sha2_128s::PublicKey::try_from_bytes(&pk.0) else {
        return false;
    };
    let Ok(sig) = slh_dsa_sha2_128s::Signature::try_from_bytes(signature.as_bytes()) else {
        return false;
    };
    public_key.verify(digest, &sig, HITL_SIGNATURE_CONTEXT)
}

pub fn build_verdict(
    event_id: u64,
    epoch: u64,
    action: VetoAction,
    reason_code: u32,
    signing_digest: &[u8; VETO_DIGEST_LEN],
    signature: &AttestationSignature,
) -> VetoVerdict {
    let mut hasher = Sha256::new();
    hasher.update(signing_digest);
    hasher.update(signature.as_bytes());
    let sum = hasher.finalize();

    let mut attestation_digest = [0u8; VETO_DIGEST_LEN];
    attestation_digest.copy_from_slice(&sum);

    VetoVerdict {
        event_id,
        epoch,
        action: action as u32,
        reason_code,
        attestation_digest,
        _pad0: [0u8; 8],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(event_id: u64, target: &str) -> VetoEvent {
        let mut ev = VetoEvent::zeroed();
        ev.event_id = event_id;
        ev.timestamp_ns = 1_700_000_000_000_000_000;
        ev.cgroup_id = 4201;
        ev.pid = 9001;
        ev.tid = 9002;
        ev.uid = 1000;
        ev.gid = 1000;
        ev.hook_type = VetoHookType::BprmCheck as u32;
        ev.open_flags = 0;
        ev.dst_port = 0;
        ev.addr_family = 0;
        ev.payload_digest = [0xAB; VETO_DIGEST_LEN];
        ev.comm[..5].copy_from_slice(b"agent");
        let bytes = target.as_bytes();
        let copy_len = bytes.len().min(VETO_TARGET_PATH_LEN - 1);
        ev.target_path[..copy_len].copy_from_slice(&bytes[..copy_len]);
        ev
    }

    #[test]
    fn pod_roundtrip_and_zero_padding() {
        let ev = sample_event(77, "/usr/bin/curl");
        let raw_bytes: &[u8] = bytemuck::bytes_of(&ev);
        assert_eq!(raw_bytes.len(), 248);

        let decoded: &VetoEvent = bytemuck::from_bytes(raw_bytes);
        assert_eq!(*decoded, ev);

        let verdict = VetoVerdict {
            event_id: 77,
            epoch: 3,
            action: VetoAction::Allow as u32,
            reason_code: 0,
            attestation_digest: [0x11; VETO_DIGEST_LEN],
            _pad0: [0u8; 8],
        };
        let v_bytes = bytemuck::bytes_of(&verdict);
        assert_eq!(v_bytes.len(), 64);
        assert_eq!(*bytemuck::from_bytes::<VetoVerdict>(v_bytes), verdict);
    }

    #[test]
    fn deterministic_digest_ignores_timestamp_and_sensitive_to_syscall_fields() {
        let mut ev1 = sample_event(101, "/bin/sh");
        let mut ev2 = sample_event(101, "/bin/sh");
        ev2.timestamp_ns += 999_999_999;

        let d1 = canonical_syscall_digest(&ev1);
        let d2 = canonical_syscall_digest(&ev2);
        assert_eq!(d1, d2);

        ev1.target_path[0] = b'X';
        let d3 = canonical_syscall_digest(&ev1);
        assert_ne!(d1, d3);
    }

    #[test]
    fn slh_dsa_sha2_128s_deterministic_sign_and_verify() {
        let (pk, sk) = generate_keypair().expect("keygen should succeed");
        let ev = sample_event(500, "/etc/shadow");
        let sys_digest = canonical_syscall_digest(&ev);
        let sign_digest_bytes = attestation_signing_digest(&sys_digest, VetoAction::Allow, 1);

        let sig_a = sign_digest(&sk, &sign_digest_bytes, false).expect("sign should succeed");
        let sig_b = sign_digest(&sk, &sign_digest_bytes, false).expect("sign should succeed");

        assert_eq!(sig_a.as_bytes().len(), SLH_DSA_SHA2_128S_SIG_LEN);
        assert_eq!(sig_a, sig_b, "hedged=false must be deterministic");
        assert!(verify_digest(&pk, &sign_digest_bytes, &sig_a));

        let mut tampered_digest = sign_digest_bytes;
        tampered_digest[31] ^= 0x01;
        assert!(!verify_digest(&pk, &tampered_digest, &sig_a));

        let (other_pk, _) = generate_keypair().expect("second keygen should succeed");
        assert!(!verify_digest(&other_pk, &sign_digest_bytes, &sig_a));
    }
}
