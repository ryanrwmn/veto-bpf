use bytemuck::{Pod, Zeroable};
use sha2::{Digest, Sha256};
use thiserror::Error;
use veto_crypto::{VETO_DIGEST_LEN, VetoEvent, VetoVerdict};

pub const RFC6962_LEAF_PREFIX: u8 = 0x00;
pub const RFC6962_NODE_PREFIX: u8 = 0x01;

pub type Digest32 = [u8; VETO_DIGEST_LEN];

#[derive(Debug, Error)]
pub enum MerkleError {
    #[error("leaf index {index} out of bounds for tree of size {tree_size}")]
    IndexOutOfBounds { index: usize, tree_size: usize },
    #[error("empty audit proof cannot verify inclusion")]
    EmptyProof,
}

/// Canonical wire encoding of an audited kernel event + attestation verdict:
/// `VetoEvent` (248 bytes) || `VetoVerdict` (64 bytes) = 312 bytes.
pub fn encode_audit_entry(event: &VetoEvent, verdict: &VetoVerdict) -> [u8; 312] {
    let mut buf = [0u8; 312];
    buf[..248].copy_from_slice(bytemuck::bytes_of(event));
    buf[248..312].copy_from_slice(bytemuck::bytes_of(verdict));
    buf
}

/// Computes `SHA-256(0x00 || leaf_data)` per RFC 6962 Section 2.1.
pub fn hash_leaf(leaf_data: &[u8]) -> Digest32 {
    let mut hasher = Sha256::new();
    hasher.update([RFC6962_LEAF_PREFIX]);
    hasher.update(leaf_data);
    let out = hasher.finalize();
    let mut digest = [0u8; VETO_DIGEST_LEN];
    digest.copy_from_slice(&out);
    digest
}

/// Computes `SHA-256(0x01 || left || right)` per RFC 6962 Section 2.1.
pub fn hash_node(left: &Digest32, right: &Digest32) -> Digest32 {
    let mut hasher = Sha256::new();
    hasher.update([RFC6962_NODE_PREFIX]);
    hasher.update(left);
    hasher.update(right);
    let out = hasher.finalize();
    let mut digest = [0u8; VETO_DIGEST_LEN];
    digest.copy_from_slice(&out);
    digest
}

/// Returns the largest power of two strictly less than `n` (requires `n > 1`).
pub fn largest_pow2_less_than(n: usize) -> usize {
    debug_assert!(n > 1);
    let bits = usize::BITS - 1 - n.leading_zeros();
    let mut k = 1usize << bits;
    if k == n {
        k >>= 1;
    }
    k
}

/// Computes the RFC 6962 Merkle Tree Hash over a slice of pre-hashed leaf digests `0x00 || d`.
pub fn merkle_tree_hash_from_leaves(leaves: &[Digest32]) -> Digest32 {
    match leaves.len() {
        0 => {
            let out = Sha256::digest([]);
            let mut digest = [0u8; VETO_DIGEST_LEN];
            digest.copy_from_slice(&out);
            digest
        }
        1 => leaves[0],
        n => {
            let k = largest_pow2_less_than(n);
            let left = merkle_tree_hash_from_leaves(&leaves[..k]);
            let right = merkle_tree_hash_from_leaves(&leaves[k..]);
            hash_node(&left, &right)
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Pod, Zeroable)]
pub struct SignedTreeHead {
    pub tree_size: u64,
    pub root_hash: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionProof {
    pub leaf_index: usize,
    pub tree_size: usize,
    /// Sibling hashes ordered bottom-up (leaf level toward root).
    pub audit_path: Vec<Digest32>,
}

#[derive(Debug, Clone, Default)]
pub struct Rfc6962MerkleLog {
    /// Stores RFC 6962 leaf hashes (`SHA-256(0x00 || entry_bytes)`).
    leaf_hashes: Vec<Digest32>,
}

impl Rfc6962MerkleLog {
    pub fn new() -> Self {
        Self {
            leaf_hashes: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.leaf_hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaf_hashes.is_empty()
    }

    pub fn leaf_hash(&self, index: usize) -> Option<Digest32> {
        self.leaf_hashes.get(index).copied()
    }

    /// Appends raw entry bytes (`0x00 || entry_bytes` hashed) and returns the 0-based leaf index.
    pub fn append_raw(&mut self, entry_bytes: &[u8]) -> usize {
        let leaf = hash_leaf(entry_bytes);
        let idx = self.leaf_hashes.len();
        self.leaf_hashes.push(leaf);
        idx
    }

    /// Appends a `(VetoEvent, VetoVerdict)` pair and returns the 0-based leaf index.
    pub fn append_audit_entry(&mut self, event: &VetoEvent, verdict: &VetoVerdict) -> usize {
        let encoded = encode_audit_entry(event, verdict);
        self.append_raw(&encoded)
    }

    /// Returns the current Merkle root and leaf count.
    pub fn signed_tree_head(&self) -> SignedTreeHead {
        SignedTreeHead {
            tree_size: self.leaf_hashes.len() as u64,
            root_hash: merkle_tree_hash_from_leaves(&self.leaf_hashes),
        }
    }

    /// Generates an RFC 6962 inclusion proof for `leaf_index` in `D[0..tree_size]`.
    pub fn inclusion_proof(
        &self,
        leaf_index: usize,
        tree_size: usize,
    ) -> Result<InclusionProof, MerkleError> {
        if tree_size == 0 || leaf_index >= tree_size || tree_size > self.leaf_hashes.len() {
            return Err(MerkleError::IndexOutOfBounds {
                index: leaf_index,
                tree_size,
            });
        }

        let mut path = Vec::new();
        build_path(&self.leaf_hashes[..tree_size], leaf_index, &mut path);

        Ok(InclusionProof {
            leaf_index,
            tree_size,
            audit_path: path,
        })
    }
}

fn build_path(leaves: &[Digest32], index: usize, out: &mut Vec<Digest32>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_pow2_less_than(n);
    if index < k {
        build_path(&leaves[..k], index, out);
        out.push(merkle_tree_hash_from_leaves(&leaves[k..]));
    } else {
        build_path(&leaves[k..], index - k, out);
        out.push(merkle_tree_hash_from_leaves(&leaves[..k]));
    }
}

/// Verifies an inclusion proof for `leaf_hash` (`SHA-256(0x00 || entry_bytes)`) against `expected_root`.
pub fn verify_inclusion_proof(
    leaf_hash: &Digest32,
    proof: &InclusionProof,
    expected_root: &Digest32,
) -> bool {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return false;
    }
    if proof.tree_size == 1 {
        return proof.audit_path.is_empty() && leaf_hash == expected_root;
    }
    if proof.audit_path.is_empty() {
        return false;
    }

    let computed = root_from_inclusion_proof(*leaf_hash, proof.leaf_index, proof.tree_size, &proof.audit_path);
    match computed {
        Some(root) => &root == expected_root,
        None => false,
    }
}

fn root_from_inclusion_proof(
    leaf: Digest32,
    index: usize,
    tree_size: usize,
    path: &[Digest32],
) -> Option<Digest32> {
    if tree_size == 1 {
        return if path.is_empty() { Some(leaf) } else { None };
    }
    let k = largest_pow2_less_than(tree_size);
    let (&sibling, rest) = path.split_last()?;

    if index < k {
        let left = root_from_inclusion_proof(leaf, index, k, rest)?;
        Some(hash_node(&left, &sibling))
    } else {
        let right = root_from_inclusion_proof(leaf, index - k, tree_size - k, rest)?;
        Some(hash_node(&sibling, &right))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veto_crypto::VetoAction;

    fn make_entry(id: u64) -> (VetoEvent, VetoVerdict) {
        let mut ev = VetoEvent::zeroed();
        ev.event_id = id;
        ev.pid = 4000 + id as u32;
        ev.uid = 1000;
        ev.target_path[0] = b'/';
        ev.target_path[1] = b'b';
        ev.target_path[2] = b'i';
        ev.target_path[3] = b'n';

        let verdict = VetoVerdict {
            event_id: id,
            epoch: 1,
            action: VetoAction::Allow as u32,
            reason_code: 0,
            attestation_digest: [(id as u8).wrapping_mul(17); VETO_DIGEST_LEN],
            _pad0: [0u8; 8],
        };
        (ev, verdict)
    }

    #[test]
    fn rfc6962_domain_separation_leaf_vs_raw_hash() {
        let payload = b"veto-audit-leaf-0";
        let leaf_digest = hash_leaf(payload);
        let raw_digest: Digest32 = Sha256::digest(payload).into();
        assert_ne!(leaf_digest, raw_digest);
    }

    #[test]
    fn tree_growth_and_inclusion_proofs_across_non_power_of_two_sizes() {
        let mut log = Rfc6962MerkleLog::new();
        assert!(log.is_empty());

        for id in 1..=7 {
            let (ev, verdict) = make_entry(id);
            log.append_audit_entry(&ev, &verdict);
        }

        assert_eq!(log.len(), 7);
        let sth = log.signed_tree_head();
        assert_eq!(sth.tree_size, 7);

        for idx in 0..7 {
            let leaf = log.leaf_hash(idx).expect("leaf should exist");
            let proof = log.inclusion_proof(idx, 7).expect("proof should build");
            assert!(verify_inclusion_proof(&leaf, &proof, &sth.root_hash));

            // Mutating leaf must fail verification.
            let mut bad_leaf = leaf;
            bad_leaf[0] ^= 0xFF;
            assert!(!verify_inclusion_proof(&bad_leaf, &proof, &sth.root_hash));
        }

        // Prefix snapshot at size 5 remains valid against size-5 root.
        let root_5 = merkle_tree_hash_from_leaves(&log.leaf_hashes[..5]);
        let proof_at_5 = log.inclusion_proof(4, 5).expect("prefix proof should build");
        let leaf_4 = log.leaf_hash(4).unwrap();
        assert!(verify_inclusion_proof(&leaf_4, &proof_at_5, &root_5));
        assert!(!verify_inclusion_proof(&leaf_4, &proof_at_5, &sth.root_hash));
    }
}
