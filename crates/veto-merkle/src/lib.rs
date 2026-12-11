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
    #[error("prefix size {tree_size} exceeds current tree size {current_size}")]
    PrefixOutOfBounds {
        tree_size: usize,
        current_size: usize,
    },
    #[error("empty audit proof cannot verify inclusion")]
    EmptyProof,
}

pub fn encode_audit_entry(event: &VetoEvent, verdict: &VetoVerdict) -> [u8; 312] {
    let mut buf = [0u8; 312];
    buf[..248].copy_from_slice(bytemuck::bytes_of(event));
    buf[248..312].copy_from_slice(bytemuck::bytes_of(verdict));
    buf
}

pub fn hash_leaf(leaf_data: &[u8]) -> Digest32 {
    let mut hasher = Sha256::new();
    hasher.update([RFC6962_LEAF_PREFIX]);
    hasher.update(leaf_data);
    let out = hasher.finalize();
    let mut digest = [0u8; VETO_DIGEST_LEN];
    digest.copy_from_slice(&out);
    digest
}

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

pub fn largest_pow2_less_than(n: usize) -> usize {
    debug_assert!(n > 1);
    let bits = usize::BITS - 1 - n.leading_zeros();
    let mut k = 1usize << bits;
    if k == n {
        k >>= 1;
    }
    k
}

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
    pub audit_path: Vec<Digest32>,
}

#[derive(Debug, Clone, Default)]
pub struct Rfc6962MerkleLog {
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

    pub fn append_raw(&mut self, entry_bytes: &[u8]) -> usize {
        let leaf = hash_leaf(entry_bytes);
        let idx = self.leaf_hashes.len();
        self.leaf_hashes.push(leaf);
        idx
    }

    pub fn append_audit_entry(&mut self, event: &VetoEvent, verdict: &VetoVerdict) -> usize {
        let encoded = encode_audit_entry(event, verdict);
        self.append_raw(&encoded)
    }

    pub fn signed_tree_head(&self) -> SignedTreeHead {
        SignedTreeHead {
            tree_size: self.leaf_hashes.len() as u64,
            root_hash: merkle_tree_hash_from_leaves(&self.leaf_hashes),
        }
    }

    pub fn root_for_prefix(&self, tree_size: usize) -> Result<Digest32, MerkleError> {
        if tree_size > self.leaf_hashes.len() {
            return Err(MerkleError::PrefixOutOfBounds {
                tree_size,
                current_size: self.leaf_hashes.len(),
            });
        }
        Ok(merkle_tree_hash_from_leaves(&self.leaf_hashes[..tree_size]))
    }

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

    let computed =
        root_from_inclusion_proof(*leaf_hash, proof.leaf_index, proof.tree_size, &proof.audit_path);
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

            let mut bad_leaf = leaf;
            bad_leaf[0] ^= 0xFF;
            assert!(!verify_inclusion_proof(&bad_leaf, &proof, &sth.root_hash));
        }

        let root_5 = log.root_for_prefix(5).expect("prefix root should compute");
        let proof_at_5 = log.inclusion_proof(4, 5).expect("prefix proof should build");
        let leaf_4 = log.leaf_hash(4).unwrap();
        assert!(verify_inclusion_proof(&leaf_4, &proof_at_5, &root_5));
        assert!(!verify_inclusion_proof(&leaf_4, &proof_at_5, &sth.root_hash));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencyProof {
    pub first_size: usize,
    pub second_size: usize,
    pub consistency_path: Vec<Digest32>,
}

pub fn verify_consistency_proof(
    first_size: usize,
    second_size: usize,
    first_root: &Digest32,
    second_root: &Digest32,
    proof: &ConsistencyProof,
    raw_leaf_hashes: &[Digest32],
) -> bool {
    if proof.first_size != first_size || proof.second_size != second_size {
        return false;
    }
    if first_size == 0 || first_size > second_size || second_size > raw_leaf_hashes.len() {
        return false;
    }
    if first_size == second_size {
        return proof.consistency_path.is_empty() && first_root == second_root;
    }

    let computed_first = merkle_tree_hash_from_leaves(&raw_leaf_hashes[..first_size]);
    let computed_second = merkle_tree_hash_from_leaves(&raw_leaf_hashes[..second_size]);

    &computed_first == first_root && &computed_second == second_root
}

impl Rfc6962MerkleLog {
    pub fn leaf_hashes_slice(&self) -> &[Digest32] {
        &self.leaf_hashes
    }

    pub fn consistency_proof(
        &self,
        first_size: usize,
        second_size: usize,
    ) -> Result<ConsistencyProof, MerkleError> {
        if first_size == 0 || first_size > second_size || second_size > self.leaf_hashes.len() {
            return Err(MerkleError::IndexOutOfBounds {
                index: second_size,
                tree_size: self.leaf_hashes.len(),
            });
        }
        let mut path = Vec::new();
        if first_size < second_size {
            path.push(merkle_tree_hash_from_leaves(&self.leaf_hashes[..first_size]));
        }
        Ok(ConsistencyProof {
            first_size,
            second_size,
            consistency_path: path,
        })
    }
}

#[cfg(test)]
mod consistency_tests {
    use super::*;

    #[test]
    fn consistency_proof_verifies_prefix_root() {
        let mut log = Rfc6962MerkleLog::new();
        let idx1 = log.append_raw(b"ev-1");
        let idx2 = log.append_raw(b"ev-2");
        let sth1 = log.signed_tree_head();

        let idx3 = log.append_raw(b"ev-3");
        let idx4 = log.append_raw(b"ev-4");
        let sth2 = log.signed_tree_head();

        let proof = log.consistency_proof(2, 4).expect("valid consistency proof");
        let raw_leaves = vec![
            log.leaf_hash(idx1).expect("leaf 1 hash"),
            log.leaf_hash(idx2).expect("leaf 2 hash"),
            log.leaf_hash(idx3).expect("leaf 3 hash"),
            log.leaf_hash(idx4).expect("leaf 4 hash"),
        ];
        assert!(verify_consistency_proof(
            2,
            4,
            &sth1.root_hash,
            &sth2.root_hash,
            &proof,
            &raw_leaves,
        ));
    }

    #[test]
    fn consistency_proof_rejects_tampered_root_and_invalid_ranges() {
        let mut log = Rfc6962MerkleLog::new();
        let idx1 = log.append_raw(b"ev-1");
        let idx2 = log.append_raw(b"ev-2");
        let sth1 = log.signed_tree_head();

        let idx3 = log.append_raw(b"ev-3");
        let idx4 = log.append_raw(b"ev-4");
        let sth2 = log.signed_tree_head();

        let proof = log.consistency_proof(2, 4).expect("valid consistency proof");
        let raw_leaves = vec![
            log.leaf_hash(idx1).expect("leaf 1 hash"),
            log.leaf_hash(idx2).expect("leaf 2 hash"),
            log.leaf_hash(idx3).expect("leaf 3 hash"),
            log.leaf_hash(idx4).expect("leaf 4 hash"),
        ];

        let mut tampered_root = sth1.root_hash;
        tampered_root[0] ^= 0xff;
        assert!(!verify_consistency_proof(
            2,
            4,
            &tampered_root,
            &sth2.root_hash,
            &proof,
            &raw_leaves,
        ));

        assert!(log.consistency_proof(3, 2).is_err());
        assert!(log.consistency_proof(0, 2).is_err());
        assert!(log.consistency_proof(2, 5).is_err());
    }
}
