mod tui;
mod verify;

use bytemuck::Zeroable;
use clap::{Parser, Subcommand, ValueEnum};
use veto_crypto::{
    generate_keypair, verify_digest, VetoAction, VetoEvent, VetoHookType, VETO_TARGET_PATH_LEN,
};
use veto_daemon::{PolicyEngine, VetoAuditCoordinator};
use veto_merkle::{verify_consistency_proof, verify_inclusion_proof};

#[derive(Parser)]
#[command(name = "veto-cli", about = "Veto-BPF attestation and Merkle audit CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum HookArg {
    BprmCheck,
    SocketConnect,
    FileOpen,
}

impl From<HookArg> for VetoHookType {
    fn from(h: HookArg) -> Self {
        match h {
            HookArg::BprmCheck => VetoHookType::BprmCheck,
            HookArg::SocketConnect => VetoHookType::SocketConnect,
            HookArg::FileOpen => VetoHookType::FileOpen,
        }
    }
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum HitlDecisionArg {
    Allow,
    Deny,
}

impl From<HitlDecisionArg> for VetoAction {
    fn from(d: HitlDecisionArg) -> Self {
        match d {
            HitlDecisionArg::Allow => VetoAction::Allow,
            HitlDecisionArg::Deny => VetoAction::Deny,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Generate an SLH-DSA-SHA2-128s attestation keypair and print byte lengths
    Keygen,
    /// Evaluate a single sample event, sign a verdict, and verify RFC 6962 inclusion proof
    Simulate {
        #[arg(long, default_value_t = 1)]
        event_id: u64,
        #[arg(long, value_enum, default_value_t = HookArg::BprmCheck)]
        hook: HookArg,
        #[arg(long, default_value = "/usr/bin/curl")]
        target: String,
        #[arg(long, default_value = "/etc/shadow")]
        deny_path: String,
        #[arg(long, value_enum)]
        hitl_decision: Option<HitlDecisionArg>,
    },
    /// Simulate multiple events to exercise non-empty RFC 6962 inclusion proofs
    BatchSimulate {
        #[arg(long, default_value_t = 4)]
        count: u64,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Launch interactive ratatui HITL gatekeeper and RFC 6962 Merkle audit TUI
    Tui {
        /// Connect to a running veto-daemon Unix socket (e.g. /tmp/veto-bpf.sock)
        #[arg(long)]
        connect: Option<String>,
    },
    /// Verify an exported JSONL audit bundle and its final RFC 6962 STH checkpoint
    VerifyAudit {
        /// Path to exported JSONL file (e.g. veto-audit.jsonl)
        path: std::path::PathBuf,
    },
}

pub(crate) fn build_sample_event(event_id: u64, hook: VetoHookType, target: &str) -> VetoEvent {
    let mut ev = VetoEvent::zeroed();
    ev.event_id = event_id;
    ev.pid = 4242 + event_id as u32;
    ev.tid = ev.pid;
    ev.uid = 1000;
    ev.gid = 1000;
    ev.hook_type = hook as u32;
    let bytes = target.as_bytes();
    let copy_len = bytes.len().min(VETO_TARGET_PATH_LEN - 1);
    ev.target_path[..copy_len].copy_from_slice(&bytes[..copy_len]);
    ev
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen => {
            let (pk, _sk) = generate_keypair().map_err(|e| anyhow::anyhow!(e))?;
            println!(
                "Generated SLH-DSA-SHA2-128s public key ({} bytes): {:02x}{:02x}{:02x}{:02x}...",
                pk.as_bytes().len(),
                pk.as_bytes()[0],
                pk.as_bytes()[1],
                pk.as_bytes()[2],
                pk.as_bytes()[3]
            );
        }
        Commands::Simulate {
            event_id,
            hook,
            target,
            deny_path,
            hitl_decision,
        } => {
            let (pk, sk) = generate_keypair().map_err(|e| anyhow::anyhow!(e))?;
            let mut policy = PolicyEngine::default();
            policy.denied_paths.insert(deny_path);
            policy.hitl_required_hooks.insert(VetoHookType::BprmCheck as u32);

            let mut coord = VetoAuditCoordinator::new(pk, sk, policy, false);
            let ev = build_sample_event(event_id, hook.into(), &target);
            let rec = coord.process_event(ev, hitl_decision.map(Into::into))?;
            let sig_ok = verify_digest(&pk, &rec.signing_digest, &rec.signature);

            let leaf_hash = coord
                .merkle_log()
                .leaf_hash(rec.leaf_index)
                .ok_or_else(|| anyhow::anyhow!("missing leaf hash"))?;
            let proof_ok = verify_inclusion_proof(&leaf_hash, &rec.proof, &rec.sth.root_hash);

            println!(
                "event_id={} leaf={} action={} reason={} sig_valid={} proof_valid={} tree_size={} proof_len={}",
                rec.event.event_id,
                rec.leaf_index,
                rec.verdict.action,
                rec.verdict.reason_code,
                sig_ok,
                proof_ok,
                rec.sth.tree_size,
                rec.proof.audit_path.len()
            );
        }
        Commands::BatchSimulate { count, json } => {
            let (pk, sk) = generate_keypair().map_err(|e| anyhow::anyhow!(e))?;
            let mut policy = PolicyEngine::default();
            policy.denied_paths.insert("/etc/shadow".to_string());
            policy.hitl_required_hooks.insert(VetoHookType::BprmCheck as u32);

            let mut coord = VetoAuditCoordinator::new(pk, sk, policy, false);
            let total = count.max(1);
            let mut first_sth = None;

            for id in 1..=total {
                let (hook, path, hitl) = match id % 3 {
                    1 => (VetoHookType::BprmCheck, "/usr/bin/python3", Some(VetoAction::Allow)),
                    2 => (VetoHookType::FileOpen, "/etc/shadow", None),
                    _ => (VetoHookType::SocketConnect, "/dev/tcp/10.0.0.5/443", None),
                };
                let ev = build_sample_event(id, hook, path);
                let rec = coord.process_event(ev, hitl)?;
                let sig_ok = verify_digest(&pk, &rec.signing_digest, &rec.signature);
                let leaf_hash = coord
                    .merkle_log()
                    .leaf_hash(rec.leaf_index)
                    .ok_or_else(|| anyhow::anyhow!("missing leaf hash"))?;
                let proof_ok = verify_inclusion_proof(&leaf_hash, &rec.proof, &rec.sth.root_hash);
                if rec.sth.tree_size == 2 {
                    first_sth = Some(rec.sth.clone());
                }
                if json {
                    println!(
                        "{{\"type\":\"event\",\"event_id\":{},\"leaf_index\":{},\"action\":{},\"sig_valid\":{},\"proof_valid\":{},\"tree_size\":{},\"proof_len\":{}}}",
                        rec.event.event_id,
                        rec.leaf_index,
                        rec.verdict.action,
                        sig_ok,
                        proof_ok,
                        rec.sth.tree_size,
                        rec.proof.audit_path.len()
                    );
                } else {
                    println!(
                        "event_id={} leaf={} action={} sig_valid={} proof_valid={} tree_size={} proof_len={}",
                        rec.event.event_id,
                        rec.leaf_index,
                        rec.verdict.action,
                        sig_ok,
                        proof_ok,
                        rec.sth.tree_size,
                        rec.proof.audit_path.len()
                    );
                }
            }

            if let Some(sth1) = first_sth {
                let sth2 = coord.merkle_log().signed_tree_head();
                let first_sz = usize::try_from(sth1.tree_size)?;
                let second_sz = usize::try_from(sth2.tree_size)?;
                let cproof = coord
                    .merkle_log()
                    .consistency_proof(first_sz, second_sz)?;
                let raw_leaves: Vec<_> = (0..second_sz)
                    .map(|i| {
                        coord
                            .merkle_log()
                            .leaf_hash(i)
                            .ok_or_else(|| anyhow::anyhow!("missing leaf hash at {i}"))
                    })
                    .collect::<anyhow::Result<Vec<_>>>()?;
                let c_ok = verify_consistency_proof(
                    first_sz,
                    second_sz,
                    &sth1.root_hash,
                    &sth2.root_hash,
                    &cproof,
                    &raw_leaves,
                );
                if json {
                    println!(
                        "{{\"type\":\"consistency\",\"first_size\":{},\"second_size\":{},\"consistent\":{}}}",
                        first_sz, second_sz, c_ok
                    );
                } else {
                    println!(
                        "consistency_check first_size={} second_size={} consistent={}",
                        first_sz, second_sz, c_ok
                    );
                }
            }
        }
        Commands::Tui { connect } => {
            tui::run_tui(connect.as_deref())?;
        }
        Commands::VerifyAudit { path } => {
            verify::run_verify_audit(&path)?;
        }
    }

    Ok(())
}
