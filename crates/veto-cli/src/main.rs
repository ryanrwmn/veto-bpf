use bytemuck::Zeroable;
use clap::{Parser, Subcommand, ValueEnum};
use veto_crypto::{
    generate_keypair, verify_digest, VetoAction, VetoEvent, VetoHookType, VETO_TARGET_PATH_LEN,
};
use veto_daemon::{PolicyEngine, VetoAuditCoordinator};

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
    /// Evaluate a sample event, sign a verdict, and verify RFC 6962 inclusion proof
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

            let mut ev = VetoEvent::zeroed();
            ev.event_id = event_id;
            ev.pid = 4242;
            ev.tid = 4242;
            ev.uid = 1000;
            ev.gid = 1000;
            ev.hook_type = VetoHookType::from(hook) as u32;
            let bytes = target.as_bytes();
            let copy_len = bytes.len().min(VETO_TARGET_PATH_LEN - 1);
            ev.target_path[..copy_len].copy_from_slice(&bytes[..copy_len]);

            let rec = coord.process_event(ev, hitl_decision.map(Into::into))?;
            let sig_ok = verify_digest(&pk, &rec.signing_digest, &rec.signature);
            println!(
                "event_id={} leaf={} action={} reason={} sig_valid={} tree_size={} proof_len={}",
                rec.event.event_id,
                rec.leaf_index,
                rec.verdict.action,
                rec.verdict.reason_code,
                sig_ok,
                rec.sth.tree_size,
                rec.proof.audit_path.len()
            );
        }
    }

    Ok(())
}
