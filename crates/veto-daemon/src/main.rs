mod ebpf_loader;
use tracing::{info, Level};
use veto_crypto::{generate_keypair, VetoHookType};
use veto_daemon::{PolicyEngine, VetoAuditCoordinator};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(Level::INFO)
        .init();

    let (pk, sk) = generate_keypair().map_err(|e| anyhow::anyhow!(e))?;
    let mut policy = PolicyEngine::default();
    policy.denied_paths.insert("/etc/shadow".to_string());
    policy.hitl_required_hooks.insert(VetoHookType::BprmCheck as u32);

    let coordinator = VetoAuditCoordinator::new(pk, sk, policy, false);
    info!(
        "veto-daemon ready with SLH-DSA-SHA2-128s pubkey prefix {:02x}{:02x}{:02x}{:02x}",
        coordinator.public_key().as_bytes()[0],
        coordinator.public_key().as_bytes()[1],
        coordinator.public_key().as_bytes()[2],
        coordinator.public_key().as_bytes()[3]
    );

    Ok(())
}
