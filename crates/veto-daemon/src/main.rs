mod ebpf_loader;

use tracing::{info, Level};
use veto_crypto::{generate_keypair, VetoHookType};
use veto_daemon::{PolicyEngine, VetoAuditCoordinator};

#[cfg(feature = "ebpf")]
fn log_ebpf_transport_readiness() {
    use bytemuck::Zeroable;
    use veto_crypto::{VetoAction, VetoEvent, VetoVerdict, VetoVerdictKey};
    use veto_merkle::Digest32;

    let sample = VetoEvent::zeroed();
    let decoded = ebpf_loader::kernel::event_from_ring_slice(bytemuck::bytes_of(&sample));
    let _key = ebpf_loader::kernel::KernelVerdictKey(VetoVerdictKey { event_id: 0 });
    let _verdict = ebpf_loader::kernel::KernelVerdict(VetoVerdict {
        event_id: 0,
        epoch: 0,
        action: VetoAction::Allow as u32,
        reason_code: 0,
        attestation_digest: [0u8; std::mem::size_of::<Digest32>()],
        _pad0: [0u8; 8],
    });
    info!(
        "ebpf kernel transport types ready (sample ringbuf decode ok: {})",
        decoded.is_ok()
    );
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(Level::INFO)
        .init();

    #[cfg(feature = "ebpf")]
    log_ebpf_transport_readiness();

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
