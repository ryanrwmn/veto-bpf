mod ebpf_loader;
mod ipc;

use std::path::Path;

use tracing::{info, Level};
use veto_crypto::{generate_keypair, VetoHookType};
use veto_daemon::{PolicyEngine, VetoAuditCoordinator};

#[cfg(feature = "ebpf")]
fn try_init_ebpf_transport(
    ebpf_obj_path: Option<&str>,
    coordinator: &mut VetoAuditCoordinator,
) {
    use bytemuck::Zeroable;
    use veto_crypto::{VetoAction, VetoEvent, VetoVerdict, VetoVerdictKey};
    use veto_merkle::Digest32;

    let sample = VetoEvent::zeroed();
    let raw_sample = bytemuck::bytes_of(&sample);
    let decoded = ebpf_loader::kernel::event_from_ring_slice(raw_sample);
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

    if let Some(path) = ebpf_obj_path {
        match std::fs::read(path) {
            Ok(bytes) => match ebpf_loader::kernel::KernelTransport::load_from_bytes(&bytes) {
                Ok(mut transport) => {
                    let (ring_ok, drained_count) = match transport.take_ring_buf() {
                        Ok(mut ring_buf) => {
                            let drained = ebpf_loader::kernel::drain_ring_buf(
                                &mut transport,
                                &mut ring_buf,
                                coordinator,
                                None,
                            )
                            .unwrap_or(0);
                            (true, drained)
                        }
                        Err(_) => (false, 0),
                    };
                    let proc_ok = ebpf_loader::kernel::process_ring_event(
                        &mut transport,
                        coordinator,
                        raw_sample,
                        None,
                    )
                    .is_ok();
                    let write_ok = transport.write_verdict(_verdict.0).is_ok();
                    info!(
                        "loaded ebpf object {} (ringbuf={}, drained={}, process_ok={}, verdicts_map={})",
                        path, ring_ok, drained_count, proc_ok, write_ok
                    );
                }
                Err(err) => {
                    info!("ebpf object {} load skipped/failed: {}", path, err);
                }
            },
            Err(err) => {
                info!("could not read ebpf object {}: {}", path, err);
            }
        }
    }
}

#[cfg(feature = "ebpf")]
fn parse_ebpf_obj_arg() -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--ebpf-obj" {
            return args.next();
        }
    }
    None
}


fn parse_listen_arg() -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--listen" {
            return args.next();
        }
    }
    None
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(Level::INFO)
        .init();

    let (pk, sk) = generate_keypair().map_err(|e| anyhow::anyhow!(e))?;
    let mut policy = PolicyEngine::default();
    policy.denied_paths.insert("/etc/shadow".to_string());
    policy.hitl_required_hooks.insert(VetoHookType::BprmCheck as u32);
    policy
        .hitl_required_hooks
        .insert(VetoHookType::SocketConnect as u32);
    policy
        .hitl_required_hooks
        .insert(VetoHookType::FileOpen as u32);

    let mut coordinator = VetoAuditCoordinator::new(pk, sk, policy, true);

    #[cfg(feature = "ebpf")]
    {
        let ebpf_path = parse_ebpf_obj_arg();
        try_init_ebpf_transport(ebpf_path.as_deref(), &mut coordinator);
    }
    info!(
        "veto-daemon ready with SLH-DSA-SHA2-128s pubkey prefix {:02x}{:02x}{:02x}{:02x}",
        coordinator.public_key().as_bytes()[0],
        coordinator.public_key().as_bytes()[1],
        coordinator.public_key().as_bytes()[2],
        coordinator.public_key().as_bytes()[3]
    );

    if let Some(sock_path) = parse_listen_arg() {
        ipc::serve_unix_socket(Path::new(&sock_path), &mut coordinator)?;
    }

    Ok(())
}
