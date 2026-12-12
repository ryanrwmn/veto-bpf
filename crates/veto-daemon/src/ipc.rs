use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use bytemuck::Zeroable;
use tracing::info;
use veto_crypto::{verify_digest, VetoAction, VetoEvent, VETO_TARGET_PATH_LEN};
use veto_daemon::VetoAuditCoordinator;
use veto_merkle::verify_inclusion_proof;

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn format_hello(coordinator: &VetoAuditCoordinator) -> String {
    let pk_hex = hex_encode(coordinator.public_key().as_bytes());
    let sth = coordinator.merkle_log().signed_tree_head();
    let root_hex = hex_encode(&sth.root_hash);
    format!("HELLO\t{pk_hex}\t{}\t{root_hex}", sth.tree_size)
}

pub fn format_event_frame(event: &VetoEvent, hook_label: &str, target: &str) -> String {
    let clean_hook = hook_label.replace(['\t', '\n', '\r'], " ");
    let clean_target = target.replace(['\t', '\n', '\r'], " ");
    format!(
        "EVENT\t{}\t{}\t{clean_hook}\t{}\t{clean_target}",
        event.event_id, event.hook_type, event.pid
    )
}

pub fn handle_ipc_line(line: &str, coordinator: &mut VetoAuditCoordinator) -> String {
    let parts: Vec<&str> = line.trim_end_matches(&['\r', '\n'][..]).split('\t').collect();
    if parts.len() != 6 || parts[0] != "DECIDE" {
        return "ERR\tinvalid_frame".to_string();
    }

    let Ok(event_id) = parts[1].parse::<u64>() else {
        return "ERR\tinvalid_event_id".to_string();
    };
    let Ok(hook_type) = parts[2].parse::<u32>() else {
        return "ERR\tinvalid_hook_type".to_string();
    };
    let Ok(pid) = parts[3].parse::<u32>() else {
        return "ERR\tinvalid_pid".to_string();
    };
    let target = parts[4];
    let decision = match parts[5] {
        "ALLOW" => VetoAction::Allow,
        "DENY" => VetoAction::Deny,
        _ => return "ERR\tinvalid_decision".to_string(),
    };

    let mut ev = VetoEvent::zeroed();
    ev.event_id = event_id;
    ev.pid = pid;
    ev.tid = pid;
    ev.uid = 1000;
    ev.gid = 1000;
    ev.hook_type = hook_type;
    let bytes = target.as_bytes();
    let copy_len = bytes.len().min(VETO_TARGET_PATH_LEN - 1);
    ev.target_path[..copy_len].copy_from_slice(&bytes[..copy_len]);

    let rec = match coordinator.process_event(ev, Some(decision)) {
        Ok(rec) => rec,
        Err(err) => return format!("ERR\t{err}"),
    };

    let sig_ok = verify_digest(
        coordinator.public_key(),
        &rec.signing_digest,
        &rec.signature,
    );
    let proof_ok = coordinator
        .merkle_log()
        .leaf_hash(rec.leaf_index)
        .map(|leaf| verify_inclusion_proof(&leaf, &rec.proof, &rec.sth.root_hash))
        .unwrap_or(false);

    let action_label = if rec.verdict.action == VetoAction::Allow as u32 {
        "ALLOW"
    } else {
        "DENY"
    };
    let root_hex = hex_encode(&rec.sth.root_hash);

    info!(
        "ipc attested event_id={} leaf={} action={} reason={} sig_ok={} proof_ok={} tree_size={}",
        rec.event.event_id,
        rec.leaf_index,
        action_label,
        rec.verdict.reason_code,
        sig_ok,
        proof_ok,
        rec.sth.tree_size
    );

    format!(
        "ATTESTED\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        rec.event.event_id,
        rec.leaf_index,
        action_label,
        rec.verdict.reason_code,
        sig_ok,
        proof_ok,
        rec.proof.audit_path.len(),
        rec.sth.tree_size,
        root_hex
    )
}

fn handle_client(mut stream: UnixStream, coordinator: &mut VetoAuditCoordinator) -> anyhow::Result<()> {
    let hello = format_hello(coordinator);
    writeln!(stream, "{hello}")?;
    stream.flush()?;

    let reader_stream = stream.try_clone()?;
    let mut reader = BufReader::new(reader_stream);
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let resp = handle_ipc_line(&line, coordinator);
        writeln!(stream, "{resp}")?;
        stream.flush()?;
    }
    Ok(())
}

pub fn serve_unix_socket(
    sock_path: &Path,
    coordinator: &mut VetoAuditCoordinator,
) -> anyhow::Result<()> {
    if sock_path.exists() {
        let _ = fs::remove_file(sock_path);
    }
    let listener = UnixListener::bind(sock_path)?;
    info!("veto-daemon IPC listening on {}", sock_path.display());

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                info!("veto-cli TUI client connected");
                if let Err(err) = handle_client(stream, coordinator) {
                    info!("ipc client session ended: {err}");
                }
            }
            Err(err) => {
                info!("ipc accept error: {err}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use veto_crypto::{generate_keypair, VetoHookType};
    use veto_daemon::PolicyEngine;

    #[test]
    fn ipc_decide_line_attests_and_returns_verified_response() {
        let (pk, sk) = generate_keypair().expect("keygen should succeed");
        let mut policy = PolicyEngine::default();
        policy.denied_paths.insert("/etc/shadow".to_string());
        policy
            .hitl_required_hooks
            .insert(VetoHookType::BprmCheck as u32);
        policy
            .hitl_required_hooks
            .insert(VetoHookType::FileOpen as u32);

        let mut coord = VetoAuditCoordinator::new(pk, sk, policy, true);
        let hello = format_hello(&coord);
        assert!(hello.starts_with("HELLO\t"));

        let allow_line = format!(
            "DECIDE\t1\t{}\t4242\t/usr/bin/curl\tALLOW",
            VetoHookType::BprmCheck as u32
        );
        let resp1 = handle_ipc_line(&allow_line, &mut coord);
        let fields1: Vec<&str> = resp1.split('\t').collect();
        assert_eq!(fields1[0], "ATTESTED");
        assert_eq!(fields1[1], "1");
        assert_eq!(fields1[3], "ALLOW");
        assert_eq!(fields1[5], "true");
        assert_eq!(fields1[6], "true");
        assert_eq!(fields1[8], "1");

        let shadow_line = format!(
            "DECIDE\t2\t{}\t4243\t/etc/shadow\tALLOW",
            VetoHookType::FileOpen as u32
        );
        let resp2 = handle_ipc_line(&shadow_line, &mut coord);
        let fields2: Vec<&str> = resp2.split('\t').collect();
        assert_eq!(fields2[0], "ATTESTED");
        assert_eq!(fields2[3], "DENY");
        assert_eq!(fields2[8], "2");

        let mut ev = VetoEvent::zeroed();
        ev.event_id = 77;
        ev.hook_type = VetoHookType::SocketConnect as u32;
        ev.pid = 5150;
        let frame = format_event_frame(&ev, "SOCK_CONN", "/dev/tcp/198.51.100.10/443");
        assert_eq!(
            frame,
            "EVENT\t77\t2\tSOCK_CONN\t5150\t/dev/tcp/198.51.100.10/443"
        );
    }
}
