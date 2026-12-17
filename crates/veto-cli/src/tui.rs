use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use bytemuck::Zeroable;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use veto_crypto::{
    generate_keypair, verify_digest, VetoAction, VetoEvent, VetoHookType, VETO_TARGET_PATH_LEN,
};
use veto_daemon::{PolicyEngine, VetoAuditCoordinator};
use veto_merkle::verify_inclusion_proof;

use crate::build_sample_event;

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hook_label_from_type(hook_type: u32) -> &'static str {
    match hook_type {
        x if x == VetoHookType::BprmCheck as u32 => "BPRM_EXEC",
        x if x == VetoHookType::SocketConnect as u32 => "SOCK_CONN",
        x if x == VetoHookType::FileOpen as u32 => "FILE_OPEN",
        _ => "UNKNOWN",
    }
}

struct PendingItem {
    event: VetoEvent,
    hook_label: &'static str,
    target: String,
}

struct AuditRow {
    event_id: u64,
    hook_label: &'static str,
    target: String,
    action_label: &'static str,
    leaf_index: usize,
    sig_ok: bool,
    proof_ok: bool,
    proof_len: usize,
}

enum DaemonMsg {
    Event(PendingItem),
    Attested {
        event_id: u64,
        leaf_index: usize,
        action_label: &'static str,
        reason_code: u32,
        sig_ok: bool,
        proof_ok: bool,
        proof_len: usize,
        tree_size: u64,
        root_hex: String,
    },
    Error(String),
    Disconnected,
}

fn parse_event_frame(line: &str) -> anyhow::Result<PendingItem> {
    let parts: Vec<&str> = line.trim_end_matches(&['\r', '\n'][..]).split('\t').collect();
    if parts.len() != 6 || parts[0] != "EVENT" {
        anyhow::bail!("invalid EVENT frame: {}", line.trim());
    }

    let event_id = parts[1].parse::<u64>()?;
    let hook_type = parts[2].parse::<u32>()?;
    let hook_label = match parts[3] {
        "BPRM_EXEC" => "BPRM_EXEC",
        "SOCK_CONN" => "SOCK_CONN",
        "FILE_OPEN" => "FILE_OPEN",
        _ => hook_label_from_type(hook_type),
    };
    let pid = parts[4].parse::<u32>()?;
    let target = parts[5].to_string();

    let mut ev = VetoEvent::zeroed();
    ev.event_id = event_id;
    ev.hook_type = hook_type;
    ev.pid = pid;
    ev.tid = pid;
    ev.uid = 1000;
    ev.gid = 1000;
    let bytes = target.as_bytes();
    let copy_len = bytes.len().min(VETO_TARGET_PATH_LEN - 1);
    ev.target_path[..copy_len].copy_from_slice(&bytes[..copy_len]);

    Ok(PendingItem {
        event: ev,
        hook_label,
        target,
    })
}

fn parse_daemon_line(line: &str) -> DaemonMsg {
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    let parts: Vec<&str> = trimmed.split('\t').collect();
    match parts.first().copied() {
        Some("EVENT") => match parse_event_frame(trimmed) {
            Ok(item) => DaemonMsg::Event(item),
            Err(err) => DaemonMsg::Error(err.to_string()),
        },
        Some("ATTESTED") if parts.len() == 10 => {
            let parsed = (|| -> anyhow::Result<DaemonMsg> {
                Ok(DaemonMsg::Attested {
                    event_id: parts[1].parse::<u64>()?,
                    leaf_index: parts[2].parse::<usize>()?,
                    action_label: if parts[3] == "ALLOW" { "ALLOW" } else { "DENY" },
                    reason_code: parts[4].parse::<u32>()?,
                    sig_ok: parts[5] == "true",
                    proof_ok: parts[6] == "true",
                    proof_len: parts[7].parse::<usize>()?,
                    tree_size: parts[8].parse::<u64>()?,
                    root_hex: parts[9].to_string(),
                })
            })();
            parsed.unwrap_or_else(|e| DaemonMsg::Error(format!("bad ATTESTED frame: {e}")))
        }
        Some("ERR") => DaemonMsg::Error(trimmed.to_string()),
        _ => DaemonMsg::Error(format!("unexpected daemon frame: {trimmed}")),
    }
}

struct DaemonClient {
    rx: Receiver<DaemonMsg>,
    writer: UnixStream,
}

impl DaemonClient {
    fn connect(sock_path: &str) -> anyhow::Result<(Self, String, u64, String)> {
        let writer = UnixStream::connect(sock_path)?;
        let reader_stream = writer.try_clone()?;
        let mut reader = BufReader::new(reader_stream);

        let mut line = String::new();
        reader.read_line(&mut line)?;
        let parts: Vec<&str> = line.trim_end_matches(&['\r', '\n'][..]).split('\t').collect();
        if parts.len() != 4 || parts[0] != "HELLO" {
            anyhow::bail!("unexpected daemon handshake: {}", line.trim());
        }

        let pk_hex = parts[1].to_string();
        let tree_size = parts[2].parse::<u64>()?;
        let root_hex = parts[3].to_string();

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut buf = String::new();
            loop {
                buf.clear();
                match reader.read_line(&mut buf) {
                    Ok(0) => {
                        let _ = tx.send(DaemonMsg::Disconnected);
                        break;
                    }
                    Ok(_) => {
                        if tx.send(parse_daemon_line(&buf)).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(DaemonMsg::Error(format!("ipc read error: {err}")));
                        let _ = tx.send(DaemonMsg::Disconnected);
                        break;
                    }
                }
            }
        });

        Ok((Self { rx, writer }, pk_hex, tree_size, root_hex))
    }

    fn request_inject(&mut self, event_id: u64) -> anyhow::Result<()> {
        writeln!(self.writer, "INJECT\t{event_id}")?;
        self.writer.flush()?;
        Ok(())
    }

    fn send_decide(&mut self, item: &PendingItem, decision: VetoAction) -> anyhow::Result<()> {
        let dec_str = if decision == VetoAction::Allow {
            "ALLOW"
        } else {
            "DENY"
        };
        let sanitized_target = item.target.replace(['\t', '\n', '\r'], " ");
        writeln!(
            self.writer,
            "DECIDE\t{}\t{}\t{}\t{}\t{}",
            item.event.event_id, item.event.hook_type, item.event.pid, sanitized_target, dec_str
        )?;
        self.writer.flush()?;
        Ok(())
    }
}

enum Backend {
    Local(VetoAuditCoordinator),
    Remote(DaemonClient),
}

pub struct TuiApp {
    backend: Backend,
    mode_label: String,
    pk_hex: String,
    sth_tree_size: u64,
    sth_root_hex: String,
    pending: VecDeque<PendingItem>,
    in_flight: HashMap<u64, (&'static str, String)>,
    audit_rows: Vec<AuditRow>,
    next_event_id: u64,
    status: String,
    should_quit: bool,
}

impl TuiApp {
    pub fn new() -> anyhow::Result<Self> {
        let (pk, sk) = generate_keypair().map_err(|e| anyhow::anyhow!(e))?;
        let mut policy = PolicyEngine::default();
        policy.denied_paths.insert("/etc/shadow".to_string());
        policy
            .hitl_required_hooks
            .insert(VetoHookType::BprmCheck as u32);
        policy
            .hitl_required_hooks
            .insert(VetoHookType::SocketConnect as u32);
        policy
            .hitl_required_hooks
            .insert(VetoHookType::FileOpen as u32);

        let coord = VetoAuditCoordinator::new(pk, sk, policy, true);
        let pk_hex = hex_encode(coord.public_key().as_bytes());
        let sth = coord.merkle_log().signed_tree_head();
        let sth_root_hex = hex_encode(&sth.root_hash);

        let mut app = Self {
            backend: Backend::Local(coord),
            mode_label: "LOCAL".to_string(),
            pk_hex,
            sth_tree_size: sth.tree_size,
            sth_root_hex,
            pending: VecDeque::new(),
            in_flight: HashMap::new(),
            audit_rows: Vec::new(),
            next_event_id: 1,
            status: "Ready: [y] Approve & Sign, [n] Deny, [i] Inject, [e] Export JSONL, [q] Quit"
                .to_string(),
            should_quit: false,
        };

        for _ in 0..4 {
            app.inject_sample_event();
        }
        Ok(app)
    }

    pub fn connect(sock_path: &str) -> anyhow::Result<Self> {
        let (client, pk_hex, sth_tree_size, sth_root_hex) = DaemonClient::connect(sock_path)?;
        let mut app = Self {
            backend: Backend::Remote(client),
            mode_label: format!("DAEMON {sock_path}"),
            pk_hex,
            sth_tree_size,
            sth_root_hex,
            pending: VecDeque::new(),
            in_flight: HashMap::new(),
            audit_rows: Vec::new(),
            next_event_id: 1,
            status: format!(
                "Connected to veto-daemon at {sock_path} — [y] Approve, [n] Deny, [i] Inject, [e] Export"
            ),
            should_quit: false,
        };

        for _ in 0..4 {
            app.inject_sample_event();
        }
        Ok(app)
    }

    pub fn poll_remote(&mut self) {
        let messages: Vec<DaemonMsg> = match &self.backend {
            Backend::Local(_) => return,
            Backend::Remote(client) => client.rx.try_iter().collect(),
        };

        for msg in messages {
            match msg {
                DaemonMsg::Event(item) => {
                    self.status = format!(
                        "Streamed event #{} ({} -> {})",
                        item.event.event_id, item.hook_label, item.target
                    );
                    if item.event.event_id >= self.next_event_id {
                        self.next_event_id = item.event.event_id + 1;
                    }
                    self.pending.push_back(item);
                }
                DaemonMsg::Attested {
                    event_id,
                    leaf_index,
                    action_label,
                    reason_code,
                    sig_ok,
                    proof_ok,
                    proof_len,
                    tree_size,
                    root_hex,
                } => {
                    let (hook_label, target) = self
                        .in_flight
                        .remove(&event_id)
                        .unwrap_or(("UNKNOWN", "<unknown>".to_string()));
                    self.sth_tree_size = tree_size;
                    self.sth_root_hex = root_hex;
                    self.status = format!(
                        "Daemon attested #{event_id} -> {action_label} (reason={reason_code}, slh_dsa={sig_ok}, rfc6962={proof_ok}, tree_size={tree_size})"
                    );
                    self.audit_rows.push(AuditRow {
                        event_id,
                        hook_label,
                        target,
                        action_label,
                        leaf_index,
                        sig_ok,
                        proof_ok,
                        proof_len,
                    });
                }
                DaemonMsg::Error(err) => {
                    self.status = format!("Daemon error: {err}");
                }
                DaemonMsg::Disconnected => {
                    self.status = "Disconnected from veto-daemon IPC socket".to_string();
                }
            }
        }
    }

    pub fn inject_sample_event(&mut self) {
        let id = self.next_event_id;
        self.next_event_id += 1;

        match &mut self.backend {
            Backend::Local(_) => {
                let (hook, hook_label, target) = match id % 4 {
                    1 => (VetoHookType::BprmCheck, "BPRM_EXEC", "/usr/bin/curl"),
                    2 => (VetoHookType::FileOpen, "FILE_OPEN", "/etc/shadow"),
                    3 => (
                        VetoHookType::SocketConnect,
                        "SOCK_CONN",
                        "/dev/tcp/198.51.100.10/443",
                    ),
                    _ => (
                        VetoHookType::FileOpen,
                        "FILE_OPEN",
                        "/home/agent/.ssh/id_ed25519",
                    ),
                };

                let event = build_sample_event(id, hook, target);
                self.pending.push_back(PendingItem {
                    event,
                    hook_label,
                    target: target.to_string(),
                });
                self.status = format!("Queued event #{id} ({hook_label} -> {target})");
            }
            Backend::Remote(client) => match client.request_inject(id) {
                Ok(()) => {
                    self.status = format!("Requested daemon EVENT #{id}");
                }
                Err(err) => {
                    self.status = format!("Failed to request event #{id}: {err}");
                }
            },
        }
    }

    pub fn decide_current(&mut self, decision: VetoAction) -> anyhow::Result<()> {
        let Some(item) = self.pending.pop_front() else {
            self.status = "Queue empty: press [i] to inject a sample agent event".to_string();
            return Ok(());
        };

        match &mut self.backend {
            Backend::Local(coord) => {
                let rec = coord.process_event(item.event, Some(decision))?;
                let sig_ok = verify_digest(coord.public_key(), &rec.signing_digest, &rec.signature);
                let leaf_hash = coord
                    .merkle_log()
                    .leaf_hash(rec.leaf_index)
                    .ok_or_else(|| {
                        anyhow::anyhow!("missing leaf hash at index {}", rec.leaf_index)
                    })?;
                let proof_ok = verify_inclusion_proof(&leaf_hash, &rec.proof, &rec.sth.root_hash);

                let action_label = if rec.verdict.action == VetoAction::Allow as u32 {
                    "ALLOW"
                } else {
                    "DENY"
                };

                self.sth_tree_size = rec.sth.tree_size;
                self.sth_root_hex = hex_encode(&rec.sth.root_hash);
                self.status = format!(
                    "Attested event #{} -> {} (reason={}, slh_dsa={}, rfc6962={}, tree_size={})",
                    rec.event.event_id,
                    action_label,
                    rec.verdict.reason_code,
                    sig_ok,
                    proof_ok,
                    rec.sth.tree_size
                );

                self.audit_rows.push(AuditRow {
                    event_id: rec.event.event_id,
                    hook_label: item.hook_label,
                    target: item.target,
                    action_label,
                    leaf_index: rec.leaf_index,
                    sig_ok,
                    proof_ok,
                    proof_len: rec.proof.audit_path.len(),
                });
            }
            Backend::Remote(client) => {
                self.in_flight
                    .insert(item.event.event_id, (item.hook_label, item.target.clone()));
                client.send_decide(&item, decision)?;
                self.status = format!("Sent decision for event #{} to daemon...", item.event.event_id);
            }
        }
        Ok(())
    }

    pub fn export_audit_jsonl(&mut self, path: &Path) -> anyhow::Result<usize> {
        let mut lines = Vec::with_capacity(self.audit_rows.len() + 1);
        for row in &self.audit_rows {
            lines.push(format!(
                "{{\"type\":\"audit\",\"leaf_index\":{},\"event_id\":{},\"action\":\"{}\",\"hook\":\"{}\",\"target\":\"{}\",\"sig_ok\":{},\"proof_ok\":{},\"proof_len\":{}}}",
                row.leaf_index,
                row.event_id,
                row.action_label,
                row.hook_label,
                row.target.replace('"', "\\\""),
                row.sig_ok,
                row.proof_ok,
                row.proof_len
            ));
        }

        lines.push(format!(
            "{{\"type\":\"sth\",\"tree_size\":{},\"root_hash\":\"{}\",\"slh_dsa_pk\":\"{}\"}}",
            self.sth_tree_size, self.sth_root_hex, self.pk_hex
        ));

        fs::write(path, lines.join("\n") + "\n")?;
        let count = self.audit_rows.len();
        self.status = format!("Exported {count} audit entries + STH to {}", path.display());
        Ok(count)
    }

    fn render(&self, frame: &mut Frame) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(8),
                Constraint::Length(4),
            ])
            .split(frame.area());

        let header = Paragraph::new(Line::from(vec![
            Span::styled(
                format!(" Veto-BPF [{}] ", self.mode_label),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("| SLH-DSA-128s + RFC 6962 | "),
            Span::styled("[y] Approve  ", Style::default().fg(Color::Green)),
            Span::styled("[n] Deny  ", Style::default().fg(Color::Red)),
            Span::styled("[i] Inject  ", Style::default().fg(Color::Yellow)),
            Span::styled("[e] Export  ", Style::default().fg(Color::Cyan)),
            Span::styled("[q] Quit", Style::default().fg(Color::Gray)),
        ]))
        .block(Block::default().borders(Borders::ALL).title("Control Plane"));
        frame.render_widget(header, chunks[0]);

        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(chunks[1]);

        let pending_items: Vec<ListItem> = if self.pending.is_empty() {
            vec![ListItem::new(
                "  (No pending HITL requests — press [i] to inject)",
            )]
        } else {
            self.pending
                .iter()
                .enumerate()
                .map(|(idx, item)| {
                    let prefix = if idx == 0 { ">> " } else { "   " };
                    let style = if idx == 0 {
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default()
                    };
                    ListItem::new(format!(
                        "{prefix}#{} [{}] pid={} {}",
                        item.event.event_id, item.hook_label, item.event.pid, item.target
                    ))
                    .style(style)
                })
                .collect()
        };

        let pending_list = List::new(pending_items).block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!("Pending HITL Queue ({})", self.pending.len())),
        );
        frame.render_widget(pending_list, body[0]);

        let audit_items: Vec<ListItem> = if self.audit_rows.is_empty() {
            vec![ListItem::new("  (No attested verdicts yet)")]
        } else {
            self.audit_rows
                .iter()
                .rev()
                .map(|row| {
                    let color = if row.action_label == "ALLOW" {
                        Color::Green
                    } else {
                        Color::Red
                    };
                    ListItem::new(format!(
                        "L{} #{} {} sig={} prf={}({}) [{}] {}",
                        row.leaf_index,
                        row.event_id,
                        row.action_label,
                        if row.sig_ok { "OK" } else { "BAD" },
                        if row.proof_ok { "OK" } else { "BAD" },
                        row.proof_len,
                        row.hook_label,
                        row.target
                    ))
                    .style(Style::default().fg(color))
                })
                .collect()
        };

        let audit_list = List::new(audit_items).block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!("RFC 6962 Audit Log ({})", self.audit_rows.len())),
        );
        frame.render_widget(audit_list, body[1]);

        let root_prefix = &self.sth_root_hex[..self.sth_root_hex.len().min(8)];
        let pk_prefix = &self.pk_hex[..self.pk_hex.len().min(8)];
        let footer_text = format!(
            "Merkle STH: tree_size={} root={}... | SLH-DSA PK={}...\nStatus: {}",
            self.sth_tree_size, root_prefix, pk_prefix, self.status
        );
        let footer = Paragraph::new(footer_text)
            .wrap(Wrap { trim: true })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Attestation & Merkle State"),
            );
        frame.render_widget(footer, chunks[2]);
    }
}

pub fn run_tui(connect: Option<&str>) -> anyhow::Result<()> {
    let mut app = match connect {
        Some(sock_path) => TuiApp::connect(sock_path)?,
        None => TuiApp::new()?,
    };

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let run_result = (|| -> anyhow::Result<()> {
        while !app.should_quit {
            app.poll_remote();
            terminal.draw(|frame| app.render(frame))?;

            if event::poll(Duration::from_millis(100))? {
                if let Event::Key(key) = event::read()? {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => {
                            app.should_quit = true;
                        }
                        KeyCode::Char('y') | KeyCode::Char('Y') => {
                            app.decide_current(VetoAction::Allow)?;
                        }
                        KeyCode::Char('n') | KeyCode::Char('N') => {
                            app.decide_current(VetoAction::Deny)?;
                        }
                        KeyCode::Char('i') | KeyCode::Char('I') => {
                            app.inject_sample_event();
                        }
                        KeyCode::Char('e') | KeyCode::Char('E') => {
                            app.export_audit_jsonl(Path::new("veto-audit.jsonl"))?;
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    })();

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    run_result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tui_app_approves_denies_and_verifies_merkle_audit() {
        let mut app = TuiApp::new().expect("tui app should initialize");
        assert_eq!(app.pending.len(), 4);

        app.decide_current(VetoAction::Allow)
            .expect("approve should attest");
        app.decide_current(VetoAction::Deny)
            .expect("deny should attest");

        assert_eq!(app.pending.len(), 2);
        assert_eq!(app.audit_rows.len(), 2);
        assert_eq!(app.audit_rows[0].action_label, "ALLOW");
        assert_eq!(app.audit_rows[1].action_label, "DENY");
        assert!(app.audit_rows.iter().all(|r| r.sig_ok && r.proof_ok));
        assert_eq!(app.sth_tree_size, 2);
    }

    #[test]
    fn tui_app_exports_jsonl_audit_and_sth() {
        let mut app = TuiApp::new().expect("tui app should initialize");
        app.decide_current(VetoAction::Allow)
            .expect("approve should attest");

        let out = std::env::temp_dir().join("veto_tui_export_test.jsonl");
        let count = app.export_audit_jsonl(&out).expect("export should succeed");
        assert_eq!(count, 1);

        let body = fs::read_to_string(&out).expect("exported file should be readable");
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"type\":\"audit\""));
        assert!(lines[1].contains("\"type\":\"sth\""));
        let _ = fs::remove_file(&out);
    }

    #[test]
    fn tui_parses_daemon_event_frame() {
        let item = parse_event_frame("EVENT\t77\t2\tSOCK_CONN\t5150\t/dev/tcp/198.51.100.10/443")
            .expect("valid EVENT frame should parse");
        assert_eq!(item.event.event_id, 77);
        assert_eq!(item.event.hook_type, VetoHookType::SocketConnect as u32);
        assert_eq!(item.hook_label, "SOCK_CONN");
        assert_eq!(item.event.pid, 5150);
        assert_eq!(item.target, "/dev/tcp/198.51.100.10/443");
    }
}
