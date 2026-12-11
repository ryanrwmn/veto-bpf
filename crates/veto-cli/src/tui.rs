use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::Path;
use std::time::Duration;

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
    generate_keypair, verify_digest, AttestationPublicKey, VetoAction, VetoEvent, VetoHookType,
};
use veto_daemon::{PolicyEngine, VetoAuditCoordinator};
use veto_merkle::verify_inclusion_proof;

use crate::build_sample_event;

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

pub struct TuiApp {
    pk: AttestationPublicKey,
    coord: VetoAuditCoordinator,
    pending: VecDeque<PendingItem>,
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
        let mut app = Self {
            pk,
            coord,
            pending: VecDeque::new(),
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

    pub fn inject_sample_event(&mut self) {
        let id = self.next_event_id;
        self.next_event_id += 1;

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

    pub fn decide_current(&mut self, decision: VetoAction) -> anyhow::Result<()> {
        let Some(item) = self.pending.pop_front() else {
            self.status = "Queue empty: press [i] to inject a sample agent event".to_string();
            return Ok(());
        };

        let rec = self.coord.process_event(item.event, Some(decision))?;
        let sig_ok = verify_digest(&self.pk, &rec.signing_digest, &rec.signature);
        let leaf_hash = self
            .coord
            .merkle_log()
            .leaf_hash(rec.leaf_index)
            .ok_or_else(|| anyhow::anyhow!("missing leaf hash at index {}", rec.leaf_index))?;
        let proof_ok = verify_inclusion_proof(&leaf_hash, &rec.proof, &rec.sth.root_hash);

        let action_label = if rec.verdict.action == VetoAction::Allow as u32 {
            "ALLOW"
        } else {
            "DENY"
        };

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

        let sth = self.coord.merkle_log().signed_tree_head();
        let root_hex: String = sth.root_hash.iter().map(|b| format!("{b:02x}")).collect();
        let pk_hex: String = self.pk.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        lines.push(format!(
            "{{\"type\":\"sth\",\"tree_size\":{},\"root_hash\":\"{}\",\"slh_dsa_pk\":\"{}\"}}",
            sth.tree_size, root_hex, pk_hex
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
                " Veto-BPF HITL Gatekeeper ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("| FIPS 205 SLH-DSA-SHA2-128s + RFC 6962 | "),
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
            vec![ListItem::new("  (No pending HITL requests — press [i] to inject)")]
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

        let sth = self.coord.merkle_log().signed_tree_head();
        let pk_bytes = self.pk.as_bytes();
        let footer_text = format!(
            "Merkle STH: tree_size={} root={:02x}{:02x}{:02x}{:02x}... | SLH-DSA PK={:02x}{:02x}{:02x}{:02x}...\nStatus: {}",
            sth.tree_size,
            sth.root_hash[0],
            sth.root_hash[1],
            sth.root_hash[2],
            sth.root_hash[3],
            pk_bytes[0],
            pk_bytes[1],
            pk_bytes[2],
            pk_bytes[3],
            self.status
        );
        let footer = Paragraph::new(footer_text)
            .wrap(Wrap { trim: true })
            .block(Block::default().borders(Borders::ALL).title("Attestation & Merkle State"));
        frame.render_widget(footer, chunks[2]);
    }
}

pub fn run_tui() -> anyhow::Result<()> {
    let mut app = TuiApp::new()?;

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let run_result = (|| -> anyhow::Result<()> {
        while !app.should_quit {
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
        assert_eq!(app.coord.merkle_log().signed_tree_head().tree_size, 2);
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
}
