//! Modular Ratatui + Crossterm terminal interface for SILBER.

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Terminal;
use silber_common::{ModuleId, Result, SystemInfo, BANNER, VERSION};
use silber_core::network::{check_network, NetworkFindingOutcome, DEFAULT_PORTS};
use silber_core::system::{audit_system, AuditCoverage, FindingOutcome};
use silber_core::web::{scan_url, WebFindingOutcome};
use silber_core::{ModuleRegistry, ModuleStatus};
use std::io;
use std::sync::mpsc;
use std::time::Duration;

/// Menu entries for the SILBER interactive terminal.
pub const MENU_ITEMS: &[(&str, &str)] = &[
    ("01", "Web Security"),
    ("02", "Network Security"),
    ("03", "System Security"),
    ("04", "Information Gathering"),
    ("05", "Vulnerability Assessment"),
    ("06", "Security Learning Lab"),
    ("07", "Reports & History"),
    ("08", "Settings"),
    ("00", "Exit"),
];

const SPINNER_FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// Output detail mode for CLI and TUI views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExperienceMode {
    Beginner,
    Intermediate,
    Advanced,
}

impl ExperienceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Beginner => "Beginner",
            Self::Intermediate => "Intermediate",
            Self::Advanced => "Advanced",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Beginner => Self::Intermediate,
            Self::Intermediate => Self::Advanced,
            Self::Advanced => Self::Beginner,
        }
    }
}

enum Screen {
    Menu,
    WebPrompt {
        input: String,
    },
    NetworkPrompt {
        input: String,
    },
    Running {
        title: String,
        tick: usize,
        rx: mpsc::Receiver<std::result::Result<Vec<String>, String>>,
    },
    Results {
        title: String,
        lines: Vec<String>,
        scroll: u16,
    },
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
    }
}

/// Launches the interactive TUI menu.
pub fn run_tui() -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let _guard = TerminalGuard;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let registry = ModuleRegistry::with_defaults();
    let mut state = ListState::default();
    state.select(Some(0));
    let sys = SystemInfo::current();
    let mut mode = ExperienceMode::Intermediate;
    let mut status_msg =
        String::from("Up/Down/j/k: navigate | 0-8: quick select | m/Tab: mode | q: exit");
    let mut screen = Screen::Menu;

    loop {
        if let Screen::Running { tick, rx, title } = &mut screen {
            match rx.try_recv() {
                Ok(Ok(lines)) => {
                    status_msg = format!("Completed: {title} (Up/Down to scroll, Esc/b for menu)");
                    screen = Screen::Results {
                        title: title.clone(),
                        lines,
                        scroll: 0,
                    };
                }
                Ok(Err(err)) => {
                    status_msg = format!("Error: {err}");
                    screen = Screen::Results {
                        title: format!("{title} — Error"),
                        lines: vec![format!("Operation failed: {err}")],
                        scroll: 0,
                    };
                }
                Err(mpsc::TryRecvError::Empty) => {
                    *tick = (*tick + 1) % SPINNER_FRAMES.len();
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    status_msg = "Worker thread terminated unexpectedly.".to_string();
                    screen = Screen::Menu;
                }
            }
        }

        terminal.draw(|frame| {
            let area = frame.area();
            let root = Block::default().style(Style::default().bg(Color::Black).fg(Color::White));
            frame.render_widget(root, area);

            let compact = area.width < 58 || area.height < 22;
            let banner_height = if compact { 2 } else { 10 };
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(banner_height),
                    Constraint::Length(3),
                    Constraint::Min(8),
                    Constraint::Length(3),
                ])
                .split(area);

            render_header(frame, chunks[0], compact);
            render_status_bar(frame, chunks[1], &sys, mode);

            match &screen {
                Screen::Menu => render_menu(frame, chunks[2], &registry, &mut state),
                Screen::WebPrompt { input } => render_web_prompt(frame, chunks[2], input, mode),
                Screen::NetworkPrompt { input } => {
                    render_network_prompt(frame, chunks[2], input, mode)
                }
                Screen::Running { title, tick, .. } => {
                    render_running(frame, chunks[2], title, *tick)
                }
                Screen::Results {
                    title,
                    lines,
                    scroll,
                } => render_results(frame, chunks[2], title, lines, *scroll),
            }

            let footer = Paragraph::new(status_msg.as_str())
                .style(Style::default().fg(Color::White).bg(Color::Black))
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title("Status")
                        .border_style(Style::default().fg(Color::DarkGray)),
                );
            frame.render_widget(footer, chunks[3]);
        })?;

        let poll_timeout = if matches!(screen, Screen::Running { .. }) {
            Duration::from_millis(80)
        } else {
            Duration::from_millis(250)
        };
        if !event::poll(poll_timeout)? {
            continue;
        }
        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match &mut screen {
                Screen::Menu => match key.code {
                    KeyCode::Esc | KeyCode::Char('q') => break,
                    KeyCode::Char('m') | KeyCode::Tab => {
                        mode = mode.next();
                        status_msg = format!("Switched to {} mode.", mode.as_str());
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        let next = match state.selected() {
                            Some(i) if i + 1 < MENU_ITEMS.len() => i + 1,
                            _ => 0,
                        };
                        state.select(Some(next));
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        let prev = match state.selected() {
                            Some(0) | None => MENU_ITEMS.len() - 1,
                            Some(i) => i - 1,
                        };
                        state.select(Some(prev));
                    }
                    KeyCode::Enter => {
                        if let Some(i) = state.selected() {
                            if handle_menu_selection(
                                MENU_ITEMS[i].0,
                                mode,
                                &mut screen,
                                &mut status_msg,
                            ) {
                                break;
                            }
                        }
                    }
                    KeyCode::Char(c) if ('0'..='8').contains(&c) => {
                        let code = format!("0{c}");
                        if let Some(idx) = MENU_ITEMS.iter().position(|(id, _)| *id == code) {
                            state.select(Some(idx));
                            if handle_menu_selection(&code, mode, &mut screen, &mut status_msg) {
                                break;
                            }
                        }
                    }
                    _ => {}
                },
                Screen::WebPrompt { input } => match key.code {
                    KeyCode::Esc => {
                        status_msg = "Cancelled Web Security scan.".to_string();
                        screen = Screen::Menu;
                    }
                    KeyCode::Backspace => {
                        input.pop();
                    }
                    KeyCode::Enter => {
                        let target = input.trim().to_string();
                        if target.is_empty() {
                            status_msg = "Enter an explicit http:// or https:// URL.".to_string();
                        } else {
                            screen = start_web_scan(target, mode);
                            status_msg = "Running read-only Web Security scan...".to_string();
                        }
                    }
                    KeyCode::Char(c) => {
                        input.push(c);
                    }
                    _ => {}
                },
                Screen::NetworkPrompt { input } => match key.code {
                    KeyCode::Esc => {
                        status_msg = "Cancelled Network Security check.".to_string();
                        screen = Screen::Menu;
                    }
                    KeyCode::Backspace => {
                        input.pop();
                    }
                    KeyCode::Enter => {
                        let target = input.trim().to_string();
                        if target.is_empty() {
                            status_msg = "Enter an explicit hostname or IP address.".to_string();
                        } else {
                            screen = start_network_check(target, mode);
                            status_msg = "Running bounded Network Security check...".to_string();
                        }
                    }
                    KeyCode::Char(c) => {
                        input.push(c);
                    }
                    _ => {}
                },
                Screen::Running { .. } => {
                    if matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) {
                        status_msg = "Returned to menu while background task finishes.".to_string();
                        screen = Screen::Menu;
                    }
                }
                Screen::Results { scroll, .. } => match key.code {
                    KeyCode::Esc | KeyCode::Char('b') | KeyCode::Char('q') => {
                        status_msg = "Ready.".to_string();
                        screen = Screen::Menu;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        *scroll = scroll.saturating_add(1);
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        *scroll = scroll.saturating_sub(1);
                    }
                    KeyCode::Char('m') | KeyCode::Tab => {
                        mode = mode.next();
                        status_msg = format!("Switched to {} mode.", mode.as_str());
                    }
                    _ => {}
                },
            }
        }
    }

    Ok(())
}

fn handle_menu_selection(
    code: &str,
    mode: ExperienceMode,
    screen: &mut Screen,
    status_msg: &mut String,
) -> bool {
    match code {
        "00" => return true,
        "01" => {
            *screen = Screen::WebPrompt {
                input: String::from("https://"),
            };
            *status_msg =
                "Enter explicit authorized URL and press Enter (Esc to cancel).".to_string();
        }
        "02" => {
            *screen = Screen::NetworkPrompt {
                input: String::from("127.0.0.1"),
            };
            *status_msg =
                "Enter explicit authorized host/IP and press Enter (Esc to cancel).".to_string();
        }
        "03" => {
            *screen = start_system_audit(mode);
            *status_msg = "Running read-only System Security audit...".to_string();
        }
        "04" => {
            *screen = Screen::Results {
                title: "Information Gathering (Partial)".to_string(),
                lines: vec![
                    "Passive DNS resolution and IP classification are implemented.".to_string(),
                    "CLI and TUI execution flows are scheduled for a later milestone.".to_string(),
                ],
                scroll: 0,
            };
        }
        "07" => {
            *screen = Screen::Results {
                title: "Reports & History (Alpha)".to_string(),
                lines: vec![
                    "Use `silber web scan <url> --json` or `silber system audit` for CLI output."
                        .to_string(),
                    "Persistent TUI report history browser is scheduled for a post-Alpha release."
                        .to_string(),
                ],
                scroll: 0,
            };
        }
        "08" => {
            *screen = Screen::Results {
                title: "Settings".to_string(),
                lines: vec![
                    format!("Current Mode: {}", mode.as_str()),
                    "Press `m` or `Tab` on the main menu to cycle Beginner / Intermediate / Advanced."
                        .to_string(),
                    "API Server: disabled by default (127.0.0.1:8787 when started via `silber serve`)."
                        .to_string(),
                ],
                scroll: 0,
            };
        }
        _ => {
            let label = MENU_ITEMS
                .iter()
                .find(|(id, _)| *id == code)
                .map(|(_, l)| *l)
                .unwrap_or("Module");
            *status_msg = format!("[{code}] {label} is PendingImplementation in this Alpha.");
        }
    }
    false
}

fn start_system_audit(mode: ExperienceMode) -> Screen {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let report = audit_system();
        let mut lines = vec![
            format!(
                "Platform: {} | Coverage: {}",
                report.platform.as_str(),
                match report.coverage {
                    AuditCoverage::Full => "Full",
                    AuditCoverage::Partial => "Partial",
                }
            ),
            format!(
                "Checks: {} | Issues: {} | Not Evaluated: {}",
                report.checks_run, report.issues_found, report.not_evaluated
            ),
            String::new(),
        ];
        for f in report.findings {
            let tag = match f.outcome {
                FindingOutcome::Passed => "PASS",
                FindingOutcome::Issue => "ISSUE",
                FindingOutcome::NotEvaluated => "NOT_EVALUATED",
            };
            lines.push(format!("[{tag}] {} ({:?}) - {}", f.id, f.severity, f.title));
            if mode != ExperienceMode::Advanced || f.outcome == FindingOutcome::Issue {
                lines.push(format!("  evidence: {}", f.evidence));
            }
            if mode == ExperienceMode::Beginner
                || (mode == ExperienceMode::Intermediate && f.outcome == FindingOutcome::Issue)
            {
                lines.push(format!("  remediation: {}", f.remediation));
            }
        }
        let _ = tx.send(Ok(lines));
    });
    Screen::Running {
        title: "System Security Audit".to_string(),
        tick: 0,
        rx,
    }
}

fn start_web_scan(target: String, mode: ExperienceMode) -> Screen {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let res = scan_url(&target).map(|report| {
            let status = report
                .responses
                .last()
                .map(|r| r.status.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let mut lines = vec![
                format!("Target: {}", report.requested_url),
                format!("Final URL: {} (HTTP {status})", report.final_url),
                format!(
                    "Redirects: {} | Checks: {} | Issues: {} | Not Evaluated: {}",
                    report.redirects.len(),
                    report.checks_run(),
                    report.issues_found(),
                    report.not_evaluated()
                ),
                String::new(),
            ];
            for f in report.findings {
                let tag = match f.outcome {
                    WebFindingOutcome::Passed => "PASS",
                    WebFindingOutcome::Issue => "ISSUE",
                    WebFindingOutcome::NotEvaluated => "NOT_EVALUATED",
                };
                lines.push(format!("[{tag}] {} ({:?}) - {}", f.id, f.severity, f.title));
                if mode != ExperienceMode::Advanced || f.outcome == WebFindingOutcome::Issue {
                    lines.push(format!("  evidence: {}", f.evidence));
                }
                if mode == ExperienceMode::Beginner
                    || (mode == ExperienceMode::Intermediate
                        && f.outcome == WebFindingOutcome::Issue)
                {
                    lines.push(format!("  remediation: {}", f.remediation));
                }
            }
            lines
        });
        let _ = tx.send(res.map_err(|e| e.to_string()));
    });
    Screen::Running {
        title: "Web Security Scan".to_string(),
        tick: 0,
        rx,
    }
}

fn start_network_check(target: String, mode: ExperienceMode) -> Screen {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let res = check_network(&target, DEFAULT_PORTS).map(|report| {
            let mut lines = vec![
                format!("Target Host: {}", report.target_host),
                format!("Resolved IPs: {}", report.resolved_ips.join(", ")),
                format!(
                    "Checks: {} | Issues: {} | Not Evaluated: {}",
                    report.checks_run(),
                    report.issues_found(),
                    report.not_evaluated()
                ),
                String::new(),
            ];
            for obs in &report.ports_checked {
                lines.push(format!(
                    "Port {:>5} ({}) : {}",
                    obs.port,
                    obs.service_hint,
                    if obs.reachable {
                        "REACHABLE"
                    } else {
                        "closed/filtered"
                    }
                ));
            }
            lines.push(String::new());
            for f in report.findings {
                let tag = match f.outcome {
                    NetworkFindingOutcome::Passed => "PASS",
                    NetworkFindingOutcome::Issue => "ISSUE",
                    NetworkFindingOutcome::NotEvaluated => "NOT_EVALUATED",
                };
                lines.push(format!("[{tag}] {} ({:?}) - {}", f.id, f.severity, f.title));
                if mode != ExperienceMode::Advanced || f.outcome == NetworkFindingOutcome::Issue {
                    lines.push(format!("  evidence: {}", f.evidence));
                }
                if mode == ExperienceMode::Beginner
                    || (mode == ExperienceMode::Intermediate
                        && f.outcome == NetworkFindingOutcome::Issue)
                {
                    lines.push(format!("  remediation: {}", f.remediation));
                }
            }
            lines
        });
        let _ = tx.send(res.map_err(|e| e.to_string()));
    });
    Screen::Running {
        title: "Network Security Check".to_string(),
        tick: 0,
        rx,
    }
}

fn render_network_prompt(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    input: &str,
    mode: ExperienceMode,
) {
    let hint = match mode {
        ExperienceMode::Beginner => {
            "Beginner tip: Enter an authorized hostname or IP (checks DNS + ports 22, 80, 443)."
        }
        ExperienceMode::Intermediate => "Enter explicit target hostname or IP address.",
        ExperienceMode::Advanced => "Target host/IP (bounded DNS + TCP connect on 22, 80, 443):",
    };
    let text = vec![
        Line::from(Span::styled(hint, Style::default().fg(Color::Gray))),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "HOST > ",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::styled(input, Style::default().fg(Color::White)),
            Span::styled("_", Style::default().fg(Color::Red)),
        ]),
    ];
    let widget = Paragraph::new(text).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Network Security Target")
            .border_style(Style::default().fg(Color::Red)),
    );
    frame.render_widget(widget, area);
}

fn render_header(frame: &mut ratatui::Frame<'_>, area: Rect, compact: bool) {
    if compact {
        let line = Line::from(vec![
            Span::styled(
                "SILBER ",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("SECURITY TOOLKIT v{VERSION}"),
                Style::default().fg(Color::White),
            ),
        ]);
        frame.render_widget(Paragraph::new(line), area);
    } else {
        let banner = Paragraph::new(BANNER)
            .style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD));
        frame.render_widget(banner, area);
    }
}

fn render_status_bar(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    sys: &SystemInfo,
    mode: ExperienceMode,
) {
    let info_line = Line::from(vec![
        Span::styled("Ver: ", Style::default().fg(Color::Gray)),
        Span::styled(sys.version, Style::default().fg(Color::White)),
        Span::raw(" | "),
        Span::styled("OS: ", Style::default().fg(Color::Gray)),
        Span::styled(sys.platform.as_str(), Style::default().fg(Color::White)),
        Span::raw(" | "),
        Span::styled("Arch: ", Style::default().fg(Color::Gray)),
        Span::styled(sys.arch, Style::default().fg(Color::White)),
        Span::raw(" | "),
        Span::styled("Mode: ", Style::default().fg(Color::Gray)),
        Span::styled(
            mode.as_str(),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ),
    ]);
    let info = Paragraph::new(info_line).block(
        Block::default()
            .borders(Borders::ALL)
            .title("System Status")
            .border_style(Style::default().fg(Color::Red)),
    );
    frame.render_widget(info, area);
}

fn module_badge(registry: &ModuleRegistry, code: &str) -> &'static str {
    let id = match code {
        "01" => Some(ModuleId::WebSecurity),
        "02" => Some(ModuleId::NetworkSecurity),
        "03" => Some(ModuleId::SystemSecurity),
        "04" => Some(ModuleId::InformationGathering),
        "05" => Some(ModuleId::VulnerabilityAssessment),
        "06" => Some(ModuleId::LearningLab),
        _ => None,
    };
    match id.and_then(|m| registry.get(m)) {
        Some(m) if m.descriptor().status == ModuleStatus::Ready => "[READY]",
        Some(m) if m.descriptor().status == ModuleStatus::Partial => "[PARTIAL]",
        Some(_) => "[PENDING]",
        None => "",
    }
}

fn render_menu(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    registry: &ModuleRegistry,
    state: &mut ListState,
) {
    let items: Vec<ListItem> = MENU_ITEMS
        .iter()
        .map(|(code, label)| {
            let badge = module_badge(registry, code);
            let text = if badge.is_empty() {
                format!("[{code}] {label}")
            } else {
                format!("[{code}] {label:<26} {badge}")
            };
            let style = if badge == "[PENDING]" {
                Style::default().fg(Color::DarkGray)
            } else {
                Style::default().fg(Color::White)
            };
            ListItem::new(text).style(style)
        })
        .collect();
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Main Menu")
                .border_style(Style::default().fg(Color::Red)),
        )
        .highlight_style(
            Style::default()
                .bg(Color::Red)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, area, state);
}

fn render_web_prompt(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    input: &str,
    mode: ExperienceMode,
) {
    let hint = match mode {
        ExperienceMode::Beginner => {
            "Beginner tip: Enter an authorized http:// or https:// URL (read-only GET, bounded)."
        }
        ExperienceMode::Intermediate => "Enter explicit target URL (http:// or https://).",
        ExperienceMode::Advanced => "Target URL (read-only GET, max 5 redirects, 45s budget):",
    };
    let text = vec![
        Line::from(Span::styled(hint, Style::default().fg(Color::Gray))),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "URL > ",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::styled(input, Style::default().fg(Color::White)),
            Span::styled("_", Style::default().fg(Color::Red)),
        ]),
    ];
    let widget = Paragraph::new(text).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Web Security Target")
            .border_style(Style::default().fg(Color::Red)),
    );
    frame.render_widget(widget, area);
}

fn render_running(frame: &mut ratatui::Frame<'_>, area: Rect, title: &str, tick: usize) {
    let spinner = SPINNER_FRAMES[tick % SPINNER_FRAMES.len()];
    let text = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled(
                format!("  {spinner} "),
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("Running {title}..."),
                Style::default().fg(Color::White),
            ),
        ]),
        Line::from(Span::styled(
            "  Executing bounded read-only checks. Press Esc to return to menu.",
            Style::default().fg(Color::Gray),
        )),
    ];
    let widget = Paragraph::new(text).block(
        Block::default()
            .borders(Borders::ALL)
            .title(title)
            .border_style(Style::default().fg(Color::Red)),
    );
    frame.render_widget(widget, area);
}

fn render_results(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    title: &str,
    lines: &[String],
    scroll: u16,
) {
    let text: Vec<Line> = lines
        .iter()
        .map(|l| {
            let style = if l.starts_with("[ISSUE]") {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else if l.starts_with("[PASS]") {
                Style::default().fg(Color::White)
            } else if l.starts_with("[NOT_EVALUATED]") {
                Style::default().fg(Color::Gray)
            } else {
                Style::default().fg(Color::White)
            };
            Line::from(Span::styled(l.as_str(), style))
        })
        .collect();
    let widget = Paragraph::new(text)
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(Style::default().fg(Color::Red)),
        );
    frame.render_widget(widget, area);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_contains_nine_entries_ending_with_exit() {
        assert_eq!(MENU_ITEMS.len(), 9);
        assert_eq!(MENU_ITEMS.last().copied(), Some(("00", "Exit")));
    }

    #[test]
    fn experience_mode_cycles_cleanly() {
        let m = ExperienceMode::Beginner;
        assert_eq!(m.next(), ExperienceMode::Intermediate);
        assert_eq!(m.next().next(), ExperienceMode::Advanced);
        assert_eq!(m.next().next().next(), ExperienceMode::Beginner);
    }

    #[test]
    fn module_badges_reflect_registry_readiness() {
        let registry = ModuleRegistry::with_defaults();
        assert_eq!(module_badge(&registry, "01"), "[READY]");
        assert_eq!(module_badge(&registry, "02"), "[READY]");
        assert_eq!(module_badge(&registry, "03"), "[READY]");
        assert_eq!(module_badge(&registry, "04"), "[PARTIAL]");
        assert_eq!(module_badge(&registry, "05"), "[PENDING]");
        assert_eq!(module_badge(&registry, "06"), "[PENDING]");
        assert_eq!(module_badge(&registry, "00"), "");
    }
}
