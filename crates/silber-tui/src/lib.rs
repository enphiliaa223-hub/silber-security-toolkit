//! Modular Ratatui + Crossterm terminal interface for SILBER.

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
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
use silber_common::{LessonId, ModuleId, Result, SystemInfo, BANNER, VERSION};
use silber_core::info_gathering::{
    gather_async, DnsLookupStatus, DEFAULT_RECORD_TYPES, MAX_HOST_INPUT_BYTES,
};
use silber_core::learning_lab::{self, QuizResult};
use silber_core::network::{check_network, NetworkFindingOutcome, DEFAULT_PORTS};
use silber_core::reporting::{
    assessment_status, information_gathering_report, network_assessment_report,
    system_audit_report, web_assessment_report,
};
use silber_core::system::{audit_system, AuditCoverage, FindingOutcome};
use silber_core::vulnerability_assessment::{assess, AssessmentProfile, VaExecutionStatus};
use silber_core::web::{scan_url, WebFindingOutcome};
use silber_core::{ModuleRegistry, ModuleStatus};
use silber_report::AssessmentReport;
use silber_storage::{
    AssessmentRecord, HistoryQuery, LearningCompletionStatus, LearningProgress, Storage,
};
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

fn render_information_gathering_prompt(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    input: &str,
    mode: ExperienceMode,
) {
    let hint = match mode {
        ExperienceMode::Beginner => {
            "Beginner tip: Enter an authorized domain or IP. Lookups are read-only and bounded."
        }
        ExperienceMode::Intermediate => "Enter a domain name or IPv4/IPv6 address.",
        ExperienceMode::Advanced => "Target (A, AAAA, MX, NS, TXT, CNAME; max 3s per DNS query):",
    };
    let text = vec![
        Line::from(Span::styled(
            hint,
            Style::default().fg(terminal_color(Color::Gray)),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "TARGET > ",
                Style::default()
                    .fg(terminal_color(Color::Red))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(input, Style::default().fg(terminal_color(Color::White))),
            Span::styled("_", Style::default().fg(terminal_color(Color::Red))),
        ]),
    ];
    let widget = Paragraph::new(text).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Information Gathering Target")
            .border_style(Style::default().fg(terminal_color(Color::Red))),
    );
    frame.render_widget(widget, area);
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
    InformationGatheringPrompt {
        input: String,
    },
    VaProfileSelect {
        selected: usize,
    },
    VaPrompt {
        profile: AssessmentProfile,
        input: String,
    },
    Running {
        title: String,
        tick: usize,
        rx: mpsc::Receiver<std::result::Result<Vec<String>, String>>,
    },
    HistoryLoading {
        rx: mpsc::Receiver<std::result::Result<Vec<AssessmentRecord>, String>>,
    },
    HistoryList {
        records: Vec<AssessmentRecord>,
        selected: usize,
    },
    HistoryDetail {
        records: Vec<AssessmentRecord>,
        selected: usize,
        lines: Vec<String>,
        scroll: u16,
    },
    LearningLoading {
        rx: mpsc::Receiver<std::result::Result<Vec<LearningProgress>, String>>,
    },
    LearningHome {
        progress: Vec<LearningProgress>,
        selected: usize,
    },
    LearningDetails {
        progress: Vec<LearningProgress>,
        selected: usize,
        scroll: u16,
    },
    LearningQuiz {
        progress: Vec<LearningProgress>,
        lesson_id: LessonId,
        answers: Vec<usize>,
        selected_choice: usize,
    },
    LearningSaving {
        progress: Vec<LearningProgress>,
        selected: usize,
        lines: Vec<String>,
        tick: usize,
        rx: mpsc::Receiver<std::result::Result<LearningProgress, String>>,
    },
    LearningProgress {
        progress: Vec<LearningProgress>,
        scroll: u16,
    },
    LearningFeedback {
        progress: Vec<LearningProgress>,
        selected: usize,
        lines: Vec<String>,
        scroll: u16,
    },
    Settings {
        selected: usize,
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
    run_tui_with_mode(ExperienceMode::Intermediate)
}

/// Launches the interactive TUI menu with the CLI-selected detail mode.
pub fn run_tui_with_mode(initial_mode: ExperienceMode) -> Result<()> {
    enable_raw_mode()?;
    let _guard = TerminalGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let registry = ModuleRegistry::with_defaults();
    let mut state = ListState::default();
    state.select(Some(0));
    let sys = SystemInfo::current();
    let mut mode = initial_mode;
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
        poll_history_loading(&mut screen, &mut status_msg);
        poll_learning_loading(&mut screen, &mut status_msg);
        poll_learning_saving(&mut screen, &mut status_msg);

        terminal.draw(|frame| {
            let area = frame.area();
            let root = Block::default().style(
                Style::default()
                    .bg(terminal_color(Color::Black))
                    .fg(terminal_color(Color::White)),
            );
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
                Screen::InformationGatheringPrompt { input } => {
                    render_information_gathering_prompt(frame, chunks[2], input, mode)
                }
                Screen::VaProfileSelect { selected } => {
                    render_va_profile_select(frame, chunks[2], *selected)
                }
                Screen::VaPrompt { profile, input } => {
                    render_va_prompt(frame, chunks[2], *profile, input, mode)
                }
                Screen::Running { title, tick, .. } => {
                    render_running(frame, chunks[2], title, *tick)
                }
                Screen::HistoryLoading { .. } => {
                    render_running(frame, chunks[2], "Loading Assessment History", 0)
                }
                Screen::HistoryList { records, selected } => {
                    render_history_list(frame, chunks[2], records, *selected)
                }
                Screen::HistoryDetail { lines, scroll, .. } => render_results(
                    frame,
                    chunks[2],
                    "Assessment History Detail",
                    lines,
                    *scroll,
                ),
                Screen::LearningLoading { .. } => {
                    render_running(frame, chunks[2], "Loading Learning Lab", 0)
                }
                Screen::LearningHome { progress, selected } => {
                    render_learning_home(frame, chunks[2], progress, *selected)
                }
                Screen::LearningDetails {
                    selected, scroll, ..
                } => render_learning_details(frame, chunks[2], *selected, *scroll),
                Screen::LearningQuiz {
                    lesson_id,
                    answers,
                    selected_choice,
                    ..
                } => render_learning_quiz(
                    frame,
                    chunks[2],
                    *lesson_id,
                    answers.len(),
                    *selected_choice,
                ),
                Screen::LearningSaving { tick, .. } => {
                    render_running(frame, chunks[2], "Saving Learning Progress", *tick)
                }
                Screen::LearningProgress { progress, scroll } => {
                    render_learning_progress(frame, chunks[2], progress, *scroll)
                }
                Screen::LearningFeedback { lines, scroll, .. } => {
                    render_results(frame, chunks[2], "Learning Quiz Feedback", lines, *scroll)
                }
                Screen::Settings { selected } => {
                    render_settings(frame, chunks[2], *selected, mode, &sys)
                }
                Screen::Results {
                    title,
                    lines,
                    scroll,
                } => render_results(frame, chunks[2], title, lines, *scroll),
            }

            let footer = Paragraph::new(status_msg.as_str())
                .style(
                    Style::default()
                        .fg(terminal_color(Color::White))
                        .bg(terminal_color(Color::Black)),
                )
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title("Status")
                        .border_style(Style::default().fg(terminal_color(Color::DarkGray))),
                );
            frame.render_widget(footer, chunks[3]);
        })?;

        let poll_timeout = if matches!(
            screen,
            Screen::Running { .. }
                | Screen::HistoryLoading { .. }
                | Screen::LearningLoading { .. }
                | Screen::LearningSaving { .. }
        ) {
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
            if is_control_c(key.code, key.modifiers) {
                break;
            }
            match &mut screen {
                Screen::Menu => match key.code {
                    KeyCode::Esc | KeyCode::Char('q') => break,
                    KeyCode::Char('m') | KeyCode::Tab => {
                        cycle_experience_mode(&mut mode, &mut status_msg);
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
                Screen::Settings { selected } => match key.code {
                    KeyCode::Esc | KeyCode::Char('b') | KeyCode::Char('q') => {
                        screen = Screen::Menu;
                        status_msg = "Returned to the main menu.".to_string();
                    }
                    KeyCode::Down | KeyCode::Char('j') => *selected = (*selected + 1) % 3,
                    KeyCode::Up | KeyCode::Char('k') => *selected = (*selected + 2) % 3,
                    KeyCode::Char('m') | KeyCode::Tab if *selected == 0 => {
                        cycle_experience_mode(&mut mode, &mut status_msg);
                    }
                    KeyCode::Enter => match *selected {
                        0 => cycle_experience_mode(&mut mode, &mut status_msg),
                        1 => {
                            screen = Screen::Results {
                                title: "About SILBER".to_string(),
                                lines: vec![
                                    format!("SILBER Security Toolkit v{}", sys.version),
                                    format!(
                                        "Operating system: {} ({})",
                                        sys.platform.as_str(),
                                        sys.os
                                    ),
                                    format!("Architecture: {}", sys.arch),
                                    "Assessments are read-only and must be explicitly authorized."
                                        .to_string(),
                                ],
                                scroll: 0,
                            };
                            status_msg = "Application information.".to_string();
                        }
                        _ => {
                            screen = Screen::Menu;
                            status_msg = "Returned to the main menu.".to_string();
                        }
                    },
                    _ => {}
                },
                Screen::InformationGatheringPrompt { input } => match key.code {
                    KeyCode::Esc => {
                        status_msg = "Cancelled Information Gathering.".to_string();
                        screen = Screen::Menu;
                    }
                    KeyCode::Backspace => {
                        input.pop();
                    }
                    KeyCode::Enter => {
                        let target = input.trim().to_string();
                        if target.is_empty() {
                            status_msg = "Enter a domain name or IP address.".to_string();
                        } else {
                            screen = start_information_gathering(target, mode);
                            status_msg = "Running bounded DNS information gathering...".to_string();
                        }
                    }
                    KeyCode::Char(c) if input.len() < MAX_HOST_INPUT_BYTES => {
                        input.push(c);
                    }
                    KeyCode::Char(_) => {
                        status_msg = "Target input exceeds the maximum length.".to_string();
                    }
                    _ => {}
                },
                Screen::VaProfileSelect { selected } => match key.code {
                    KeyCode::Esc => {
                        status_msg = "Cancelled Vulnerability Assessment.".to_string();
                        screen = Screen::Menu;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        *selected = move_history_selection(*selected, 3, 1);
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        *selected = move_history_selection(*selected, 3, -1);
                    }
                    KeyCode::Enter => {
                        let profile = va_profile_at(*selected);
                        open_va_profile(profile, &mut screen, &mut status_msg, mode);
                    }
                    KeyCode::Char(c @ '1'..='3') => {
                        let index = (c as usize) - ('1' as usize);
                        *selected = index;
                        let profile = va_profile_at(index);
                        open_va_profile(profile, &mut screen, &mut status_msg, mode);
                    }
                    _ => {}
                },
                Screen::VaPrompt { profile, input } => match key.code {
                    KeyCode::Esc => {
                        status_msg = "Cancelled Vulnerability Assessment.".to_string();
                        screen = Screen::Menu;
                    }
                    KeyCode::Backspace => {
                        input.pop();
                    }
                    KeyCode::Enter => {
                        let target = input.trim().to_string();
                        if target.is_empty() {
                            status_msg =
                                "Enter an authorized hostname, IP, or HTTP(S) URL.".to_string();
                        } else {
                            screen = start_va_assessment(*profile, Some(target), mode);
                            status_msg = "Running bounded Vulnerability Assessment...".to_string();
                        }
                    }
                    KeyCode::Char(c) if input.len() < 2_048 => input.push(c),
                    KeyCode::Char(_) => {
                        status_msg = "Target input exceeds the maximum length.".to_string();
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
                Screen::LearningHome { progress, selected } => match key.code {
                    KeyCode::Esc | KeyCode::Char('b') | KeyCode::Char('q') => {
                        status_msg = "Returned to main menu.".to_string();
                        screen = Screen::Menu;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        *selected =
                            move_history_selection(*selected, learning_lab::catalog().len(), 1);
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        *selected =
                            move_history_selection(*selected, learning_lab::catalog().len(), -1);
                    }
                    KeyCode::Enter => {
                        screen = open_learning_lesson(progress.clone(), *selected);
                        status_msg =
                            "Lesson details: Enter starts the quiz; b returns.".to_string();
                    }
                    KeyCode::Char('p') => {
                        screen = Screen::LearningProgress {
                            progress: progress.clone(),
                            scroll: 0,
                        };
                        status_msg = "Learning progress.".to_string();
                    }
                    _ => {}
                },
                Screen::LearningDetails {
                    progress,
                    selected,
                    scroll,
                } => match key.code {
                    KeyCode::Esc | KeyCode::Char('b') => {
                        screen = Screen::LearningHome {
                            progress: progress.clone(),
                            selected: *selected,
                        };
                    }
                    KeyCode::Char('q') => screen = Screen::Menu,
                    KeyCode::Down | KeyCode::Char('j') => {
                        *scroll = scroll.saturating_add(1);
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        *scroll = scroll.saturating_sub(1);
                    }
                    KeyCode::Enter => {
                        screen = start_learning_quiz(progress.clone(), *selected);
                        status_msg =
                            "Choose an answer with Up/Down and press Enter to submit.".to_string();
                    }
                    _ => {}
                },
                Screen::LearningQuiz {
                    progress,
                    lesson_id,
                    answers,
                    selected_choice,
                } => match key.code {
                    KeyCode::Esc | KeyCode::Char('b') => {
                        let selected = lesson_index(*lesson_id);
                        screen = Screen::LearningDetails {
                            progress: progress.clone(),
                            selected,
                            scroll: 0,
                        };
                    }
                    KeyCode::Char('q') => screen = Screen::Menu,
                    KeyCode::Down | KeyCode::Char('j') => {
                        let question =
                            &learning_lab::lesson_by_id(*lesson_id).questions()[answers.len()];
                        *selected_choice =
                            move_history_selection(*selected_choice, question.choices().len(), 1);
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        let question =
                            &learning_lab::lesson_by_id(*lesson_id).questions()[answers.len()];
                        *selected_choice =
                            move_history_selection(*selected_choice, question.choices().len(), -1);
                    }
                    KeyCode::Enter => {
                        let mut submitted = answers.clone();
                        match add_learning_answer(*lesson_id, &mut submitted, *selected_choice) {
                            Ok(true) => match learning_lab::grade_quiz(*lesson_id, &submitted) {
                                Ok(result) => {
                                    let lines = learning_quiz_lines(&result);
                                    screen = start_learning_save(
                                        progress.clone(),
                                        *lesson_id,
                                        lesson_index(*lesson_id),
                                        result.score_percent,
                                        lines,
                                    );
                                    status_msg =
                                        "Saving quiz result and learning progress...".to_string();
                                }
                                Err(error) => {
                                    status_msg = format!("Quiz could not be graded: {error}");
                                    screen = open_learning_lesson(
                                        progress.clone(),
                                        lesson_index(*lesson_id),
                                    );
                                }
                            },
                            Ok(false) => {
                                *answers = submitted;
                                *selected_choice = 0;
                            }
                            Err(error) => {
                                status_msg = format!("Quiz answer is invalid: {error}");
                            }
                        }
                    }
                    _ => {}
                },
                Screen::LearningProgress { progress, scroll } => match key.code {
                    KeyCode::Esc | KeyCode::Char('b') => {
                        screen = Screen::LearningHome {
                            progress: progress.clone(),
                            selected: 0,
                        };
                    }
                    KeyCode::Char('q') => screen = Screen::Menu,
                    KeyCode::Down | KeyCode::Char('j') => {
                        *scroll = scroll.saturating_add(1);
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        *scroll = scroll.saturating_sub(1);
                    }
                    _ => {}
                },
                Screen::LearningFeedback {
                    progress,
                    selected,
                    scroll,
                    ..
                } => match key.code {
                    KeyCode::Esc | KeyCode::Char('b') => {
                        screen = Screen::LearningHome {
                            progress: progress.clone(),
                            selected: *selected,
                        };
                    }
                    KeyCode::Char('q') => screen = Screen::Menu,
                    KeyCode::Down | KeyCode::Char('j') => {
                        *scroll = scroll.saturating_add(1);
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        *scroll = scroll.saturating_sub(1);
                    }
                    _ => {}
                },
                Screen::Running { .. }
                | Screen::HistoryLoading { .. }
                | Screen::LearningLoading { .. }
                | Screen::LearningSaving { .. } => {
                    if matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) {
                        status_msg = "Returned to menu; background task may finish in background."
                            .to_string();
                        screen = Screen::Menu;
                    }
                }
                Screen::HistoryList { records, selected } => match key.code {
                    KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('b') => {
                        status_msg = "Returned to main menu.".to_string();
                        screen = Screen::Menu;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        *selected = move_history_selection(*selected, records.len(), 1);
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        *selected = move_history_selection(*selected, records.len(), -1);
                    }
                    KeyCode::Enter if !records.is_empty() => {
                        let lines = history_detail_lines(&records[*selected]);
                        screen = Screen::HistoryDetail {
                            records: records.clone(),
                            selected: *selected,
                            lines,
                            scroll: 0,
                        };
                    }
                    _ => {}
                },
                Screen::HistoryDetail {
                    records,
                    selected,
                    lines: _,
                    scroll,
                } => match key.code {
                    KeyCode::Esc | KeyCode::Char('b') => {
                        screen = Screen::HistoryList {
                            records: records.clone(),
                            selected: *selected,
                        };
                    }
                    KeyCode::Char('q') => {
                        status_msg = "Returned to main menu.".to_string();
                        screen = Screen::Menu;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        *scroll = scroll.saturating_add(1);
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        *scroll = scroll.saturating_sub(1);
                    }
                    _ => {}
                },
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
    handle_menu_selection_with_learning_loader(code, mode, screen, status_msg, start_learning_load)
}

fn handle_menu_selection_with_learning_loader(
    code: &str,
    mode: ExperienceMode,
    screen: &mut Screen,
    status_msg: &mut String,
    learning_loader: impl FnOnce() -> Screen,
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
            *screen = Screen::InformationGatheringPrompt {
                input: String::new(),
            };
            *status_msg = "Enter a domain name or IP address; DNS lookup is read-only and bounded."
                .to_string();
        }
        "05" => {
            *screen = Screen::VaProfileSelect { selected: 0 };
            *status_msg = "Choose Web, local System, or bounded Network assessment.".to_string();
        }
        "06" => match learning_lab::validate_catalog() {
            Ok(()) => {
                *screen = learning_loader();
                *status_msg =
                    "Loading offline Learning Lab lessons and saved progress.".to_string();
            }
            Err(error) => {
                *screen = Screen::Results {
                    title: "Learning Lab Catalog Error".to_string(),
                    lines: vec![format!("Lesson catalog is invalid: {error}")],
                    scroll: 0,
                };
                *status_msg = "Learning Lab could not validate its lesson catalog.".to_string();
            }
        },
        "07" => {
            *screen = start_history_load();
            *status_msg = "Loading saved assessment history...".to_string();
        }
        "08" => {
            *screen = Screen::Settings { selected: 0 };
            *status_msg = "Settings: Enter changes the selected preference; b returns.".to_string();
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

fn va_profile_at(index: usize) -> AssessmentProfile {
    match index % 3 {
        0 => AssessmentProfile::Web,
        1 => AssessmentProfile::System,
        _ => AssessmentProfile::Network,
    }
}

fn cycle_experience_mode(mode: &mut ExperienceMode, status_msg: &mut String) {
    *mode = mode.next();
    *status_msg = format!("Switched to {} mode.", mode.as_str());
}

fn is_control_c(code: KeyCode, modifiers: KeyModifiers) -> bool {
    code == KeyCode::Char('c') && modifiers.contains(KeyModifiers::CONTROL)
}

fn terminal_color(color: Color) -> Color {
    let disabled = std::env::var_os("NO_COLOR").is_some()
        || std::env::var("TERM").is_ok_and(|term| term.eq_ignore_ascii_case("dumb"));
    color_for_terminal(color, disabled)
}

fn color_for_terminal(color: Color, disabled: bool) -> Color {
    if disabled {
        Color::Reset
    } else {
        color
    }
}

fn open_va_profile(
    profile: AssessmentProfile,
    screen: &mut Screen,
    status_msg: &mut String,
    mode: ExperienceMode,
) {
    if profile == AssessmentProfile::System {
        *screen = start_va_assessment(profile, None, mode);
        *status_msg = "Running local read-only System assessment...".to_string();
    } else {
        let input = if profile == AssessmentProfile::Network {
            "127.0.0.1".to_string()
        } else {
            String::new()
        };
        *screen = Screen::VaPrompt { profile, input };
        *status_msg = match profile {
            AssessmentProfile::Web => "Enter an authorized host or HTTP(S) URL.".to_string(),
            AssessmentProfile::Network => {
                "Enter an authorized host or IP; only ports 22, 80, and 443 are checked."
                    .to_string()
            }
            AssessmentProfile::System => unreachable!(),
        };
    }
}

fn start_system_audit(mode: ExperienceMode) -> Screen {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let report = audit_system();
        let result = serde_json::to_value(&report)
            .map_err(|error| error.to_string())
            .and_then(|source| {
                let stored_report =
                    system_audit_report(&report).map_err(|error| error.to_string())?;
                persist_tui_assessment("system_security", "local system", stored_report, source)
            });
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
        match result {
            Ok(saved) => lines.insert(0, format!("Assessment ID: {}", saved.id)),
            Err(error) => lines.insert(
                0,
                format!("PERSISTENCE FAILED: assessment result was not saved: {error}"),
            ),
        }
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
            let persistence = serde_json::to_value(&report)
                .map_err(|error| error.to_string())
                .and_then(|source| {
                    let stored_report =
                        web_assessment_report(&report).map_err(|error| error.to_string())?;
                    persist_tui_assessment(
                        "web_security",
                        &report.requested_url,
                        stored_report,
                        source,
                    )
                });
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
            match persistence {
                Ok(saved) => lines.insert(0, format!("Assessment ID: {}", saved.id)),
                Err(error) => lines.insert(
                    0,
                    format!("PERSISTENCE FAILED: assessment result was not saved: {error}"),
                ),
            }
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
            let persistence = serde_json::to_value(&report)
                .map_err(|error| error.to_string())
                .and_then(|source| {
                    let stored_report =
                        network_assessment_report(&report).map_err(|error| error.to_string())?;
                    persist_tui_assessment(
                        "network_security",
                        &report.target_host,
                        stored_report,
                        source,
                    )
                });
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
            match persistence {
                Ok(saved) => lines.insert(0, format!("Assessment ID: {}", saved.id)),
                Err(error) => lines.insert(
                    0,
                    format!("PERSISTENCE FAILED: assessment result was not saved: {error}"),
                ),
            }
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

fn start_information_gathering(target: String, mode: ExperienceMode) -> Screen {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let report_result = {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string());
            match runtime {
                Ok(runtime) => runtime
                    .block_on(gather_async(&target, DEFAULT_RECORD_TYPES))
                    .map_err(|error| error.to_string()),
                Err(error) => Err(error),
            }
        };
        let result = report_result.map(|report| {
            let persistence = serde_json::to_value(&report)
                .map_err(|error| error.to_string())
                .and_then(|source| {
                    let stored_report =
                        information_gathering_report(&report).map_err(|error| error.to_string())?;
                    persist_tui_assessment(
                        "information_gathering",
                        &report.target,
                        stored_report,
                        source,
                    )
                });
            let mut lines = vec![
                format!("Target: {} ({:?})", report.target, report.target_kind),
                format!("Resolved IPs: {}", report.resolved_ips.join(", ")),
                format!("DNS record types queried: {}", report.dns_records.len()),
                String::new(),
            ];
            match persistence {
                Ok(saved) => lines.insert(0, format!("Assessment ID: {}", saved.id)),
                Err(error) => lines.insert(
                    0,
                    format!("PERSISTENCE FAILED: assessment result was not saved: {error}"),
                ),
            }
            for record in &report.dns_records {
                let tag = match record.status {
                    DnsLookupStatus::Found => "FOUND",
                    DnsLookupStatus::NoRecords => "NO_RECORDS",
                    DnsLookupStatus::NxDomain => "NXDOMAIN",
                    DnsLookupStatus::ServFail => "SERVFAIL",
                    DnsLookupStatus::TimedOut => "TIMEOUT",
                    DnsLookupStatus::ResolverError => "RESOLVER_ERROR",
                    DnsLookupStatus::NotApplicable => "NOT_APPLICABLE",
                };
                lines.push(format!("[{tag}] {}", record.record_type.as_str()));
                lines.extend(record.records.iter().map(|record| format!("  {record}")));
                if let Some(error) = &record.error {
                    lines.push(format!("  error: {error}"));
                }
            }
            lines.push(String::new());
            for finding in &report.findings {
                lines.push(format!(
                    "[{}] {} ({:?})",
                    finding.outcome, finding.id, finding.severity
                ));
                if mode != ExperienceMode::Advanced
                    || finding.outcome == "NotEvaluated"
                    || finding.outcome == "NxDomain"
                {
                    lines.push(format!("  evidence: {}", finding.evidence));
                }
            }
            lines
        });
        let _ = tx.send(result);
    });
    Screen::Running {
        title: "Information Gathering".to_string(),
        tick: 0,
        rx,
    }
}

fn start_va_assessment(
    profile: AssessmentProfile,
    target: Option<String>,
    mode: ExperienceMode,
) -> Screen {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result = assess(profile, target.as_deref(), None)
            .map_err(|error| error.to_string())
            .and_then(|report| {
                let source = serde_json::to_value(&report).map_err(|error| error.to_string())?;
                let stored_report =
                    silber_core::reporting::vulnerability_assessment_report(&report)
                        .map_err(|error| error.to_string())?;
                let saved = persist_tui_assessment_with_status(
                    "vulnerability_assessment",
                    &report.target,
                    report.execution_status.as_str(),
                    stored_report,
                    source,
                )?;
                let mut lines = vec![
                    format!("Assessment ID: {}", saved.id),
                    format!("Target: {}", report.target),
                    format!("Profile: {}", report.profile.as_str()),
                    format!("Status: {}", report.execution_status.as_str()),
                    format!("Checks run: {}", report.checks_run),
                    format!("Findings: {}", report.findings.len()),
                    String::new(),
                ];
                if report.findings.is_empty() {
                    lines.push("No findings reported by the checks that completed.".to_string());
                }
                for finding in report.findings {
                    lines.push(format!(
                        "[{:?}] [{:?}] {} ({:?})",
                        finding.classification, finding.confidence, finding.title, finding.severity
                    ));
                    lines.push(format!("  id: {}", finding.id));
                    lines.push(format!(
                        "  target/module: {} / {}",
                        finding.affected_target, finding.assessment_module
                    ));
                    if mode != ExperienceMode::Advanced {
                        lines.push(format!("  evidence: {}", finding.evidence));
                    }
                    lines.push(format!("  remediation: {}", finding.remediation));
                }
                for error in report.errors {
                    lines.push(format!("[NOT_ASSESSABLE] {error}"));
                }
                if report.execution_status == VaExecutionStatus::Failed {
                    lines.insert(
                        0,
                        "Assessment could not complete; its failure result is saved in history."
                            .to_string(),
                    );
                }
                Ok(lines)
            });
        let _ = tx.send(result);
    });
    Screen::Running {
        title: "Vulnerability Assessment".to_string(),
        tick: 0,
        rx,
    }
}

fn persist_tui_assessment(
    module_id: &str,
    target: &str,
    report: AssessmentReport,
    source_result: serde_json::Value,
) -> std::result::Result<AssessmentRecord, String> {
    let status = assessment_status(&report);
    persist_tui_assessment_with_status(module_id, target, status, report, source_result)
}

fn persist_tui_assessment_with_status(
    module_id: &str,
    target: &str,
    status: &str,
    report: AssessmentReport,
    source_result: serde_json::Value,
) -> std::result::Result<AssessmentRecord, String> {
    let path = silber_storage::configured_database_path().map_err(|error| error.to_string())?;
    persist_tui_assessment_at_with_status(&path, module_id, target, status, report, source_result)
}

#[cfg(test)]
fn persist_tui_assessment_at(
    path: &std::path::Path,
    module_id: &str,
    target: &str,
    report: AssessmentReport,
    source_result: serde_json::Value,
) -> std::result::Result<AssessmentRecord, String> {
    let status = assessment_status(&report);
    persist_tui_assessment_at_with_status(path, module_id, target, status, report, source_result)
}

fn persist_tui_assessment_at_with_status(
    path: &std::path::Path,
    module_id: &str,
    target: &str,
    status: &str,
    report: AssessmentReport,
    source_result: serde_json::Value,
) -> std::result::Result<AssessmentRecord, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async {
        let storage = Storage::connect(path)
            .await
            .map_err(|error| error.to_string())?;
        storage
            .save_assessment(module_id, target, status, report, source_result)
            .await
            .map_err(|error| error.to_string())
    })
}

fn load_history_from(path: &std::path::Path) -> std::result::Result<Vec<AssessmentRecord>, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async {
        let storage = Storage::connect(path)
            .await
            .map_err(|error| error.to_string())?;
        storage
            .query_assessments(&HistoryQuery {
                limit: 100,
                ..HistoryQuery::default()
            })
            .await
            .map_err(|error| error.to_string())
    })
}

fn poll_history_loading(screen: &mut Screen, status_msg: &mut String) {
    if let Screen::HistoryLoading { rx } = screen {
        match rx.try_recv() {
            Ok(Ok(records)) => {
                if records.is_empty() {
                    *status_msg = "No saved assessments found.".to_string();
                } else {
                    *status_msg = format!(
                        "{} saved assessment(s). Enter opens details.",
                        records.len()
                    );
                }
                *screen = Screen::HistoryList {
                    records,
                    selected: 0,
                };
            }
            Ok(Err(err)) => {
                *status_msg = format!("History load failed: {err}");
                *screen = Screen::Results {
                    title: "History Error".to_string(),
                    lines: vec![format!("History load failed: {err}")],
                    scroll: 0,
                };
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                *status_msg = "History worker terminated unexpectedly.".to_string();
                *screen = Screen::Menu;
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }
}

fn start_history_load() -> Screen {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result = silber_storage::configured_database_path()
            .map_err(|error| error.to_string())
            .and_then(|path| load_history_from(&path));
        let _ = tx.send(result);
    });
    Screen::HistoryLoading { rx }
}

fn start_learning_load() -> Screen {
    let path = silber_storage::configured_database_path().map_err(|error| error.to_string());
    start_learning_load_with_path(path)
}

fn start_learning_load_with_path(path: std::result::Result<std::path::PathBuf, String>) -> Screen {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result = path.and_then(|path| load_learning_progress_from(&path));
        let _ = tx.send(result);
    });
    Screen::LearningLoading { rx }
}

fn start_learning_save(
    progress: Vec<LearningProgress>,
    lesson_id: LessonId,
    selected: usize,
    score_percent: u8,
    lines: Vec<String>,
) -> Screen {
    let path = silber_storage::configured_database_path().map_err(|error| error.to_string());
    start_learning_save_with_path(path, progress, lesson_id, selected, score_percent, lines)
}

fn start_learning_save_with_path(
    path: std::result::Result<std::path::PathBuf, String>,
    progress: Vec<LearningProgress>,
    lesson_id: LessonId,
    selected: usize,
    score_percent: u8,
    lines: Vec<String>,
) -> Screen {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result =
            path.and_then(|path| record_learning_attempt_at(&path, lesson_id, score_percent));
        let _ = tx.send(result);
    });
    Screen::LearningSaving {
        progress,
        selected,
        lines,
        tick: 0,
        rx,
    }
}

fn load_learning_progress_from(
    path: &std::path::Path,
) -> std::result::Result<Vec<LearningProgress>, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async {
        let storage = Storage::connect(path)
            .await
            .map_err(|error| error.to_string())?;
        storage
            .list_learning_progress()
            .await
            .map_err(|error| error.to_string())
    })
}

fn record_learning_attempt_at(
    path: &std::path::Path,
    lesson_id: LessonId,
    score_percent: u8,
) -> std::result::Result<LearningProgress, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async {
        let storage = Storage::connect(path)
            .await
            .map_err(|error| error.to_string())?;
        storage
            .record_learning_attempt(lesson_id.as_str(), score_percent)
            .await
            .map_err(|error| error.to_string())
    })
}

fn poll_learning_loading(screen: &mut Screen, status_msg: &mut String) {
    if let Screen::LearningLoading { rx } = screen {
        match rx.try_recv() {
            Ok(Ok(progress)) => {
                *status_msg = if progress.is_empty() {
                    "No learning progress yet. Select a lesson to begin.".to_string()
                } else {
                    format!(
                        "Loaded progress for {} lesson(s). Enter opens a lesson; p shows progress.",
                        progress.len()
                    )
                };
                *screen = Screen::LearningHome {
                    progress,
                    selected: 0,
                };
            }
            Ok(Err(error)) => {
                *status_msg = format!("Learning Lab load failed: {error}");
                *screen = Screen::Results {
                    title: "Learning Lab Error".to_string(),
                    lines: vec![format!("Could not load learning progress: {error}")],
                    scroll: 0,
                };
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                *status_msg = "Learning Lab loader terminated unexpectedly.".to_string();
                *screen = Screen::Results {
                    title: "Learning Lab Error".to_string(),
                    lines: vec!["Learning Lab loader terminated unexpectedly.".to_string()],
                    scroll: 0,
                };
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }
}

fn poll_learning_saving(screen: &mut Screen, status_msg: &mut String) {
    if let Screen::LearningSaving {
        progress,
        selected,
        lines,
        tick,
        rx,
    } = screen
    {
        match rx.try_recv() {
            Ok(Ok(saved)) => {
                let mut progress = progress.clone();
                if let Some(existing) = progress
                    .iter_mut()
                    .find(|record| record.lesson_id == saved.lesson_id)
                {
                    *existing = saved.clone();
                } else {
                    progress.push(saved.clone());
                }
                let mut lines = lines.clone();
                lines.push(String::new());
                lines.push(format!(
                    "Progress saved: {} | {} | attempts: {} | best score: {}%",
                    saved.lesson_id,
                    saved.status.as_str(),
                    saved.attempt_count,
                    saved.best_score
                ));
                lines.push(format!("Completed: {}", saved.completed_at.is_some()));
                *status_msg =
                    "Quiz complete; progress saved. Esc/b returns to lessons.".to_string();
                *screen = Screen::LearningFeedback {
                    progress,
                    selected: *selected,
                    lines,
                    scroll: 0,
                };
            }
            Ok(Err(error)) => {
                let mut lines = lines.clone();
                lines.push(String::new());
                lines.push(format!("PROGRESS SAVE FAILED: {error}"));
                *status_msg = format!("Quiz graded but progress was not saved: {error}");
                *screen = Screen::LearningFeedback {
                    progress: progress.clone(),
                    selected: *selected,
                    lines,
                    scroll: 0,
                };
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                let mut lines = lines.clone();
                lines.push(String::new());
                lines.push("PROGRESS SAVE FAILED: worker terminated unexpectedly.".to_string());
                *status_msg = "Learning progress worker terminated unexpectedly.".to_string();
                *screen = Screen::LearningFeedback {
                    progress: progress.clone(),
                    selected: *selected,
                    lines,
                    scroll: 0,
                };
            }
            Err(mpsc::TryRecvError::Empty) => {
                *tick = (*tick + 1) % SPINNER_FRAMES.len();
            }
        }
    }
}

fn learning_quiz_lines(result: &QuizResult) -> Vec<String> {
    let mut lines = vec![format!(
        "Score: {}% ({}/{})",
        result.score_percent, result.correct_count, result.total_questions
    )];
    for (index, feedback) in result.feedback.iter().enumerate() {
        lines.push(format!(
            "{}. {}",
            index + 1,
            if feedback.correct {
                "Correct"
            } else {
                "Incorrect"
            }
        ));
        lines.push(format!("   Correct answer: {}", feedback.correct_choice));
        lines.push(format!("   Explanation: {}", feedback.explanation));
    }
    lines
}

fn history_detail_lines(record: &AssessmentRecord) -> Vec<String> {
    let mut lines = vec![
        format!("Assessment ID: {}", record.id),
        format!("Module: {}", record.module_id),
        format!("Status: {}", record.status),
        format!("Target: {}", record.target),
        format!("Created: {}", record.created_at.to_rfc3339()),
        String::new(),
    ];
    if let Some(report) = &record.report {
        match report.render(silber_report::ReportFormat::Markdown) {
            Ok(rendered) => lines.extend(rendered.lines().map(str::to_string)),
            Err(error) => lines.push(format!("Report rendering failed: {error}")),
        }
    } else {
        lines.push("Full report unavailable for this legacy metadata-only assessment.".into());
    }
    lines
}

fn move_history_selection(selected: usize, len: usize, delta: isize) -> usize {
    if len == 0 {
        return 0;
    }
    if delta < 0 {
        if selected == 0 {
            len - 1
        } else {
            selected - 1
        }
    } else if selected + 1 >= len {
        0
    } else {
        selected + 1
    }
}

fn lesson_index(lesson_id: LessonId) -> usize {
    learning_lab::catalog()
        .iter()
        .position(|lesson| lesson.id() == lesson_id)
        .expect("every stable lesson ID exists in the built-in catalog")
}

fn open_learning_lesson(progress: Vec<LearningProgress>, selected: usize) -> Screen {
    Screen::LearningDetails {
        progress,
        selected: selected.min(learning_lab::catalog().len() - 1),
        scroll: 0,
    }
}

fn start_learning_quiz(progress: Vec<LearningProgress>, selected: usize) -> Screen {
    let lesson = &learning_lab::catalog()[selected.min(learning_lab::catalog().len() - 1)];
    Screen::LearningQuiz {
        progress,
        lesson_id: lesson.id(),
        answers: Vec::new(),
        selected_choice: 0,
    }
}

fn add_learning_answer(
    lesson_id: LessonId,
    answers: &mut Vec<usize>,
    selected_choice: usize,
) -> silber_common::Result<bool> {
    let questions = learning_lab::lesson_by_id(lesson_id).questions();
    let question = questions.get(answers.len()).ok_or_else(|| {
        silber_common::SilberError::Validation("quiz already has all answers".to_string())
    })?;
    if selected_choice >= question.choices().len() {
        return Err(silber_common::SilberError::Validation(
            "quiz answer is outside the available choices".to_string(),
        ));
    }
    answers.push(selected_choice);
    Ok(answers.len() == questions.len())
}

fn learning_progress_lines(progress: &[LearningProgress]) -> Vec<String> {
    if progress.is_empty() {
        return vec![
            "No learning progress saved yet.".to_string(),
            "Select a lesson from the catalog and complete its quiz to begin.".to_string(),
            "b returns to the lesson catalog.".to_string(),
        ];
    }

    let mut lines = vec![format!("Saved progress for {} lesson(s):", progress.len())];
    for record in progress {
        lines.push(format!(
            "{} | {} | attempts: {} | best: {}% | last: {}",
            record.lesson_id,
            record.status.as_str(),
            record.attempt_count,
            record.best_score,
            record.last_attempt_at.format("%Y-%m-%d %H:%M UTC")
        ));
        if let Some(completed_at) = record.completed_at {
            lines.push(format!(
                "  completed: {}",
                completed_at.format("%Y-%m-%d %H:%M UTC")
            ));
        }
    }
    lines.push("b returns to the lesson catalog.".to_string());
    lines
}

fn render_history_list(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    records: &[AssessmentRecord],
    selected: usize,
) {
    if records.is_empty() {
        let empty = Paragraph::new(
            "No saved assessments yet.\nRun a System, Web, Network, or Information Gathering assessment first.",
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Assessment History")
                .border_style(Style::default().fg(terminal_color(Color::Red))),
        )
        .wrap(Wrap { trim: false });
        frame.render_widget(empty, area);
        return;
    }
    let items = records.iter().map(|record| {
        ListItem::new(format!(
            "{} | {} | {} | {}",
            record.id, record.module_id, record.status, record.target
        ))
    });
    let mut state = ListState::default();
    state.select(Some(selected.min(records.len() - 1)));
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Assessment History (Enter: details, Esc: menu)")
                .border_style(Style::default().fg(terminal_color(Color::Red))),
        )
        .highlight_style(
            Style::default()
                .bg(terminal_color(Color::Red))
                .fg(terminal_color(Color::White))
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_learning_home(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    progress: &[LearningProgress],
    selected: usize,
) {
    let completed = progress
        .iter()
        .filter(|record| record.status == LearningCompletionStatus::Completed)
        .count();
    let items = learning_lab::catalog().iter().map(|lesson| {
        let status = progress
            .iter()
            .find(|record| record.lesson_id == lesson.id())
            .map(|record| match record.status {
                LearningCompletionStatus::Completed => {
                    format!("Completed | best {}%", record.best_score)
                }
                LearningCompletionStatus::InProgress => {
                    format!("In progress | best {}%", record.best_score)
                }
            })
            .unwrap_or_else(|| "Not started".to_string());
        ListItem::new(format!(
            "{} | {} | {} — {status}",
            lesson.level().as_str(),
            lesson.id(),
            lesson.title()
        ))
    });
    let mut state = ListState::default();
    state.select(Some(
        selected.min(learning_lab::catalog().len().saturating_sub(1)),
    ));
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(
                    "Learning Lab — {completed}/{} completed (Enter: lesson, p: progress, Esc: menu)",
                    learning_lab::catalog().len()
                ))
                .border_style(Style::default().fg(terminal_color(Color::Red))),
        )
        .highlight_style(
            Style::default()
                .bg(terminal_color(Color::Red))
                .fg(terminal_color(Color::White))
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_learning_details(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    selected: usize,
    scroll: u16,
) {
    let lesson = &learning_lab::catalog()[selected.min(learning_lab::catalog().len() - 1)];
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                lesson.title(),
                Style::default()
                    .fg(terminal_color(Color::Red))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(" — {} ({})", lesson.id(), lesson.level().as_str())),
        ]),
        Line::from(""),
        Line::from(lesson.summary()),
        Line::from(""),
        Line::from(Span::styled(
            "Learning objectives",
            Style::default().add_modifier(Modifier::BOLD),
        )),
    ];
    lines.extend(
        lesson
            .objectives()
            .iter()
            .map(|objective| Line::from(format!("• {objective}"))),
    );
    lines.push(Line::from(""));
    lines.extend(lesson.content().lines().map(Line::from));
    lines.push(Line::from(""));
    lines.push(Line::from(format!(
        "{} quiz questions. Enter starts the quiz; b returns to the catalog.",
        lesson.questions().len()
    )));
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Learning Lesson")
                    .border_style(Style::default().fg(terminal_color(Color::Red))),
            ),
        area,
    );
}

fn render_learning_quiz(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    lesson_id: LessonId,
    question_index: usize,
    selected_choice: usize,
) {
    let lesson = learning_lab::lesson_by_id(lesson_id);
    let Some((prompt, choices)) = learning_quiz_view_data(lesson_id, question_index) else {
        frame.render_widget(
            Paragraph::new("No quiz question is available.").block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Learning Quiz"),
            ),
            area,
        );
        return;
    };
    let mut lines = vec![
        Line::from(format!(
            "{} — question {} of {}",
            lesson.title(),
            question_index + 1,
            lesson.questions().len()
        )),
        Line::from(""),
        Line::from(prompt),
        Line::from(""),
    ];
    lines.extend(choices.iter().enumerate().map(|(index, choice)| {
        let style = if index == selected_choice {
            Style::default()
                .fg(terminal_color(Color::White))
                .bg(terminal_color(Color::Red))
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(terminal_color(Color::White))
        };
        Line::from(Span::styled(format!("  {}. {choice}", index + 1), style))
    }));
    lines.push(Line::from(""));
    lines.push(Line::from(
        "Up/Down selects; Enter submits this answer. Answers are not saved.",
    ));
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .title("Learning Quiz")
                .border_style(Style::default().fg(terminal_color(Color::Red))),
        ),
        area,
    );
}

fn learning_quiz_view_data(
    lesson_id: LessonId,
    question_index: usize,
) -> Option<(String, Vec<String>)> {
    let lesson = learning_lab::lesson_by_id(lesson_id);
    let question = lesson.questions().get(question_index)?;
    Some((
        question.prompt().to_string(),
        question
            .choices()
            .iter()
            .map(|choice| (*choice).to_string())
            .collect(),
    ))
}

fn render_learning_progress(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    progress: &[LearningProgress],
    scroll: u16,
) {
    let lines: Vec<Line> = learning_progress_lines(progress)
        .into_iter()
        .map(Line::from)
        .collect();
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Learning Progress")
                    .border_style(Style::default().fg(terminal_color(Color::Red))),
            ),
        area,
    );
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
        Line::from(Span::styled(
            hint,
            Style::default().fg(terminal_color(Color::Gray)),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "HOST > ",
                Style::default()
                    .fg(terminal_color(Color::Red))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(input, Style::default().fg(terminal_color(Color::White))),
            Span::styled("_", Style::default().fg(terminal_color(Color::Red))),
        ]),
    ];
    let widget = Paragraph::new(text).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Network Security Target")
            .border_style(Style::default().fg(terminal_color(Color::Red))),
    );
    frame.render_widget(widget, area);
}

fn render_va_profile_select(frame: &mut ratatui::Frame<'_>, area: Rect, selected: usize) {
    let profiles = [
        "Web — HTTP(S), TLS, headers, cookies, and redirects",
        "Local System — read-only platform-supported checks",
        "Network — bounded DNS and ports 22, 80, 443",
    ];
    let lines = profiles
        .iter()
        .enumerate()
        .map(|(index, profile)| {
            let style = if index == selected {
                Style::default()
                    .fg(terminal_color(Color::White))
                    .bg(terminal_color(Color::Red))
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(terminal_color(Color::White))
            };
            Line::from(Span::styled(format!("  {}. {profile}", index + 1), style))
        })
        .collect::<Vec<_>>();
    frame.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Vulnerability Assessment Profile")
                    .border_style(Style::default().fg(terminal_color(Color::Red))),
            )
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_va_prompt(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    profile: AssessmentProfile,
    input: &str,
    mode: ExperienceMode,
) {
    let (label, hint) = match profile {
        AssessmentProfile::Web => (
            "WEB",
            match mode {
                ExperienceMode::Beginner => {
                    "Enter an authorized host or URL; checks are read-only and bounded."
                }
                ExperienceMode::Intermediate => {
                    "Enter an authorized host or HTTP(S) URL; origin root is inspected."
                }
                ExperienceMode::Advanced => {
                    "Target host/URL; at most two bounded probes and in-scope redirects."
                }
            },
        ),
        AssessmentProfile::Network => (
            "HOST",
            "Enter an authorized hostname or IP; only ports 22, 80, and 443 are checked.",
        ),
        AssessmentProfile::System => ("LOCAL", "System profile does not require a target."),
    };
    let text = vec![
        Line::from(Span::styled(
            hint,
            Style::default().fg(terminal_color(Color::Gray)),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                format!("{label} > "),
                Style::default()
                    .fg(terminal_color(Color::Red))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(input, Style::default().fg(terminal_color(Color::White))),
            Span::styled("_", Style::default().fg(terminal_color(Color::Red))),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(text).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .title("Vulnerability Assessment Target")
                .border_style(Style::default().fg(terminal_color(Color::Red))),
        ),
        area,
    );
}

fn render_header(frame: &mut ratatui::Frame<'_>, area: Rect, compact: bool) {
    if compact {
        let line = Line::from(vec![
            Span::styled(
                "SILBER ",
                Style::default()
                    .fg(terminal_color(Color::Red))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("SECURITY TOOLKIT v{VERSION}"),
                Style::default().fg(terminal_color(Color::White)),
            ),
        ]);
        frame.render_widget(Paragraph::new(line), area);
    } else {
        let banner = Paragraph::new(BANNER).style(
            Style::default()
                .fg(terminal_color(Color::Red))
                .add_modifier(Modifier::BOLD),
        );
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
        Span::styled("Ver: ", Style::default().fg(terminal_color(Color::Gray))),
        Span::styled(
            sys.version,
            Style::default().fg(terminal_color(Color::White)),
        ),
        Span::raw(" | "),
        Span::styled("OS: ", Style::default().fg(terminal_color(Color::Gray))),
        Span::styled(
            sys.platform.as_str(),
            Style::default().fg(terminal_color(Color::White)),
        ),
        Span::raw(" | "),
        Span::styled("Arch: ", Style::default().fg(terminal_color(Color::Gray))),
        Span::styled(sys.arch, Style::default().fg(terminal_color(Color::White))),
        Span::raw(" | "),
        Span::styled("Mode: ", Style::default().fg(terminal_color(Color::Gray))),
        Span::styled(
            mode.as_str(),
            Style::default()
                .fg(terminal_color(Color::Red))
                .add_modifier(Modifier::BOLD),
        ),
    ]);
    let info = Paragraph::new(info_line).block(
        Block::default()
            .borders(Borders::ALL)
            .title("System Status")
            .border_style(Style::default().fg(terminal_color(Color::Red))),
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
                Style::default().fg(terminal_color(Color::DarkGray))
            } else {
                Style::default().fg(terminal_color(Color::White))
            };
            ListItem::new(text).style(style)
        })
        .collect();
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Main Menu")
                .border_style(Style::default().fg(terminal_color(Color::Red))),
        )
        .highlight_style(
            Style::default()
                .bg(terminal_color(Color::Red))
                .fg(terminal_color(Color::White))
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, area, state);
}

fn render_settings(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    selected: usize,
    mode: ExperienceMode,
    sys: &SystemInfo,
) {
    let options = [
        format!("Experience mode: {} (Enter/m/Tab to cycle)", mode.as_str()),
        format!(
            "Application information: SILBER v{} on {} ({})",
            sys.version,
            sys.platform.as_str(),
            sys.arch
        ),
        "Return to the main menu".to_string(),
    ];
    let lines = options
        .iter()
        .enumerate()
        .map(|(index, option)| {
            let style = if index == selected {
                Style::default()
                    .fg(terminal_color(Color::White))
                    .bg(terminal_color(Color::Red))
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(terminal_color(Color::White))
            };
            Line::from(Span::styled(format!("  {option}"), style))
        })
        .collect::<Vec<_>>();
    frame.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Settings (Up/Down: select, Enter: activate, b: back)")
                    .border_style(Style::default().fg(terminal_color(Color::Red))),
            )
            .wrap(Wrap { trim: false }),
        area,
    );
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
        Line::from(Span::styled(
            hint,
            Style::default().fg(terminal_color(Color::Gray)),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "URL > ",
                Style::default()
                    .fg(terminal_color(Color::Red))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(input, Style::default().fg(terminal_color(Color::White))),
            Span::styled("_", Style::default().fg(terminal_color(Color::Red))),
        ]),
    ];
    let widget = Paragraph::new(text).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Web Security Target")
            .border_style(Style::default().fg(terminal_color(Color::Red))),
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
                Style::default()
                    .fg(terminal_color(Color::Red))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("Running {title}..."),
                Style::default().fg(terminal_color(Color::White)),
            ),
        ]),
        Line::from(Span::styled(
            "  Executing bounded read-only checks. Press Esc to return to menu.",
            Style::default().fg(terminal_color(Color::Gray)),
        )),
    ];
    let widget = Paragraph::new(text).block(
        Block::default()
            .borders(Borders::ALL)
            .title(title)
            .border_style(Style::default().fg(terminal_color(Color::Red))),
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
                Style::default()
                    .fg(terminal_color(Color::Red))
                    .add_modifier(Modifier::BOLD)
            } else if l.starts_with("[PASS]") {
                Style::default().fg(terminal_color(Color::White))
            } else if l.starts_with("[NOT_EVALUATED]") {
                Style::default().fg(terminal_color(Color::Gray))
            } else {
                Style::default().fg(terminal_color(Color::White))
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
                .border_style(Style::default().fg(terminal_color(Color::Red))),
        );
    frame.render_widget(widget, area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use silber_common::Severity;
    use silber_report::Finding;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("silber-tui-test-{}-{id}", std::process::id()));
            fs::create_dir_all(&path).expect("temporary TUI database directory");
            Self(path)
        }

        fn database(&self) -> std::path::PathBuf {
            self.0.join("history.sqlite")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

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
    fn settings_menu_opens_and_cycles_the_active_experience_mode() {
        let mut screen = Screen::Menu;
        let mut status = String::new();
        assert!(!handle_menu_selection(
            "08",
            ExperienceMode::Beginner,
            &mut screen,
            &mut status
        ));
        assert!(matches!(screen, Screen::Settings { selected: 0 }));

        let mut mode = ExperienceMode::Beginner;
        cycle_experience_mode(&mut mode, &mut status);
        assert_eq!(mode, ExperienceMode::Intermediate);
        assert!(status.contains("Intermediate"));
    }

    #[test]
    fn control_c_is_recognized_for_clean_terminal_shutdown() {
        assert!(is_control_c(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(!is_control_c(KeyCode::Char('c'), KeyModifiers::NONE));
    }

    #[test]
    fn no_color_fallback_uses_terminal_defaults() {
        assert_eq!(color_for_terminal(Color::Red, true), Color::Reset);
        assert_eq!(color_for_terminal(Color::Red, false), Color::Red);
    }

    #[test]
    fn module_badges_reflect_registry_readiness() {
        let registry = ModuleRegistry::with_defaults();
        assert_eq!(module_badge(&registry, "01"), "[READY]");
        assert_eq!(module_badge(&registry, "02"), "[READY]");
        assert_eq!(module_badge(&registry, "03"), "[READY]");
        assert_eq!(module_badge(&registry, "04"), "[READY]");
        assert_eq!(module_badge(&registry, "05"), "[READY]");
        assert_eq!(module_badge(&registry, "06"), "[READY]");
        assert_eq!(module_badge(&registry, "00"), "");
    }

    #[test]
    fn learning_menu_item_opens_the_background_loading_state() {
        let (tx, rx) = mpsc::channel();
        drop(tx);
        let mut screen = Screen::Menu;
        let mut status = String::new();
        assert!(!handle_menu_selection_with_learning_loader(
            "06",
            ExperienceMode::Beginner,
            &mut screen,
            &mut status,
            move || Screen::LearningLoading { rx },
        ));
        assert!(matches!(screen, Screen::LearningLoading { .. }));
        assert!(status.contains("offline Learning Lab"));
    }

    #[test]
    fn learning_lesson_selection_and_quiz_answer_transitions_are_validated() {
        let screen = open_learning_lesson(Vec::new(), 0);
        assert!(matches!(
            screen,
            Screen::LearningDetails {
                selected: 0,
                scroll: 0,
                ..
            }
        ));

        let screen = start_learning_quiz(Vec::new(), 0);
        let Screen::LearningQuiz {
            lesson_id,
            answers,
            selected_choice,
            ..
        } = screen
        else {
            panic!("lesson opens its quiz");
        };
        assert_eq!(lesson_id, LessonId::NetworkingBasics);
        assert!(answers.is_empty());
        assert_eq!(selected_choice, 0);

        let mut answers = Vec::new();
        assert!(!add_learning_answer(lesson_id, &mut answers, 0).expect("first choice accepted"));
        assert!(add_learning_answer(lesson_id, &mut answers, 99).is_err());
        assert!(add_learning_answer(lesson_id, &mut answers, 1).expect("final choice accepted"));
        let result = learning_lab::grade_quiz(lesson_id, &answers).expect("quiz grades");
        assert_eq!(result.score_percent, 100);
    }

    #[test]
    fn learning_progress_has_an_explicit_empty_state() {
        let lines = learning_progress_lines(&[]);
        assert!(lines[0].contains("No learning progress saved"));
        assert!(lines.iter().any(|line| line.contains("complete its quiz")));
    }

    #[test]
    fn learning_quiz_view_exposes_choices_but_not_answer_feedback() {
        let (prompt, choices) =
            learning_quiz_view_data(LessonId::NetworkingBasics, 0).expect("question exists");
        let rendered = format!("{prompt} {}", choices.join(" "));
        assert!(rendered.contains("What does an IP address"));
        assert!(!rendered.contains("Correct answer:"));
        assert!(!rendered.contains("Explanation:"));
        assert!(learning_quiz_view_data(LessonId::NetworkingBasics, usize::MAX).is_none());
    }

    #[test]
    fn learning_load_errors_transition_to_a_visible_error_screen() {
        let (tx, rx) = mpsc::channel();
        tx.send(Err("corrupt learning record".to_string()))
            .expect("error result queues");
        let mut screen = Screen::LearningLoading { rx };
        let mut status = String::new();
        poll_learning_loading(&mut screen, &mut status);
        assert!(matches!(
            screen,
            Screen::Results {
                title,
                lines,
                ..
            } if title == "Learning Lab Error"
                && lines[0].contains("corrupt learning record")
        ));
        assert!(status.contains("load failed"));
    }

    #[test]
    fn learning_storage_load_and_save_workers_run_off_the_ui_thread() {
        let temp = TempDir::new();
        let path = temp.database();
        let mut screen = start_learning_load_with_path(Ok(path.clone()));
        assert!(matches!(screen, Screen::LearningLoading { .. }));
        let mut status = String::new();
        for _ in 0..200 {
            poll_learning_loading(&mut screen, &mut status);
            if !matches!(screen, Screen::LearningLoading { .. }) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(matches!(
            screen,
            Screen::LearningHome { progress, .. } if progress.is_empty()
        ));
        assert!(status.contains("No learning progress"));

        let lines = vec!["Score: 100% (2/2)".to_string()];
        let mut screen = start_learning_save_with_path(
            Ok(path.clone()),
            Vec::new(),
            LessonId::NetworkingBasics,
            0,
            100,
            lines,
        );
        assert!(matches!(screen, Screen::LearningSaving { .. }));
        for _ in 0..200 {
            poll_learning_saving(&mut screen, &mut status);
            if !matches!(screen, Screen::LearningSaving { .. }) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(matches!(
            screen,
            Screen::LearningFeedback { lines, progress, .. }
                if lines.iter().any(|line| line.contains("Progress saved"))
                    && progress.len() == 1
        ));
        assert_eq!(
            load_learning_progress_from(&path).expect("saved progress reloads")[0].attempt_count,
            1
        );
    }

    #[test]
    fn information_gathering_menu_opens_target_prompt() {
        let mut screen = Screen::Menu;
        let mut status = String::new();
        assert!(!handle_menu_selection(
            "04",
            ExperienceMode::Beginner,
            &mut screen,
            &mut status
        ));
        assert!(matches!(
            screen,
            Screen::InformationGatheringPrompt { ref input } if input.is_empty()
        ));
        assert!(status.contains("domain name or IP address"));
    }

    #[test]
    fn vulnerability_assessment_menu_opens_profile_selection() {
        let mut screen = Screen::Menu;
        let mut status = String::new();
        assert!(!handle_menu_selection(
            "05",
            ExperienceMode::Beginner,
            &mut screen,
            &mut status
        ));
        assert!(matches!(screen, Screen::VaProfileSelect { selected: 0 }));
        assert_eq!(va_profile_at(0), AssessmentProfile::Web);
        assert_eq!(va_profile_at(1), AssessmentProfile::System);
        assert_eq!(va_profile_at(2), AssessmentProfile::Network);
        assert!(status.contains("Choose Web"));
    }

    #[test]
    fn network_assessment_profile_opens_target_prompt() {
        let mut screen = Screen::VaProfileSelect { selected: 2 };
        let mut status = String::new();
        open_va_profile(
            AssessmentProfile::Network,
            &mut screen,
            &mut status,
            ExperienceMode::Intermediate,
        );
        assert!(matches!(
            screen,
            Screen::VaPrompt {
                profile: AssessmentProfile::Network,
                ref input
            } if input == "127.0.0.1"
        ));
        assert!(status.contains("ports 22, 80, and 443"));
    }

    #[test]
    fn history_selection_wraps_and_handles_empty_lists() {
        assert_eq!(move_history_selection(0, 3, -1), 2);
        assert_eq!(move_history_selection(2, 3, 1), 0);
        assert_eq!(move_history_selection(0, 0, 1), 0);
    }

    #[test]
    fn history_loading_poll_transitions_to_empty_list_state() {
        let (tx, rx) = mpsc::channel();
        tx.send(Ok(Vec::new())).expect("history result queued");
        let mut screen = Screen::HistoryLoading { rx };
        let mut status = String::new();
        poll_history_loading(&mut screen, &mut status);
        assert!(matches!(
            screen,
            Screen::HistoryList {
                records,
                selected: 0
            } if records.is_empty()
        ));
        assert!(status.contains("No saved assessments"));
    }

    #[test]
    fn history_detail_labels_legacy_metadata_without_fabricating_findings() {
        let record = AssessmentRecord {
            id: "legacy-id".to_string(),
            module_id: "web_security".to_string(),
            target: "http://127.0.0.1/".to_string(),
            status: "recorded".to_string(),
            created_at: chrono::Utc::now(),
            report: None,
            result: None,
        };
        let lines = history_detail_lines(&record);
        assert!(lines.iter().any(|line| line.contains("legacy-id")));
        assert!(lines
            .iter()
            .any(|line| line.contains("unavailable for this legacy")));
    }

    #[test]
    fn tui_persistence_and_history_helpers_roundtrip_real_report_data() {
        let temp = TempDir::new();
        let report = AssessmentReport {
            assessment_id: None,
            module_id: None,
            status: None,
            assessment_name: "Local network check".to_string(),
            timestamp: chrono::Utc::now(),
            platform: "Windows".to_string(),
            authorized_scope: "127.0.0.1".to_string(),
            analysis_methods: vec!["bounded local check".to_string()],
            findings: vec![Finding {
                id: Some("NET-DNS-RESOLVE".to_string()),
                title: "Host resolution".to_string(),
                severity: Severity::Informational,
                outcome: Some("Passed".to_string()),
                confidence: None,
                classification: None,
                timestamp: None,
                affected_target: None,
                assessment_module: None,
                evidence: "127.0.0.1 resolved".to_string(),
                explanation: "Local fixture".to_string(),
                remediation: "None".to_string(),
            }],
            known_limitations: vec![],
        };
        let saved = persist_tui_assessment_at(
            &temp.database(),
            "network_security",
            "127.0.0.1",
            report,
            serde_json::json!({"resolved_ips": ["127.0.0.1"]}),
        )
        .expect("TUI persistence succeeds");
        let history = load_history_from(&temp.database()).expect("TUI history loads");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].id, saved.id);
        assert_eq!(history[0].module_id, "network_security");
        assert_eq!(
            history[0].report.as_ref().unwrap().findings[0]
                .id
                .as_deref(),
            Some("NET-DNS-RESOLVE")
        );
        assert_eq!(
            history[0].result.as_ref().unwrap()["resolved_ips"][0],
            "127.0.0.1"
        );
        assert!(history_detail_lines(&history[0])
            .iter()
            .any(|line| line.contains("NET-DNS-RESOLVE")));
    }

    #[test]
    fn information_gathering_report_persists_and_reopens_through_history() {
        let temp = TempDir::new();
        let source = silber_core::info_gathering::InfoReport {
            target: "127.0.0.1".to_string(),
            target_kind: silber_core::info_gathering::TargetKind::Ipv4,
            generated_at: chrono::Utc::now().to_rfc3339(),
            resolved_ips: vec!["127.0.0.1".to_string()],
            ip_classifications: vec![silber_core::info_gathering::IpClassification {
                ip: "127.0.0.1".to_string(),
                family: "IPv4".to_string(),
                kind: "loopback".to_string(),
            }],
            dns_records: vec![silber_core::info_gathering::DnsRecordResult {
                record_type: silber_core::info_gathering::DnsRecordType::A,
                status: silber_core::info_gathering::DnsLookupStatus::NotApplicable,
                records: vec![],
                error: None,
            }],
            findings: vec![silber_core::info_gathering::InfoFinding {
                id: "INFO-DNS-A".to_string(),
                title: "DNS A lookup".to_string(),
                description: "Not queried for an IP target.".to_string(),
                severity: Severity::Informational,
                evidence: "A lookup not applicable.".to_string(),
                outcome: "NotApplicable".to_string(),
                remediation: "No security conclusion is inferred.".to_string(),
            }],
        };
        let report =
            information_gathering_report(&source).expect("Information Gathering report converts");
        let saved = persist_tui_assessment_at(
            &temp.database(),
            "information_gathering",
            &source.target,
            report,
            serde_json::to_value(&source).expect("source serializes"),
        )
        .expect("TUI persists Information Gathering");
        let history = load_history_from(&temp.database()).expect("TUI history loads");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].id, saved.id);
        assert_eq!(history[0].module_id, "information_gathering");
        assert_eq!(
            history[0].result.as_ref().unwrap()["resolved_ips"][0],
            "127.0.0.1"
        );
        assert!(history_detail_lines(&history[0])
            .iter()
            .any(|line| line.contains("INFO-DNS-A")));
    }
}
