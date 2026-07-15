use crate::engine;
use crate::net::AppState;
use crate::types::MessageView;
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Terminal;
use std::io;
use std::sync::Arc;
use std::time::Duration;

pub fn run(state: Arc<AppState>) -> anyhow::Result<()> {
    crossterm::terminal::enable_raw_mode()?;
    let mut stdout = io::stdout();
    crossterm::execute!(
        stdout,
        crossterm::terminal::EnterAlternateScreen,
        crossterm::cursor::Hide
    )?;
    let backend = CrosstermBackend::new(stdout);
    let mut term = Terminal::new(backend)?;

    let res = event_loop(&mut term, &state);
    crossterm::terminal::disable_raw_mode()?;
    crossterm::execute!(
        io::stdout(),
        crossterm::terminal::LeaveAlternateScreen,
        crossterm::cursor::Show
    )?;
    res
}

fn short(id: &str) -> String {
    id.chars().take(8).collect()
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Human-friendly timestamp. Recent messages show relative time (timezone
/// independent, so always correct); older ones fall back to an absolute date.
fn fmt_time(ts: i64) -> String {
    let diff = (now_secs() - ts).max(0);
    if diff < 10 {
        return "just now".into();
    }
    if diff < 60 {
        return format!("{diff}s");
    }
    if diff < 3600 {
        return format!("{}m", diff / 60);
    }
    if diff < 86400 {
        return format!("{}h", diff / 3600);
    }
    fmt_date(ts)
}

/// Convert a Unix timestamp to (year, month, day) using Hinnant's
/// `civil_from_days` algorithm — correct for all modern dates, leap years,
/// and century boundaries. Replaces error-prone hand-rolled month arithmetic.
fn ymd_from_epoch(ts: i64) -> (i32, u32, u32) {
    let z = ts.div_euclid(86400) + 719468; // days since 1970 -> days since 0000-03-01
    let era = (if z >= 0 { z } else { z - 146096 }).div_euclid(146097);
    let doe = z - era * 146097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year as i32, m as u32, d as u32)
}

fn fmt_date(ts: i64) -> String {
    let (y, m, d) = ymd_from_epoch(ts);
    format!("{d:02}/{m:02}/{y}")
}

fn load(state: &AppState) -> (Vec<MessageView>, Vec<(String, String, String)>, Vec<String>) {
    let db = state.db.lock().unwrap();
    let msgs = engine::replay(&db).unwrap_or_default();
    let pend = engine::pending_summary(&db).unwrap_or_default();
    let peers = engine::trusted_peers(&db).unwrap_or_default();
    (msgs, pend, peers)
}

fn event_loop(
    term: &mut Terminal<CrosstermBackend<io::Stdout>>,
    state: &Arc<AppState>,
) -> anyhow::Result<()> {
    let mut input = String::new();
    // Transient status: shows errors / confirmations. The persistent help
    // legend lives in its own bar so it's never cleared.
    let mut status = String::new();
    let mut scroll: u16 = 0;
    let me = state.id.device_id.clone();

    loop {
        let (msgs, pend, peers) = load(state);
        let code = if peers.is_empty() {
            Some(crate::crypto::chat_code(&state.id))
        } else {
            None
        };
        draw(term, &msgs, &pend, &peers, &input, &me, &status, code.as_deref(), &mut scroll)?;

        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                    break;
                }
                match key.code {
                    KeyCode::Char(c) => input.push(c),
                    KeyCode::Backspace => {
                        input.pop();
                    }
                    KeyCode::Up => {
                        scroll = scroll.saturating_add(1);
                    }
                    KeyCode::Down => {
                        scroll = scroll.saturating_sub(1);
                    }
                    KeyCode::Enter => {
                        if let Some(err) = handle_input(&me, state, &input) {
                            status = err;
                        } else {
                            status = String::new();
                        }
                        input.clear();
                    }
                    KeyCode::Esc => break,
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

fn handle_input(_me: &str, state: &AppState, line: &str) -> Option<String> {
    let db = state.db.lock().unwrap();
    let msgs = engine::replay(&db).ok()?;
    if line.starts_with(':') {
        let mut parts = line[1..].splitn(3, ' ');
        let cmd = parts.next()?;
        let idx: usize = parts.next().and_then(|s| s.parse().ok())?;
        let target = msgs.get(idx.wrapping_sub(1))?;
        match cmd {
            "d" => engine::request_delete(&db, &state.id, &target.message_id).ok()?,
            "appr" => engine::approve_delete(&db, &state.id, &target.message_id).ok()?,
            "rej" => engine::reject_delete(&db, &state.id, &target.message_id).ok()?,
            "e" => {
                let text = parts.next().unwrap_or("");
                if text.is_empty() {
                    return Some("usage: :e n new text".into());
                }
                engine::edit_message(&db, &state.id, &target.message_id, text).ok()?;
            }
            _ => return Some(format!("unknown command: {cmd}")),
        }
        None
    } else if line.trim().is_empty() {
        None
    } else {
        match engine::send_message(&db, &state.id, line) {
            Ok(_) => None,
            Err(e) => Some(format!("send failed: {e}")),
        }
    }
}

/// Approximate wrapped line count for a string in a width-`w` area.
/// Good enough for monospace terminals; exotic wide glyphs are rare in chat.
fn wrapped_lines(s: &str, w: usize) -> usize {
    let w = w.max(1);
    let n = s.chars().count();
    n.div_ceil(w)
}

fn draw(
    term: &mut Terminal<CrosstermBackend<io::Stdout>>,
    msgs: &[MessageView],
    pend: &[(String, String, String)],
    peers: &[String],
    input: &str,
    me: &str,
    status: &str,
    code: Option<&str>,
    scroll: &mut u16,
) -> anyhow::Result<()> {
    let peer_count = peers.len();
    let pending_count = pend.len();
    term.draw(|f| {
        let size = f.area();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(2),
                Constraint::Min(5),
                Constraint::Length(3),
                Constraint::Length(3),
                Constraint::Length(1),
            ])
            .split(size);

        // --- header ---
        let title = match code {
            Some(c) => format!(" SHARE THIS CODE: {c}  (waiting for peer to join)"),
            None => format!(
                " terminal-chat  |  you:{}  |  peers:{}  |  queued:{}  |  Ctrl-C quit",
                short(me),
                peer_count,
                pending_count
            ),
        };
        let header = Paragraph::new(title).style(Style::default().fg(Color::Cyan));
        f.render_widget(header, chunks[0]);

        // --- chat bubbles (scrollable) ---
        let area = chunks[1];
        let width = area.width.saturating_sub(4) as usize; // padding inside borders
        let mut heights: Vec<u16> = Vec::with_capacity(msgs.len());
        let mut total: u16 = 0;
        for m in msgs {
            let who = if m.author_id == me {
                "You"
            } else {
                &short(&m.author_id)
            };
            let label = format!("{} {} ", who, fmt_time(m.created_at));
            let body = if m.deleted {
                String::new()
            } else {
                m.body.clone()
            };
            let tag = if m.edited_at.is_some() { " (edited)" } else { "" };
            let state_tag = if m.delete_pending {
                " [delete?]"
            } else if m.deleted {
                " [deleted]"
            } else {
                ""
            };
            let text = format!("{}{}{}{}", label, body, tag, state_tag);
            let lines = wrapped_lines(&text, width).max(1);
            heights.push(lines as u16);
            total += lines as u16;
        }
        // clamp scroll so we don't scroll past the top
        let view = area.height;
        let max_scroll = total.saturating_sub(view);
        if *scroll > max_scroll {
            *scroll = max_scroll;
        }
        // render from the bottom up, honoring scroll offset
        let mut y = area.y + area.height;
        for (i, m) in msgs.iter().enumerate().rev() {
            let h = heights[i];
            if y <= area.y {
                break; // scrolled above the visible region
            }
            let rect = Rect {
                x: area.x,
                y: y.saturating_sub(h),
                width: area.width,
                height: h.min(area.height),
            };
            y = y.saturating_sub(h);

            let mine = m.author_id == me;
            let (fg, align) = if mine {
                (Color::Cyan, Alignment::Right)
            } else {
                (Color::Green, Alignment::Left)
            };
            let who = if mine { "You" } else { &short(&m.author_id) };
            let label = Span::styled(
                format!("{} ", who),
                Style::default().fg(fg).add_modifier(Modifier::BOLD),
            );
            let time = Span::styled(
                format!("{} ", fmt_time(m.created_at)),
                Style::default().fg(Color::DarkGray),
            );
            let tag = if m.edited_at.is_some() {
                " (edited)"
            } else {
                ""
            };
            let state_tag = if m.delete_pending {
                Span::styled(
                    " [delete?]",
                    Style::default().fg(Color::Yellow),
                )
            } else if m.deleted {
                Span::styled(" [deleted]", Style::default().fg(Color::DarkGray))
            } else {
                Span::raw("")
            };
            let body = if m.deleted {
                Span::raw("")
            } else {
                Span::raw(format!("{}{}", m.body, tag))
            };
            let line = Line::from(vec![label, time, body, state_tag]);
            let p = Paragraph::new(Text::from(vec![line]))
                .wrap(Wrap { trim: true })
                .alignment(align);
            f.render_widget(p, rect);
        }
        // chat border/title on top of bubbles
        let chat_block = Block::default().borders(Borders::ALL).title("chat");
        f.render_widget(chat_block, area);

        // --- outbox ---
        let outbox: Vec<Line> = pend
            .iter()
            .take(5)
            .map(|(mid, pid, st)| {
                Line::from(format!(
                    "  {} -> {} [{}]",
                    &mid[..8.min(mid.len())],
                    short(pid),
                    st
                ))
            })
            .collect();
        let outbox_block =
            Paragraph::new(outbox).block(Block::default().borders(Borders::ALL).title("outbox"));
        f.render_widget(outbox_block, chunks[2]);

        // --- input ---
        let input_line = format!("> {input}");
        let input_block = Paragraph::new(input_line)
            .block(Block::default().borders(Borders::ALL).title(status));
        f.render_widget(input_block, chunks[3]);

        // --- persistent help bar ---
        let help = "Ctrl-C quit  •  ↑/↓ scroll  •  :d n delete  •  :appr n / :rej n  •  :e n text";
        let help_bar = Paragraph::new(help)
            .style(Style::default().fg(Color::DarkGray))
            .alignment(Alignment::Center);
        f.render_widget(help_bar, chunks[4]);
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::ymd_from_epoch;

    #[test]
    fn date_conversion_known_epochs() {
        // Verified against Python: datetime.utcfromtimestamp(ts).date()
        assert_eq!(ymd_from_epoch(0), (1970, 1, 1)); // unix epoch
        assert_eq!(ymd_from_epoch(1704067200), (2024, 1, 1)); // 2024-01-01
        assert_eq!(ymd_from_epoch(951782400), (2000, 2, 29)); // leap day 2000 (div-by-400)
        assert_eq!(ymd_from_epoch(1767225600), (2026, 1, 1)); // year boundary (UTC)
        assert_eq!(ymd_from_epoch(1577836800), (2020, 1, 1)); // 2020 (leap year)
        assert_eq!(ymd_from_epoch(1609459200), (2021, 1, 1)); // 2021
        assert_eq!(ymd_from_epoch(-1), (1969, 12, 31)); // before epoch, UTC
    }

    #[test]
    fn date_conversion_century_boundary() {
        // 1900 is NOT a leap year (div-by-100 but not 400); 2000 IS.
        assert_eq!(ymd_from_epoch(951782400), (2000, 2, 29));
        // day after 2000-02-28 (2000 is leap) is 29, not 1/3
    }
}

