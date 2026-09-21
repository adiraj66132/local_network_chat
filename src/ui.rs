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
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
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
    // Toggle to reveal the chat code on demand (Ctrl-N). For security the code
    // is HIDDEN by default — even before a peer joins — and only shown when you
    // explicitly press Ctrl-N. This prevents shoulder-surfing / accidental leak.
    let mut show_code = false;
    // When set, only messages created at/after this timestamp are rendered;
    // older history is hidden (keeps the screen clean while you talk to
    // someone new, but still shows incoming/outgoing messages live).
    // Ctrl-H toggles this. None = show full history.
    let mut hide_before: Option<u64> = None;
    let me = state.id.device_id.clone();
    // Tracks the "category" of what we last drew so we can force a full clear
    // when it changes (toggle hide, or first new message appearing). Without
    // this, ratatui only diffs changed cells and stale glyphs from the previous
    // view linger for one frame — the visible "delay" on the first transition.
    let mut prev_sig: Option<(bool, bool)> = None;

    'outer: loop {
        let (msgs, pend, peers) = load(state);
        let code = if show_code {
            Some(crate::crypto::chat_code(&state.id))
        } else {
            None
        };
        // View signature: (hide active?, shown set empty?). Clear when it flips
        // so the next draw repaints from a blank slate (no leftover cells).
        let shown_empty = match hide_before {
            Some(t) => !msgs.iter().any(|m| m.created_at as u64 >= t),
            None => msgs.is_empty(),
        };
        let sig = (hide_before.is_some(), shown_empty);
        if prev_sig != Some(sig) {
            term.clear()?;
            prev_sig = Some(sig);
        }
        draw(term, &msgs, &pend, &peers, &input, &me, &status, code.as_deref(), &mut scroll, hide_before)?;

        // Drain ALL pending input events this frame (don't handle just one and
        // wait another 30ms for the rest — that defers keystrokes and makes
        // Enter feel like it needs a second press). poll(ZERO) so we only act
        // on what's already buffered, then fall through to the next draw.
        while event::poll(Duration::from_millis(0))? {
            match event::read()? {
                Event::Key(key) => {
                    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c')
                    {
                        break 'outer;
                    }
                    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('n')
                    {
                        // Ctrl-N: toggle showing the chat code on demand.
                        // `continue` so the keypress is consumed and never
                        // inserted into the input buffer.
                        show_code = !show_code;
                        if show_code {
                            status = "code revealed (Ctrl-N to hide)".into();
                        } else {
                            status = String::new();
                        }
                        continue;
                    }
                    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('h')
                    {
                        // Ctrl-H: toggle "hide old messages". When enabled, only
                        // messages from now onward are shown (history hidden but
                        // live messages still appear). `continue` consumes the key.
                        hide_before = match hide_before {
                            None => Some(now_secs().max(0) as u64),
                            Some(_) => None,
                        };
                        continue;
                    }
                    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('l')
                    {
                        // Ctrl-L: wipe the conversation history (destructive).
                        // Peer trust + identity are preserved; only the message
                        // log is cleared. `continue` consumes the key.
                        let cleared = {
                            let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
                            engine::clear_history(&db).is_ok()
                        };
                        hide_before = None;
                        status = if cleared {
                            "chat cleared".into()
                        } else {
                            "clear failed".into()
                        };
                        continue;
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
                        KeyCode::Home => {
                            // jump to top (oldest messages)
                            scroll = u16::MAX;
                        }
                        KeyCode::End => {
                            // jump to bottom (latest)
                            scroll = 0;
                        }
                        KeyCode::Right => {
                            // Resend the most recent message we authored.
                            if let Some(err) = repeat_last(state) {
                                status = err;
                            } else {
                                status = String::new();
                            }
                        }
                        KeyCode::Enter => {
                            if let Some(err) = handle_input(&me, state, &input) {
                                status = err;
                            } else {
                                status = String::new();
                            }
                            input.clear();
                        }
                        KeyCode::Esc => break 'outer,
                        _ => {}
                    }
                }
                Event::Resize(_, _) => {
                    // Terminal dimensions changed. ratatui re-queries the backend
                    // size on every draw, so layout recomputes automatically; we
                    // clear first to purge any glyphs left outside the new draw
                    // area after a shrink-then-grow, then the next loop iteration
                    // repaints at the current size.
                    term.clear()?;
                }
                _ => {}
            }
        }
        // Small yield so the loop doesn't busy-spin when no input is pending,
        // and so the UI thread yields to the runtime's background tasks.
        std::thread::sleep(Duration::from_millis(15));
    }
    Ok(())
}

pub(crate) fn handle_input(_me: &str, state: &AppState, line: &str) -> Option<String> {
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let msgs = match engine::replay(&db) {
        Ok(m) => m,
        Err(e) => return Some(format!("load failed: {e}")),
    };
    if line.starts_with(':') {
        let mut parts = line[1..].splitn(3, ' ');
        let cmd = match parts.next() {
            Some(c) if !c.is_empty() => c,
            _ => return Some("usage: :d n | :appr n | :rej n | :e n text".into()),
        };
        let idx: usize = match parts.next().and_then(|s| s.parse().ok()) {
            Some(n) => n,
            None => return Some("invalid message number".into()),
        };
        let target = match msgs.get(idx.wrapping_sub(1)) {
            Some(t) => t,
            None => return Some("invalid message number".into()),
        };
        let res = match cmd {
            "d" => engine::request_delete(&db, &state.id, &target.message_id),
            "appr" => engine::approve_delete(&db, &state.id, &target.message_id),
            "rej" => engine::reject_delete(&db, &state.id, &target.message_id),
            "e" => {
                let text = parts.next().unwrap_or("");
                if text.is_empty() {
                    return Some("usage: :e n new text".into());
                }
                engine::edit_message(&db, &state.id, &target.message_id, text)
            }
            _ => return Some(format!("unknown command: {cmd}")),
        };
        if let Err(e) = res {
            return Some(format!("command failed: {e}"));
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

/// Resend the most recent message authored by us. Returns an error string to
/// show in the status bar if there's nothing to repeat (e.g. empty history).
fn repeat_last(state: &AppState) -> Option<String> {
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let msgs = engine::replay(&db).ok()?;
    let last_own = msgs.iter().rev().find(|m| m.author_id == state.id.device_id && !m.deleted)?;
    match engine::send_message(&db, &state.id, &last_own.body) {
        Ok(_) => None,
        Err(e) => Some(format!("repeat failed: {e}")),
    }
}
/// Approximate wrapped line count for a string in a width-`w` area.
/// Good enough for monospace terminals; exotic wide glyphs are rare in chat.
fn wrapped_lines(s: &str, w: usize) -> usize {
    let w = w.max(1);
    let n = s.chars().count();
    n.div_ceil(w)
}

/// How many newest messages to skip to honor `scroll` lines.
/// `heights_newest_first` is per-message heights, newest first.
pub(crate) fn skip_newest(heights_newest_first: &[u16], scroll: u16) -> usize {
    let mut skip = scroll;
    let mut n = 0;
    for &h in heights_newest_first {
        if skip >= h {
            skip -= h;
            n += 1;
        } else {
            break;
        }
    }
    n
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
    hide_before: Option<u64>,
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
        // `*` marks unread: there are queued/outstanding messages AND we're not
        // scrolled to the newest (so the user may have missed them).
        let unread = pending_count > 0 && *scroll > 0;
        let title = match code {
            Some(c) => format!(" SHARE THIS CODE: {c}  (waiting for peer to join)"),
            None => format!(
                " terminal-chat{}  |  you:{}  |  peers:{}  |  queued:{}  |  Ctrl-C quit",
                if unread { " *" } else { "" },
                short(me),
                peer_count,
                pending_count
            ),
        };
        let header = Paragraph::new(title).style(Style::default().fg(Color::Cyan));
        f.render_widget(header, chunks[0]);

        // --- chat bubbles (scrollable) ---
        let area = chunks[1];
        // When hide_before is set, only show messages created at/after that
        // timestamp (old history hidden, but new messages still appear live).
        let shown: Vec<&MessageView> = match hide_before {
            Some(t) => msgs.iter().filter(|m| m.created_at as u64 >= t).collect(),
            None => msgs.iter().collect(),
        };
        if shown.is_empty() {
            // Nothing to show in this view yet (e.g. just toggled hide, or no
            // messages). Keep the border; show a hint instead of blank space.
            let hint = if hide_before.is_some() {
                "  [old messages hidden — new messages will appear here]"
            } else {
                "  [no messages yet]"
            };
            let hint_p = Paragraph::new(hint).style(Style::default().fg(Color::DarkGray));
            let chat_block = Block::default().borders(Borders::ALL).title("chat");
            f.render_widget(chat_block, area);
            f.render_widget(hint_p, area);
        } else {
        let width = area.width.saturating_sub(4) as usize; // padding inside borders
        let mut heights: Vec<u16> = Vec::with_capacity(shown.len());
        let mut total: u16 = 0;
        for m in &shown {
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
        // render from the bottom up, honoring scroll offset:
        // skip `scroll` lines worth of newest messages.
        let heights_newest_first: Vec<u16> = heights.iter().rev().cloned().collect();
        let skip_n = skip_newest(&heights_newest_first, *scroll);
        let mut y = area.y + area.height;
        for (rev_idx, m) in shown.iter().rev().enumerate() {
            if rev_idx < skip_n {
                continue;
            }
            let h = heights[shown.len() - 1 - rev_idx];
            if y <= area.y {
                break; // scrolled above the visible region
            }
            let rect = Rect {
                x: area.x,
                y: y.saturating_sub(h),
                width: width as u16,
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
        }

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
        let help = "Ctrl-C quit  •  ↑/↓ scroll  •  Home/End jump  •  → repeat  •  Ctrl-N code  •  Ctrl-H hide old  •  Ctrl-L clear  •  :d n / :appr n / :rej n  •  :e n text";
        let help_bar = Paragraph::new(help)
            .style(Style::default().fg(Color::DarkGray))
            .alignment(Alignment::Center);
        f.render_widget(help_bar, chunks[4]);
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{skip_newest, ymd_from_epoch};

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

    #[test]
    fn scroll_skip_honors_offset() {
        // newest-first heights [2,1,3]: scroll 0 skips none, 2 skips 1 msg, 3 skips 2
        assert_eq!(skip_newest(&[2, 1, 3], 0), 0);
        assert_eq!(skip_newest(&[2, 1, 3], 1), 0); // partial -> still show
        assert_eq!(skip_newest(&[2, 1, 3], 2), 1);
        assert_eq!(skip_newest(&[2, 1, 3], 3), 2);
    }
}

