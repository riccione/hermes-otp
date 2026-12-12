//! Interactive terminal rendering: live redraw and the full-screen pager.

use crate::error::AppError;
use crate::output;
use crate::render::{Row, failed_aliases, print_table};
use console::{Key, Term};
use std::io;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub(crate) struct Table<'a, 'b> {
    rows: &'a [Row<'b>],
    is_single_alias: bool,
}

/// Whether the inline view can redraw without scrolling the table off screen.
fn table_fits(height: u16, content_lines: usize) -> bool {
    content_lines + 2 <= height as usize
}

/// Rows visible in the pager (header, separator and footer take four lines).
fn page_size(height: u16) -> usize {
    height.saturating_sub(4).max(1) as usize
}

fn clamp_offset(offset: usize, len: usize, page: usize) -> usize {
    offset.min(len.saturating_sub(page))
}

/// Spawns a thread that reads exactly one key and forwards it.
///
/// Reading one key per thread makes the handle joinable: once the key has been
/// sent the thread returns, so `join` cannot block. A looping reader would sit
/// in `read_key` after delivering a key, making `join` wait for another one.
fn spawn_key_reader<F>(read: F) -> (JoinHandle<()>, Receiver<Key>)
where
    F: FnOnce() -> io::Result<Key> + Send + 'static,
{
    let (tx, rx) = mpsc::channel();

    let handle = thread::spawn(move || {
        if let Ok(key) = read()
            && key != Key::Unknown
        {
            let _ = tx.send(key);
        }
    });

    (handle, rx)
}

impl<'a, 'b> Table<'a, 'b> {
    pub fn new(rows: &'a [Row<'b>], is_single_alias: bool) -> Self {
        Table {
            rows,
            is_single_alias,
        }
    }

    pub fn render(&self) -> Result<Vec<&'b str>, AppError> {
        let output = Term::stdout();
        let err = Term::stderr();

        let single = self.is_single_alias && self.rows.len() == 1;
        let content_lines = if single { 2 } else { self.rows.len() + 2 };
        let (height, _width) = output.size();

        let _ = output.hide_cursor();

        if !output.is_term() {
            let otps: Vec<Result<String, &str>> = self.rows.iter().map(Row::otp).collect();
            let failed = failed_aliases(self.rows, &otps);
            if let Err(error) = print_table(self.rows, &otps, self.is_single_alias, false) {
                if error.is_broken_pipe() {
                    return Ok(failed);
                }
                return Err(error);
            }
            output::status_line(format_args!("Press any key to exit"));
            return Ok(failed);
        }

        if !single && !table_fits(height, content_lines) {
            return self.render_pager(&output);
        }

        // HOTP codes are consumed by the `hotp` command, so the live view must
        // not redraw them once per second. Print a static snapshot and wait.
        if self.rows.iter().all(Row::is_hotp) {
            let otps: Vec<Result<String, &str>> = self.rows.iter().map(Row::otp).collect();
            let failed = failed_aliases(self.rows, &otps);
            if let Err(error) = print_table(self.rows, &otps, self.is_single_alias, false) {
                if error.is_broken_pipe() {
                    return Ok(failed);
                }
                return Err(error);
            }
            output::status_line(format_args!("Press any key to exit"));

            let (reader, rx) = spawn_key_reader({
                let term = output.clone();
                move || term.read_key()
            });
            let _ = rx.recv();
            drop(rx);
            let _ = reader.join();

            return Ok(failed);
        }

        let (reader, rx) = spawn_key_reader({
            let term = output.clone();
            move || term.read_key()
        });

        let mut otps: Vec<Result<String, &str>> = self.rows.iter().map(Row::otp).collect();
        let mut failed = failed_aliases(self.rows, &otps);
        if let Err(error) = print_table(self.rows, &otps, self.is_single_alias, false) {
            if error.is_broken_pipe() {
                return Ok(failed);
            }
            return Err(error);
        }
        output::status_line(format_args!("Press any key to exit"));
        let _ = err.move_cursor_up(1);

        loop {
            // Redraw once per second. Records may use different periods, so
            // there is no single rollover to wait for; a steady 1s refresh is
            // both cheap and correct for any mix of 30s and 60s records.
            match rx.recv_timeout(Duration::from_secs(1)) {
                // A key was pressed! Exit immediately.
                Ok(_) => break,

                // The background thread died/disconnected (e.g., non-interactive terminal).
                // Exit silently instead of looping forever.
                Err(RecvTimeoutError::Disconnected) => break,

                // Just a normal timeout. Redraw.
                Err(RecvTimeoutError::Timeout) => {}
            }

            otps = self.rows.iter().map(Row::otp).collect();
            failed = failed_aliases(self.rows, &otps);

            if single {
                let _ = output.move_cursor_up(1);
                let _ = err.move_cursor_up(1);
            } else {
                let _ = output.move_cursor_up(self.rows.len() + 2);
            }

            match print_table(self.rows, &otps, self.is_single_alias, false) {
                Ok(()) => {}
                Err(error) if error.is_broken_pipe() => break,
                Err(error) => return Err(error),
            }
        }

        // The reader delivered its one key (or disconnected), so it has
        // already returned; joining here just releases the thread.
        drop(rx);
        let _ = reader.join();

        Ok(failed)
    }

    /// Full-screen pager for tables taller than the terminal. Keeps refreshing
    /// the visible window every second while the user scrolls.
    fn render_pager(&self, output: &Term) -> Result<Vec<&'b str>, AppError> {
        let (mut reader, mut rx) = spawn_key_reader({
            let term = output.clone();
            move || term.read_key()
        });

        let mut offset = 0;

        let failed = loop {
            let (height, _width) = output.size();
            let page = page_size(height);
            let len = self.rows.len();
            offset = clamp_offset(offset, len, page);
            let end = (offset + page).min(len);

            let otps: Vec<Result<String, &str>> = self.rows.iter().map(Row::otp).collect();
            let failed = failed_aliases(self.rows, &otps);

            let _ = output.clear_screen();
            let _ = output.move_cursor_to(0, 0);
            if let Err(error) =
                print_table(&self.rows[offset..end], &otps[offset..end], false, false)
            {
                if error.is_broken_pipe() {
                    break failed;
                }
                return Err(error);
            }
            let _ = output.clear_line();
            match output::stdout_line(format_args!(
                "{}-{} of {}  Up/Down scroll  PgUp/PgDn  q quit",
                offset + 1,
                end,
                len
            )) {
                Ok(()) => {}
                Err(error) if error.is_broken_pipe() => break failed,
                Err(error) => return Err(error),
            }

            // Bind the event first so the borrow of `rx` ends before the arms
            // drop or replace it.
            let event = rx.recv_timeout(Duration::from_secs(1));
            match event {
                Ok(key) => {
                    let quit = match key {
                        Key::ArrowUp => {
                            offset = offset.saturating_sub(1);
                            false
                        }
                        Key::ArrowDown => {
                            offset = (offset + 1).min(len.saturating_sub(page));
                            false
                        }
                        Key::PageUp => {
                            offset = offset.saturating_sub(page);
                            false
                        }
                        Key::PageDown => {
                            offset = (offset + page).min(len.saturating_sub(page));
                            false
                        }
                        Key::Home => {
                            offset = 0;
                            false
                        }
                        Key::End => {
                            offset = len.saturating_sub(page);
                            false
                        }
                        Key::Escape | Key::CtrlC | Key::Char('q') => true,
                        _ => false,
                    };

                    // This reader delivered its one key, so it has already
                    // returned; join it before reading the next key.
                    drop(rx);
                    let _ = reader.join();
                    if quit {
                        break failed;
                    }

                    (reader, rx) = spawn_key_reader({
                        let term = output.clone();
                        move || term.read_key()
                    });
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    drop(rx);
                    let _ = reader.join();
                    break failed;
                }
            }
        };

        let _ = output.show_cursor();
        Ok(failed)
    }
}

impl Drop for Table<'_, '_> {
    fn drop(&mut self) {
        // Best-effort cleanup: must never panic, especially during unwinding.
        let term = Term::stdout();
        let _ = term.show_cursor();
        let _ = term.move_cursor_down(usize::MAX);
        let _ = term.clear_last_lines(1);
    }
}

#[cfg(test)]
mod tests {
    use super::{clamp_offset, page_size, spawn_key_reader, table_fits};
    use console::Key;
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Duration;

    #[test]
    fn table_fit_boundary() {
        assert!(table_fits(10, 8));
        assert!(!table_fits(10, 9));
        assert!(table_fits(4, 2));
        assert!(!table_fits(4, 3));
    }

    #[test]
    fn pager_window_boundaries() {
        assert_eq!(page_size(10), 6);
        assert_eq!(page_size(4), 1);
        assert_eq!(page_size(1), 1);

        assert_eq!(clamp_offset(0, 50, 20), 0);
        assert_eq!(clamp_offset(30, 50, 20), 30);
        assert_eq!(clamp_offset(40, 50, 20), 30);
        assert_eq!(clamp_offset(10, 5, 20), 0);
    }

    #[test]
    fn key_reader_delivers_one_key_and_returns() {
        let (reader, rx) = spawn_key_reader(|| Ok(Key::Char('x')));

        assert_eq!(
            rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            Key::Char('x')
        );
        reader.join().unwrap();
    }

    #[test]
    fn key_reader_disconnects_without_delivering_a_key() {
        let (reader, rx) = spawn_key_reader(|| Ok(Key::Unknown));

        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(1)),
            Err(RecvTimeoutError::Disconnected)
        ));
        reader.join().unwrap();
    }
}
