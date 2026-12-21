//! What a run prints, when nobody reads it or it has nowhere to go.
//!
//! The standard `println!` and `eprintln!` panic when the write fails,
//! and a panic is not how a run may end because of its messages. Two
//! ways it did:
//!
//! * The reader left — `zvolrescue dump … 2>&1 | head`, or `less` quit
//!   part way down. A hook turned that panic into exit 0, wherever the
//!   run was: a progress line written into the closed pipe ended an
//!   extraction in the middle, 24 KiB of a 32 MiB image on the disk,
//!   with exit 0, no resume state and nothing in the evidence log; and
//!   a `verify` whose files had been changed ended 0 the same way.
//! * The disk under a redirected stream filled up — the one the image
//!   was going to, most likely. That was a panic, exit 101, at the first
//!   progress line: no state to resume from and no record.
//!
//! Every line goes through here instead. A run whose messages cannot be
//! written goes on with its work, writes its record and its state, and
//! ends with the status it earned. What is lost of standard output for
//! any reason but its reader leaving is said on standard error, and a
//! run that would have ended 0 ends with [`exit::USAGE`]: its result was
//! asked for there, and is not all there.
//!
//! [`exit::USAGE`]: crate::exit::USAGE

use std::borrow::Cow;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};

/// Standard output took a write no more: nothing further is given to it.
static CLOSED: AtomicBool = AtomicBool::new(false);
/// And not because its reader left.
static LOST: AtomicBool = AtomicBool::new(false);

/// Give `bytes` to standard output, and see that they went.
fn give(bytes: &[u8]) {
    if CLOSED.load(Ordering::Relaxed) {
        return;
    }
    let mut out = io::stdout().lock();
    if let Err(e) = out.write_all(bytes).and_then(|()| out.flush()) {
        drop(out);
        note(&e);
    }
}

/// Standard output refused a write.
fn note(e: &io::Error) {
    if CLOSED.swap(true, Ordering::Relaxed) || crate::is_broken_pipe(e) {
        return;
    }
    LOST.store(true, Ordering::Relaxed);
    crate::say!("standard output: {e}; what this run prints there is not all there");
}

/// One line of standard output: `text` and a newline. What is in it is
/// the caller's to have shown as text ([`outln!`](crate::outln)), or is
/// JSON, which escapes for itself.
pub fn out(text: &str) {
    let mut line = String::with_capacity(text.len() + 1);
    line.push_str(text);
    line.push('\n');
    give(line.as_bytes());
}

/// A JSON document on standard output, ended by one newline.
pub fn json(text: &str) {
    out(&seen(text.strip_suffix('\n').unwrap_or(text)));
}

/// `json` with every character of it that is not seen as itself as its
/// escape. The serialiser escapes what JSON says it must, which is the
/// control characters below the space: a name with a C1 control in it —
/// `U+009B` starts an escape sequence as `ESC [` does — or an override
/// of the reading direction reached the terminal as one, as it no longer
/// does in the text ([`text::shown`](crate::text::shown)). A reader of
/// the document reads the same strings either way: such a character is
/// nowhere in it but in one.
fn seen(json: &str) -> Cow<'_, str> {
    let hidden = |c: char| (c.is_control() && c != '\n') || (crate::text::unseen(c) && c != '\n');
    if !json.contains(hidden) {
        return Cow::Borrowed(json);
    }
    let mut out = String::with_capacity(json.len() + 16);
    for c in json.chars() {
        if hidden(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// `text` on standard error as it is, with no newline added: a line of
/// [`errln!`](crate::errln), a count that is written over, a question.
///
/// A message that cannot be written is lost: there is nowhere left to
/// say so, and no run stops for it.
pub fn err(text: &str) {
    let mut to = io::stderr().lock();
    let _ = to.write_all(text.as_bytes()).and_then(|()| to.flush());
}

/// Standard output as a writer that never fails, for a report written
/// piece by piece: what becomes of the writes is this module's account.
pub struct Out;

impl Write for Out {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        give(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The status a run ends with, given the one it earned: a whole run
/// whose standard output could not take what was printed there is not 0.
/// A reader that left has what it wanted, and changes nothing.
pub fn status(code: u8) -> u8 {
    if code == 0 && LOST.load(Ordering::Relaxed) {
        crate::exit::USAGE
    } else {
        code
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is not seen is escaped, and the document says what it said:
    /// a character past the first plane as the pair it is in JSON.
    #[test]
    fn json_shows_what_is_not_seen_and_says_the_same() {
        let said = serde_json::json!({
            "plain": "caf\u{e9} \u{1f600} \\u{1b}",
            "hidden": "a\u{7f}b\u{9b}2J\u{202e}c\u{e0041}d\u{2028}e\u{1b}f",
        });
        for text in [
            serde_json::to_string(&said).unwrap(),
            serde_json::to_string_pretty(&said).unwrap(),
        ] {
            let shown = seen(&text);
            assert!(
                !shown
                    .chars()
                    .any(|c| c != '\n' && (c.is_control() || crate::text::unseen(c))),
                "{shown:?}"
            );
            assert!(shown.contains("caf\u{e9} \u{1f600}"), "{shown:?}");
            assert!(
                shown.contains("a\\u007fb\\u009b2J\\u202ec\\udb40\\udc41d"),
                "{shown}"
            );
            let back: serde_json::Value = serde_json::from_str(&shown).unwrap();
            assert_eq!(back, said);
        }
        assert!(matches!(seen("{\n  \"a\": 1\n}"), Cow::Borrowed(_)));
    }
}
