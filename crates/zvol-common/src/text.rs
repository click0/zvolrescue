//! Text from a pool or a log, shown on a terminal as text.

use std::borrow::Cow;
use std::fmt::Write;

/// A name from a pool or a log, shown: every control character, and
/// every character that is not seen as itself, as its code — `\u{1b}`
/// — instead of being one, and a backslash that would read as the start
/// of such a code as its own, `\u{5c}`.
///
/// A name is whatever the pool says, and the pool may be forged: a file
/// name with a newline in it printed a line of its own in a listing,
/// and one with an escape sequence moved the cursor back over the FAIL
/// a `verify` had just printed.
///
/// What is shown reads back to one name. Without the backslash's code a
/// name of the six characters `\u{1b}` and a name that is the one
/// character ESC were shown alike, and a listing had two files it did
/// not tell apart. So a name is shown once: what this returns is not a
/// name to show again. A line that holds it goes through [`line`], as
/// [`outln!`](crate::outln) and [`errln!`](crate::errln) send every
/// line, and comes out as it went in.
pub fn shown(s: &str) -> Cow<'_, str> {
    if !s.chars().any(|c| c.is_control() || unseen(c)) && !s.contains(CODE) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    let mut rest = s;
    while let Some(c) = rest.chars().next() {
        if c.is_control() || unseen(c) || rest.starts_with(CODE) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
        rest = &rest[c.len_utf8()..];
    }
    Cow::Owned(out)
}

/// How a code begins: `\u{`.
const CODE: &str = "\\u{";

/// A path, [`shown`].
pub fn shown_path(p: &std::path::Path) -> String {
    shown(&p.to_string_lossy()).into_owned()
}

/// A line of output as text: every control character, and every
/// character that is not seen as itself, as its code.
///
/// What every line a tool prints goes through, whatever a print site
/// did or forgot ([`outln!`](crate::outln), [`errln!`](crate::errln)).
/// It leaves a backslash alone, so that what is in the line already
/// shown — a name by [`shown`], a string by `{:?}` — comes out as it
/// went in, and a line is the same shown twice. That is also why a
/// name a print site put in a line as it was, with the characters
/// `\u{` in it, is not told apart here from a code: the listings, whose
/// rows are names, show each by [`shown`].
pub fn line(s: &str) -> Cow<'_, str> {
    if !s.chars().any(|c| c.is_control() || unseen(c)) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if c.is_control() || unseen(c) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// A character that is not seen as itself: a line or paragraph
/// separator, a Unicode format character (bidirectional overrides and
/// isolates, zero-width spaces and joiners, the byte-order mark, tags),
/// or whitespace other than the plain space.
pub fn unseen(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e0fff}'
    ) || (c.is_whitespace() && c != ' ')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_would_move_the_cursor_or_end_the_line_is_shown_as_its_code() {
        for show in [shown, line] {
            assert_eq!(show("tank/vm"), "tank/vm");
            assert!(matches!(show("tank/vm"), Cow::Borrowed(_)));
            assert_eq!(show("a\nb"), "a\\u{a}b");
            assert_eq!(show("x\u{1b}[2K\rFAIL"), "x\\u{1b}[2K\\u{d}FAIL");
            assert_eq!(show("ab\u{202e}cd"), "ab\\u{202e}cd");
            assert_eq!(show("tab\there"), "tab\\u{9}here");
            // A backslash that begins no code is a backslash.
            assert_eq!(show("C:\\Users\\u\\x{1b}"), "C:\\Users\\u\\x{1b}");
        }
    }

    /// What `shown` gives back, read: each code as its character.
    fn read(shown: &str) -> String {
        let mut out = String::new();
        let mut rest = shown;
        while let Some(c) = rest.chars().next() {
            let code = rest.strip_prefix(CODE).and_then(|r| {
                let (hex, after) = r.split_once('}')?;
                let c = char::from_u32(u32::from_str_radix(hex, 16).ok()?)?;
                Some((c, after))
            });
            match code {
                Some((c, after)) => {
                    out.push(c);
                    rest = after;
                }
                None => {
                    out.push(c);
                    rest = &rest[c.len_utf8()..];
                }
            }
        }
        out
    }

    /// A name shown reads back to that name and no other: the six
    /// characters `\u{1b}` and the one character ESC were shown alike.
    #[test]
    fn a_name_shown_is_one_name() {
        assert_eq!(shown("\u{1b}"), "\\u{1b}");
        assert_eq!(shown("\\u{1b}"), "\\u{5c}u{1b}");
        assert_eq!(shown("a\\u{a}b"), "a\\u{5c}u{a}b");
        assert_eq!(shown("\\\\u{a}"), "\\\\u{5c}u{a}");
        assert_eq!(shown("\\\u{1b}"), "\\\\u{1b}");
        assert_eq!(shown("\\u\\u{"), "\\u\\u{5c}u{");
        let parts = [
            "\\", "u", "{", "}", "1b", "5c", "a", "\u{1b}", "\n", "\u{202e}", "é",
        ];
        // Every name of up to four of these parts.
        let mut names = vec![String::new()];
        for _ in 0..4 {
            let longer: Vec<String> = names
                .iter()
                .flat_map(|n| parts.iter().map(move |p| format!("{n}{p}")))
                .collect();
            names.extend(longer);
            names.sort();
            names.dedup();
        }
        assert!(names.len() > 10_000, "{}", names.len());
        let mut seen = std::collections::HashMap::new();
        for name in &names {
            let s = shown(name).into_owned();
            assert!(
                !s.chars().any(|c| c.is_control() || unseen(c)),
                "{name:?} -> {s:?}"
            );
            assert_eq!(read(&s), *name, "{name:?} -> {s:?}");
            if let Some(other) = seen.insert(s.clone(), name.clone()) {
                panic!("{other:?} and {name:?} are both shown as {s:?}");
            }
            // And a line with it in is that line: the name is not
            // shown again by the print that carries it.
            assert_eq!(line(&s), s);
        }
    }

    /// A line shown twice is the line shown once: what is in it already
    /// shown, by `shown` or by `{:?}`, is not shown again.
    #[test]
    fn a_line_is_shown_once() {
        let once = line("a\nb\u{1b}[2K\u{202e} \\u{5c}u{1b}").into_owned();
        assert_eq!(once, "a\\u{a}b\\u{1b}[2K\\u{202e} \\u{5c}u{1b}");
        assert_eq!(line(&once), once);
        let debug = format!("pool {:?}", "ta\u{1b}nk\\u{1b}");
        assert_eq!(debug, "pool \"ta\\u{1b}nk\\\\u{1b}\"");
        assert_eq!(line(&debug), debug);
    }

    /// Every line of text the tools print goes through `outln!` or
    /// `errln!`, which show what is in it as text. What is printed with
    /// the standard macros is JSON, which escapes for itself, or shows
    /// what it prints itself. Names were shown as text where a print
    /// site remembered to: `zvolfiles list` did, and `extract`, which
    /// says what was lost, did not.
    #[test]
    fn print_sites() {
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/");
        // Spelled so that this file holds none of them.
        let macros = ["println", "eprintln", "print", "eprint"].map(|m| format!("{m}!("));
        let mut wrong = Vec::new();
        let mut seen = 0;
        for name in [
            "zvol-common",
            "zvolrescue",
            "zvolcarve",
            "zvolfiles",
            "zvolreport",
            "zvoltimeline",
        ] {
            let src = crates.join(name).join("src");
            for file in std::fs::read_dir(&src).expect("src/") {
                let path = file.expect("entry").path();
                if path.extension().is_none_or(|e| e != "rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("source");
                let mut line = 0;
                let mut at = 0;
                for l in text.split_inclusive('\n') {
                    line += 1;
                    let start = at;
                    at += l.len();
                    if l.trim_start().starts_with("//") {
                        continue;
                    }
                    for m in &macros {
                        let Some(col) = l.find(m.as_str()) else {
                            continue;
                        };
                        // By its whole name: `eprintln!(` holds the
                        // other three.
                        if l[..col].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
                            continue;
                        }
                        seen += 1;
                        let call = call_at(&text[start + col + m.len()..]);
                        let own = name == "zvol-common" && call.contains("$crate::text::line");
                        if !(own
                            || call.is_empty()
                            || call.contains("json")
                            || call.contains("shown(")
                            || call.contains("line("))
                        {
                            wrong.push(format!("{}:{line}", path.display()));
                        }
                    }
                }
            }
        }
        assert!(
            seen > 10,
            "the sources were not found: {seen} print site(s)"
        );
        assert!(
            wrong.is_empty(),
            "printed and not shown as text (use outln!/errln!): {wrong:#?}"
        );
    }

    /// The arguments of a macro call, from just past its `(` to the `)`
    /// that closes it.
    fn call_at(rest: &str) -> &str {
        let mut depth = 1;
        let mut quoted = false;
        let mut escaped = false;
        for (i, c) in rest.char_indices() {
            if quoted {
                match c {
                    _ if escaped => escaped = false,
                    '\\' => escaped = true,
                    '"' => quoted = false,
                    _ => {}
                }
                continue;
            }
            match c {
                '"' => quoted = true,
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return &rest[..i];
                    }
                }
                _ => {}
            }
        }
        rest
    }
}
