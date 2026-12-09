//! A panic hook that keeps text a file chose off the terminal as control
//! sequences (E1). A panic message can quote bytes of an analysed file (a
//! name, a path in an archive); printed raw to standard error, an escape
//! sequence in it would drive the operator's terminal. Every control
//! character other than the line end, and every direction-changing or
//! invisible format character, is written as `\u{HEX}`.
//!
//! Included by each binary with `#[path]`; it needs nothing of the library.

/// Whether a character would act on the terminal or hide text instead of
/// standing for itself.
fn acts_on_terminal(c: char) -> bool {
    (c.is_control() && c != '\n')
        || matches!(
            c,
            '\u{61c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
        )
}

/// The text with every character of [`acts_on_terminal`] escaped.
pub(crate) fn inert(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if acts_on_terminal(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// Replace the default hook: the same report (thread, location, message,
/// a backtrace when `RUST_BACKTRACE` asks for one), with the message and
/// location escaped.
pub(crate) fn install() {
    std::panic::set_hook(Box::new(|info| {
        let payload = info.payload();
        let message = payload
            .downcast_ref::<&str>()
            .map(|text| (*text).to_owned())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "Box<dyn Any>".to_owned());
        let location = info
            .location()
            .map(|location| inert(&location.to_string()))
            .unwrap_or_else(|| "an unknown location".to_owned());
        let thread = std::thread::current();
        let name = inert(thread.name().unwrap_or("<unnamed>"));
        eprintln!(
            "\nthread '{name}' panicked at {location}:\n{}",
            inert(&message)
        );
        let backtrace = std::backtrace::Backtrace::capture();
        if backtrace.status() == std::backtrace::BacktraceStatus::Captured {
            eprintln!("stack backtrace:\n{}", inert(&backtrace.to_string()));
        } else {
            eprintln!(
                "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace"
            );
        }
    }));
}

#[cfg(test)]
mod tests {
    #[test]
    fn panic_text_cannot_drive_the_terminal() {
        let hostile = "bad name \u{1b}]0;owned\u{7}\u{1b}[2J\r\u{9b}31m\u{202e}txt.exe\nnext line";
        let shown = super::inert(hostile);
        assert!(
            !shown.chars().any(|c| super::acts_on_terminal(c)),
            "{shown:?}"
        );
        assert!(shown.contains("\\u{1b}]0;owned\\u{7}"), "{shown}");
        assert!(shown.contains("\\u{202e}txt.exe\nnext line"), "{shown}");
        assert_eq!(super::inert("plain text"), "plain text");
    }
}
