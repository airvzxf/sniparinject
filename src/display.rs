//! Show the packet lines on the console, filtered by the `Display` settings.

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::LazyLock;

use fancy_regex::Regex;

use crate::settings::Settings;
use crate::value::Value;

static ANSI_STYLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\x1b\[[0-9;]*m").expect("valid regular expression"));

/// Where the parser writes: the console output and the error messages.
pub struct Output<'a> {
    /// The packet lines.
    pub stdout: &'a mut dyn Write,
    /// The error messages.
    pub stderr: &'a mut dyn Write,
}

/// Print a packet message when the `Display` filters let it through.
///
/// The filters and the log file see the message without its colors. Every
/// message is written to the log file, also the ones the filters hide, so
/// the log can be searched later.
pub fn show(settings: &Settings, message: &str, output: &mut Output<'_>) {
    let display = settings.section("Display").unwrap_or(&Value::None).as_map();
    let plain = strip_style(message);
    if let Some(log_file) = display.get_str("log_file").filter(|value| value.truthy()) {
        log(&settings.resolve_path(&log_file.py_str()), &plain, output);
    }

    let include = patterns(display.get_str("include"));
    let exclude = patterns(display.get_str("exclude"));
    if is_shown(&plain, &include, &exclude, output) {
        let _ = writeln!(output.stdout, "{message}");
    }
}

/// Remove the terminal colors and styles from a message.
#[must_use]
pub fn strip_style(message: &str) -> String {
    ANSI_STYLE.replace_all(message, "").into_owned()
}

/// The patterns of a filter: one pattern, a list of them, or none.
fn patterns(value: Option<&Value>) -> Vec<String> {
    match value {
        None | Some(Value::None) => Vec::new(),
        Some(Value::List(items)) => items.iter().map(Value::py_str).collect(),
        Some(other) => vec![other.py_str()],
    }
}

/// Check the text against the include and exclude patterns.
///
/// With include patterns, the text must match at least one of them. The
/// text must not match any exclude pattern. A pattern matches anywhere in
/// the text. A pattern that is not a valid regular expression is reported
/// and the text is shown.
fn is_shown(text: &str, include: &[String], exclude: &[String], output: &mut Output<'_>) -> bool {
    let mut compiled = Vec::with_capacity(include.len() + exclude.len());
    for pattern in include.iter().chain(exclude) {
        let Ok(regex) = Regex::new(pattern) else {
            let _ = writeln!(
                output.stderr,
                "Display: the pattern `{pattern}` is not valid."
            );
            return true;
        };
        compiled.push(regex);
    }

    let found = |regex: &Regex| regex.is_match(text).unwrap_or(false);
    let (includes, excludes) = compiled.split_at(include.len());
    if !includes.is_empty() && !includes.iter().any(found) {
        return false;
    }

    !excludes.iter().any(found)
}

/// Append a message to the log file. Every line starts with the local date
/// and time, in milliseconds, so the log can be matched with other
/// recordings of the same session.
fn log(path: &Path, message: &str, output: &mut Output<'_>) {
    let stamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
    let mut text = String::new();
    for line in message.split('\n') {
        let _ = writeln!(text, "{stamp} {line}");
    }

    let result = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| file.write_all(text.as_bytes()));
    if let Err(error) = result {
        let reason = error.to_string();
        let reason = reason.split(" (os error").next().unwrap_or(&reason);
        let _ = writeln!(
            output.stderr,
            "Display: can not write the log file `{}`: {reason}.",
            path.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn styles_are_removed() {
        assert_eq!(strip_style("\x1b[00;93;44m<-- Hi\x1b[0m |"), "<-- Hi |");
    }

    #[test]
    fn an_unwritable_log_is_reported() {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let mut output = Output {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        log(
            Path::new("/nonexistent-folder/log.txt"),
            "line",
            &mut output,
        );
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            "Display: can not write the log file `/nonexistent-folder/log.txt`: No such file or directory.\n"
        );
    }
}
