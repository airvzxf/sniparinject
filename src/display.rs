//! Show the packet lines on the console, filtered by the `Display` settings.

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use fancy_regex::Regex;

use crate::json::{error_line, marked_line};
use crate::packet::Parsed;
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

/// The console shared by the tasks and threads of the proxy: every message
/// is written whole, without lines of other messages in between.
#[derive(Clone)]
pub struct Console(Arc<Mutex<Writers>>);

type Writers = (Box<dyn Write + Send>, Box<dyn Write + Send>);

impl Console {
    /// Write to these outputs: the packet lines and the error messages.
    #[must_use]
    pub fn new(stdout: impl Write + Send + 'static, stderr: impl Write + Send + 'static) -> Self {
        Self(Arc::new(Mutex::new((Box::new(stdout), Box::new(stderr)))))
    }

    /// Write to the standard output and the standard error.
    #[must_use]
    pub fn stdio() -> Self {
        Self::new(io::stdout(), io::stderr())
    }

    /// Write with the console locked.
    pub fn with<R>(&self, write: impl FnOnce(&mut Output<'_>) -> R) -> R {
        let mut writers = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (stdout, stderr) = &mut *writers;
        let mut output = Output {
            stdout: stdout.as_mut(),
            stderr: stderr.as_mut(),
        };
        let result = write(&mut output);
        let _ = output.stdout.flush();
        let _ = output.stderr.flush();
        result
    }
}

/// Print a message of the program, not of a packet, and add it to the log
/// file of the `Display` settings without its colors. The filters do not
/// hide it.
pub fn report(settings: &Settings, message: &str, output: &mut Output<'_>) {
    let plain = strip_style(message);
    log_to_settings(settings, &plain, output);
    let _ = writeln!(output.stdout, "{message}");
}

/// Print a packet message when the `Display` filters let it through.
///
/// The filters and the log file see the message without its colors. Every
/// message is written to the log file, also the ones the filters hide, so
/// the log can be searched later.
pub fn show(settings: &Settings, message: &str, output: &mut Output<'_>) {
    let display = settings.section("Display").unwrap_or(&Value::None).as_map();
    let plain = strip_style(message);
    log_to_settings(settings, &plain, output);

    let include = patterns(display.get_str("include"));
    let exclude = patterns(display.get_str("exclude"));
    if is_shown(&plain, &include, &exclude, output) {
        let _ = writeln!(output.stdout, "{message}");
    }
}

/// Append the events of a parse to the JSON file of the `Display` settings,
/// if any: one JSON object per line. As in the log file, the filters do not
/// hide any event, but the packets hidden by `display_message` are left out.
/// `injected` marks the packets that the proxy injected.
pub fn write_json(settings: &Settings, parsed: &Parsed, injected: bool, output: &mut Output<'_>) {
    write_marked_json(settings, parsed, injected, false, output);
}

/// Append the events to the JSON file. `dropped` marks the packets that the
/// proxy did not send on as they were.
pub(crate) fn write_marked_json(
    settings: &Settings,
    parsed: &Parsed,
    injected: bool,
    dropped: bool,
    output: &mut Output<'_>,
) {
    let display = settings.section("Display").unwrap_or(&Value::None).as_map();
    let Some(json_file) = display.get_str("json_file").filter(|value| value.truthy()) else {
        return;
    };

    let time = now();
    let mut text = String::new();
    for event in parsed.events.iter().filter(|event| event.display()) {
        let _ = writeln!(text, "{}", marked_line(event, &time, injected, dropped));
    }
    if let Some(error) = &parsed.error {
        let _ = writeln!(text, "{}", error_line(error, &time, injected));
    }
    if !text.is_empty() {
        let path = settings.resolve_path(&json_file.py_str());
        append(&path, &text, "JSON file", output);
    }
}

/// Append a message to the log file of the `Display` settings, if any.
fn log_to_settings(settings: &Settings, plain: &str, output: &mut Output<'_>) {
    let display = settings.section("Display").unwrap_or(&Value::None).as_map();
    if let Some(log_file) = display.get_str("log_file").filter(|value| value.truthy()) {
        log(&settings.resolve_path(&log_file.py_str()), plain, output);
    }
}

/// The reason of an input or output error, without the ` (os error N)` that
/// Rust adds.
#[must_use]
pub fn reason(error: &io::Error) -> String {
    let text = error.to_string();
    match text.find(" (os error") {
        Some(end) => text[..end].to_owned(),
        None => text,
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
    let stamp = now();
    let mut text = String::new();
    for line in message.split('\n') {
        let _ = writeln!(text, "{stamp} {line}");
    }
    append(path, &text, "log file", output);
}

/// The local date and time, in milliseconds.
pub(crate) fn now() -> String {
    chrono::Local::now()
        .format("%Y-%m-%d %H:%M:%S%.3f")
        .to_string()
}

/// Append text to a file, and report the error if it can not be written.
fn append(path: &Path, text: &str, what: &str, output: &mut Output<'_>) {
    let result = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| file.write_all(text.as_bytes()));
    if let Err(error) = result {
        let _ = writeln!(
            output.stderr,
            "Display: can not write the {what} `{}`: {}.",
            path.display(),
            reason(&error)
        );
    }
}

/// A writer whose bytes the tests read while other tasks write to it.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

#[cfg(test)]
impl SharedBuffer {
    pub(crate) fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

#[cfg(test)]
impl Write for SharedBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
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
