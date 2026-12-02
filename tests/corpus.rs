//! The reference corpus: the parser must give, character by character, the
//! output that the Python version recorded in `tests/corpus/expected.jsonl`.

use std::fs;
use std::path::{Path, PathBuf};

use fancy_regex::Regex;
use serde_json::Value as Json;
use sniparinject::{Output, Settings, complete_length, parse};

const CORPUS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/corpus");

fn read_jsonl(name: &str) -> Vec<Json> {
    let text = fs::read_to_string(Path::new(CORPUS).join(name)).expect("the corpus file");
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("a JSON line"))
        .collect()
}

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hexadecimal data"))
        .collect()
}

/// A copy of the corpus settings, where the log files of the settings go.
struct SettingsFolder(PathBuf);

impl SettingsFolder {
    fn new() -> Self {
        let folder =
            std::env::temp_dir().join(format!("sniparinject-corpus-{}", std::process::id()));
        fs::create_dir_all(&folder).expect("a temporary folder");
        for entry in fs::read_dir(Path::new(CORPUS).join("settings")).expect("the settings") {
            let path = entry.expect("a settings file").path();
            fs::copy(&path, folder.join(path.file_name().expect("a file name"))).expect("a copy");
        }
        Self(folder)
    }

    fn logs(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = fs::read_dir(&self.0)
            .expect("the folder")
            .map(|entry| entry.expect("a file").path())
            .filter(|path| path.extension().is_none_or(|extension| extension != "yml"))
            .collect();
        paths.sort();
        paths
    }
}

impl Drop for SettingsFolder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_case(folder: &SettingsFolder, case: &Json, stamp: &Regex) -> Json {
    for path in folder.logs() {
        fs::remove_file(path).expect("remove an old log");
    }

    let settings =
        Settings::load_or_empty(folder.0.join(case["settings"].as_str().expect("settings")));
    let is_host = case["host"].as_bool().expect("host");
    let data = hex_bytes(case["hex"].as_str().expect("hex"));
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    parse(
        &settings,
        is_host,
        &data,
        &mut Output {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
    );
    let length = complete_length(&settings, is_host, &data);

    let log: String = folder
        .logs()
        .iter()
        .map(|path| {
            // The Python runner reads the logs with universal new lines.
            let text = fs::read_to_string(path)
                .expect("a log")
                .replace("\r\n", "\n")
                .replace('\r', "\n");
            stamp.replace_all(&text, "").into_owned()
        })
        .collect();

    serde_json::json!({
        "id": case["id"],
        "stdout": String::from_utf8(stdout).expect("UTF-8 output"),
        "stderr": String::from_utf8(stderr).expect("UTF-8 errors"),
        "log": log,
        "complete_length": length,
    })
}

#[test]
fn the_output_matches_the_corpus() {
    let cases = read_jsonl("cases.jsonl");
    let expected = read_jsonl("expected.jsonl");
    assert_eq!(cases.len(), expected.len());

    let stamp = Regex::new(r"(?m)^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3} ").expect("a pattern");
    let folder = SettingsFolder::new();
    let mut failures = Vec::new();
    for (case, expected) in cases.iter().zip(&expected) {
        let actual = run_case(&folder, case, &stamp);
        if &actual != expected {
            for key in ["stdout", "stderr", "log", "complete_length"] {
                if actual[key] != expected[key] {
                    failures.push(format!(
                        "{} {key}:\n  expected {}\n  actual   {}",
                        case["id"], expected[key], actual[key]
                    ));
                }
            }
        }
    }

    assert!(
        failures.is_empty(),
        "{} differences:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
