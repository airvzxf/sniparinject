//! Read the capture files of `tests/data` with the sniffer and compare the
//! output with the one of the Python version.
//!
//! `tests/data/sniffer/reassembly.pcap` holds split, out of order and
//! retransmitted segments, a packet of another host, an unknown packet id, a
//! FIN, a RST and a new connection.

use std::fs;
use std::path::Path;

use sniparinject::{Output, Settings, Sniffer};

fn sniff(folder: &str) -> (String, String) {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join(folder);
    let settings = Settings::load(folder.join("settings.yml")).expect("the settings");
    let mut sniffer = Sniffer::new(settings).expect("a sniffer");
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    sniffer
        .start(&mut Output {
            stdout: &mut stdout,
            stderr: &mut stderr,
        })
        .expect("the capture is read");
    (
        String::from_utf8(stdout).expect("UTF-8 output"),
        String::from_utf8(stderr).expect("UTF-8 errors"),
    )
}

#[test]
fn reassembles_the_tcp_segments_as_the_python_version() {
    let (stdout, stderr) = sniff("tests/data/sniffer");

    let expected = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/sniffer/expected.txt"),
    )
    .expect("the Python output");
    assert_eq!(stdout, expected);
    assert_eq!(stderr, "");
}

#[test]
fn reads_the_capture_of_the_executable_check() {
    let (stdout, stderr) = sniff("tests/data/executable");

    assert_eq!(stdout.lines().count(), 2);
    assert!(stdout.contains("Scenario change"));
    assert!(stdout.contains("NPC Monster Check"));
    assert_eq!(stderr, "");
}
