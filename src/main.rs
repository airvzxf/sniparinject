//! Command line of `SniParInject`: sniff the packets described by a settings
//! file, or stand between the game and its server with a `Proxy` section.
//! `--check` only checks the settings.

use std::io::Write as _;
use std::process::ExitCode;

use sniparinject::validate::control_warning;
use sniparinject::{Output, Settings, Sniffer, validate_settings};

const USAGE: &str = "usage: sniparinject [-h] [--version] [--check] settings";

const HELP: &str = "\
Sniff the network packets of a game and print them as the settings file
describes. Sniffing a network interface needs root permissions; reading a
capture file (Network.offline) does not. With a Proxy section the game
connects through SniParInject instead.

positional arguments:
  settings    the YAML settings file

options:
  -h, --help  show this help message and exit
  --version   show program's version number and exit
  --check     check the settings file and exit

The settings keys are described in sniparinject-settings(5).";

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    Run { settings: String, check: bool },
}

/// Read the arguments, without the program name, as `argparse` does.
fn parse_arguments(arguments: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut settings = None;
    let mut check = false;
    let mut options_end = false;
    for argument in arguments {
        match argument.as_str() {
            "--" if !options_end => options_end = true,
            "-h" | "--help" if !options_end => return Ok(Command::Help),
            "--version" if !options_end => return Ok(Command::Version),
            "--check" if !options_end => check = true,
            option if !options_end && option.starts_with('-') && option != "-" => {
                return Err(format!("unrecognized arguments: {option}"));
            }
            _ if settings.is_some() => {
                return Err(format!("unrecognized arguments: {argument}"));
            }
            _ => settings = Some(argument),
        }
    }

    let settings = settings.ok_or("the following arguments are required: settings".to_owned())?;
    Ok(Command::Run { settings, check })
}

/// Read the settings and check them. Without `check`, the settings are
/// printed first, as the sniffer of the Python version does.
fn run(path: &str, check: bool) -> Result<(), String> {
    let settings = Settings::load(path)?;
    if !check {
        println!("\n=== Settings ===\n{}", settings.root().py_repr());
    }
    validate_settings(settings.root())?;
    if check {
        if let Some(warning) = control_warning(settings.root()) {
            eprintln!("{warning}");
        }
        println!("The settings are valid.");
        return Ok(());
    }

    if settings.section("Proxy").is_some() {
        return sniparinject::proxy::run(settings);
    }

    let mut sniffer = Sniffer::new(settings)?;
    println!("{}", sniffer.config().summary());
    let (mut stdout, mut stderr) = (std::io::stdout(), std::io::stderr());
    sniffer.start(&mut Output {
        stdout: &mut stdout,
        stderr: &mut stderr,
    })
}

fn main() -> ExitCode {
    let command = match parse_arguments(std::env::args().skip(1)) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("{USAGE}\nsniparinject: error: {error}");
            return ExitCode::from(2);
        }
    };

    match command {
        Command::Help => println!("{USAGE}\n\n{HELP}"),
        Command::Version => println!("sniparinject {}", env!("CARGO_PKG_VERSION")),
        Command::Run { settings, check } => {
            if let Err(error) = run(&settings, check) {
                let _ = std::io::stdout().flush();
                eprintln!("sniparinject: {error}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(arguments: &[&str]) -> Result<Command, String> {
        parse_arguments(arguments.iter().map(|&argument| argument.to_owned()))
    }

    fn run_command(settings: &str, check: bool) -> Command {
        let settings = settings.to_owned();
        Command::Run { settings, check }
    }

    #[test]
    fn arguments() {
        assert_eq!(parse(&["game.yml"]), Ok(run_command("game.yml", false)));
        assert_eq!(
            parse(&["--check", "game.yml"]),
            Ok(run_command("game.yml", true))
        );
        assert_eq!(
            parse(&["game.yml", "--check"]),
            Ok(run_command("game.yml", true))
        );
        assert_eq!(
            parse(&["--", "-game.yml"]),
            Ok(run_command("-game.yml", false))
        );
        assert_eq!(parse(&["-h", "x"]), Ok(Command::Help));
        assert_eq!(parse(&["--version"]), Ok(Command::Version));
    }

    #[test]
    fn wrong_arguments() {
        assert_eq!(
            parse(&[]),
            Err("the following arguments are required: settings".to_owned())
        );
        assert_eq!(
            parse(&["-x", "a"]),
            Err("unrecognized arguments: -x".to_owned())
        );
        assert_eq!(
            parse(&["a", "b"]),
            Err("unrecognized arguments: b".to_owned())
        );
    }
}
