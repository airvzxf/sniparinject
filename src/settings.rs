//! The settings file: the protocol of the game and the options of the tool.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::value::Value;
use crate::yaml;

/// The settings read from a YAML file.
#[derive(Clone, Debug)]
pub struct Settings {
    path: PathBuf,
    root: Value,
    /// When the file had changed for the last time before it was read.
    modified: Option<SystemTime>,
}

impl Settings {
    /// Read the settings file.
    ///
    /// # Errors
    ///
    /// The file can not be read, it is not valid YAML, or it is empty.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let modified = modified(path);
        let text = std::fs::read_to_string(path).map_err(|error| {
            format!(
                "Error: Can not read the settings file `{}`: {error}.",
                path.display()
            )
        })?;
        let root = yaml::load(&text)?;
        if !root.truthy() {
            return Err(format!(
                "Error: Not found settings in the file `{}`.",
                path.display()
            ));
        }

        Ok(Self {
            path: path.to_owned(),
            root,
            modified,
        })
    }

    /// Read the settings file, or use empty settings when it can not be
    /// read. The parser then reports that the `Game` settings are missing.
    #[must_use]
    pub fn load_or_empty(path: impl AsRef<Path>) -> Self {
        Self::load(&path).unwrap_or_else(|_| Self::from_value(path, Value::None))
    }

    /// Settings already read, for example in the tests.
    #[must_use]
    pub fn from_value(path: impl AsRef<Path>, root: Value) -> Self {
        Self {
            path: path.as_ref().to_owned(),
            root,
            modified: modified(path.as_ref()),
        }
    }

    /// The path of the settings file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// All the settings.
    #[must_use]
    pub fn root(&self) -> &Value {
        &self.root
    }

    /// A section of the settings, for example `Game`.
    #[must_use]
    pub fn section(&self, name: &str) -> Option<&Value> {
        self.root.get(name)
    }

    /// Resolve a path of the settings: `~` is the home folder, and a
    /// relative path starts at the folder of the settings file.
    #[must_use]
    pub fn resolve_path(&self, path: &str) -> PathBuf {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let expanded = match (path.strip_prefix('~'), home) {
            (Some(""), Some(home)) => home,
            (Some(rest), Some(home)) if rest.starts_with('/') => home.join(&rest[1..]),
            _ => PathBuf::from(path),
        };
        if expanded.is_absolute() {
            return expanded;
        }

        self.path.parent().unwrap_or(Path::new("")).join(expanded)
    }
}

/// The settings file, read again when it changes, so the parser uses the
/// new actions without a restart.
pub struct LiveSettings {
    settings: Settings,
    revision: u64,
}

impl LiveSettings {
    /// Watch the file of the settings, also for the changes since it was
    /// read.
    #[must_use]
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            revision: 0,
        }
    }

    /// How many times the settings were read again.
    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    /// The settings, read again when the file changed.
    pub fn current(&mut self) -> &Settings {
        let modified = modified(self.settings.path());
        if modified != self.settings.modified {
            self.revision += 1;
            self.settings = Settings::load_or_empty(self.settings.path());
            // A change while the file was read must be read again.
            self.settings.modified = modified;
        }
        &self.settings
    }
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths_start_at_the_settings_folder() {
        let settings = Settings::from_value("/etc/game/settings.yml", Value::None);
        assert_eq!(
            settings.resolve_path("log.txt"),
            PathBuf::from("/etc/game/log.txt")
        );
        assert_eq!(
            settings.resolve_path("/tmp/log.txt"),
            PathBuf::from("/tmp/log.txt")
        );
        if let Some(home) = std::env::var_os("HOME") {
            assert_eq!(
                settings.resolve_path("~/log.txt"),
                PathBuf::from(home).join("log.txt")
            );
        }
    }

    #[test]
    fn missing_and_empty_files_are_errors() {
        let folder =
            std::env::temp_dir().join(format!("sniparinject-settings-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let empty = folder.join("empty.yml");
        std::fs::write(&empty, "# nothing\n").unwrap();

        assert!(
            Settings::load(folder.join("missing.yml"))
                .unwrap_err()
                .contains("Can not read")
        );
        assert!(
            Settings::load(&empty)
                .unwrap_err()
                .contains("Not found settings")
        );
        assert!(matches!(
            Settings::load_or_empty(&empty).root(),
            Value::None
        ));
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_late_watcher_sees_the_earlier_changes() {
        let path =
            std::env::temp_dir().join(format!("sniparinject-live-{}.yml", std::process::id()));
        std::fs::write(&path, "Game: before\n").unwrap();
        let settings = Settings::load(&path).unwrap();
        std::fs::write(&path, "Game: after\n").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(SystemTime::now() + std::time::Duration::from_secs(5))
            .unwrap();

        let mut live = LiveSettings::new(settings);
        let game = live.current().section("Game").map(Value::py_str);
        std::fs::remove_file(&path).unwrap();

        assert_eq!(game, Some("after".to_owned()));
        assert_eq!(live.revision(), 1);
    }
}
