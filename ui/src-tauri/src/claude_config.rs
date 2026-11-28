use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, Visitor},
};
use serde_json::value::{RawValue, to_raw_value};
use std::{
    collections::BTreeMap,
    fmt, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

const FILENAME: &str = "claude_desktop_config.json";
const SERVER: &str = "sandbox";

pub(crate) fn windows_profile(local: &Path) -> Option<PathBuf> {
    let current = local.join("Claude-Data/claude_pzs8sxrjxfjjc");
    if current.join(FILENAME).is_file() {
        return Some(current);
    }
    let package = local.join("Packages/Claude_pzs8sxrjxfjjc");
    package
        .is_dir()
        .then(|| package.join("LocalCache/Roaming/Claude"))
}

pub(crate) fn config_path(base: &Path, store_profile: Option<&Path>) -> PathBuf {
    let normal = base.join("Claude").join(FILENAME);
    if let Some(profile) = store_profile {
        let store = profile.join(FILENAME);
        if store.exists() || !normal.exists() {
            return store;
        }
    }
    normal
}

#[derive(Default, Serialize)]
#[serde(transparent)]
struct ConfigObject(BTreeMap<String, Box<RawValue>>);

impl<'de> Deserialize<'de> for ConfigObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueKeys;
        impl<'de> Visitor<'de> for UniqueKeys {
            type Value = ConfigObject;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object with unique keys")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Self::Value, A::Error> {
                let mut fields = BTreeMap::new();
                while let Some((key, value)) = entries.next_entry()? {
                    if fields.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate configuration key"));
                    }
                }
                Ok(ConfigObject(fields))
            }
        }
        deserializer.deserialize_map(UniqueKeys)
    }
}

#[derive(Clone, Serialize)]
pub(crate) struct BridgeEntry {
    pub(crate) command: String,
    pub(crate) args: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ConfigError {
    pub(crate) message: &'static str,
    pub(crate) backup: Option<PathBuf>,
}

impl From<&'static str> for ConfigError {
    fn from(message: &'static str) -> Self {
        Self {
            message,
            backup: None,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct ConfigUpdate {
    pub(crate) changed: bool,
    pub(crate) backup: Option<PathBuf>,
}

fn read_config(path: &Path) -> Result<Option<Vec<u8>>, &'static str> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => fs::read(path)
            .map(Some)
            .map_err(|_| "Could not read Claude Desktop’s config."),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => Err("Claude Desktop’s config must be a regular file."),
    }
}

fn backup(path: &Path, bytes: &[u8]) -> Result<PathBuf, &'static str> {
    let save = || -> io::Result<PathBuf> {
        let mut file = tempfile::Builder::new()
            .prefix("claude_desktop_config.json.saw-backup-")
            .tempfile_in(path)?;
        file.write_all(bytes)?;
        file.as_file().sync_all()?;
        let (_, path) = file.keep()?;
        Ok(path)
    };
    save().map_err(|_| "Could not back up Claude Desktop’s config.")
}

fn parse_config(bytes: &[u8]) -> serde_json::Result<(ConfigObject, ConfigObject)> {
    let json = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let root: ConfigObject = serde_json::from_slice(json)?;
    let servers = root
        .0
        .get("mcpServers")
        .map(|servers| serde_json::from_str(servers.get()))
        .transpose()?
        .unwrap_or_default();
    Ok((root, servers))
}

fn same_entry(existing: &RawValue, entry: &BridgeEntry) -> bool {
    let Ok(parsed) = serde_json::from_str::<ConfigObject>(existing.get()) else {
        return false;
    };
    serde_json::to_value(entry)
        .ok()
        .is_some_and(|expected| serde_json::to_value(parsed).ok() == Some(expected))
}

pub(crate) fn update(
    path: &Path,
    entry: &BridgeEntry,
    connect: bool,
) -> Result<ConfigUpdate, ConfigError> {
    let parent = path
        .parent()
        .ok_or("Could not locate Claude Desktop’s config folder.")?;
    let original = read_config(path)?;
    let (mut root, mut servers) = match &original {
        Some(bytes) => match parse_config(bytes) {
            Ok(parsed) => parsed,
            Err(_) => {
                return Err(ConfigError {
                    message: "Claude Desktop’s config is invalid JSON or has an unsupported structure. Repair it and try again.",
                    backup: Some(backup(parent, bytes)?),
                });
            }
        },
        None => (ConfigObject::default(), ConfigObject::default()),
    };
    let existing = servers.0.get(SERVER);
    if existing.is_some_and(|value| !same_entry(value, entry)) {
        return Err("The sandbox server entry points elsewhere or has custom settings. Review it in Claude Desktop before continuing.".into());
    }
    if connect == existing.is_some() {
        return Ok(ConfigUpdate {
            changed: false,
            backup: None,
        });
    }
    let encode_error = "Could not encode Claude Desktop’s config.";
    if connect {
        servers.0.insert(
            SERVER.into(),
            to_raw_value(entry).map_err(|_| encode_error)?,
        );
    } else {
        servers.0.remove(SERVER);
    }
    root.0.insert(
        "mcpServers".into(),
        to_raw_value(&servers).map_err(|_| encode_error)?,
    );
    let mut replacement = serde_json::to_vec_pretty(&root).map_err(|_| encode_error)?;
    replacement.push(b'\n');

    fs::create_dir_all(parent).map_err(|_| "Could not create Claude Desktop’s config folder.")?;
    let saved = original
        .as_ref()
        .map(|bytes| backup(parent, bytes))
        .transpose()?;
    let persist = || -> Result<(), &'static str> {
        let write_error = "Could not save Claude Desktop’s config.";
        let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|_| write_error)?;
        temp.write_all(&replacement).map_err(|_| write_error)?;
        temp.as_file().sync_all().map_err(|_| write_error)?;
        if read_config(path)? != original {
            return Err(
                "Claude Desktop’s config changed during setup. Quit Claude Desktop and try again.",
            );
        }
        if original.is_some() {
            temp.persist(path).map_err(|_| write_error)?;
        } else {
            temp.persist_noclobber(path).map_err(|_| write_error)?;
        }
        Ok(())
    };
    persist().map_err(|message| ConfigError {
        message,
        backup: saved.clone(),
    })?;
    Ok(ConfigUpdate {
        changed: true,
        backup: saved,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry() -> BridgeEntry {
        BridgeEntry {
            command: "/opt/SAW/supervisor".into(),
            args: vec!["mcp".into()],
        }
    }

    #[test]
    fn resolves_config_roots_and_detects_store_profile() {
        let root = tempfile::tempdir().unwrap();
        let roaming = root.path().join("AppData/Roaming");
        let xdg = root.path().join(".config");
        let store = root
            .path()
            .join("Packages/Claude/LocalCache/Roaming/Claude");
        assert_eq!(
            config_path(&roaming, None),
            roaming.join("Claude").join(FILENAME)
        );
        assert_eq!(config_path(&xdg, None), xdg.join("Claude").join(FILENAME));
        fs::create_dir_all(&store).unwrap();
        assert_eq!(config_path(&roaming, Some(&store)), store.join(FILENAME));
    }

    #[test]
    fn detects_current_claude_data_before_legacy_store_profile() {
        let root = tempfile::tempdir().unwrap();
        assert!(windows_profile(root.path()).is_none());
        let package = root.path().join("Packages/Claude_pzs8sxrjxfjjc");
        fs::create_dir_all(&package).unwrap();
        assert_eq!(
            windows_profile(root.path()).unwrap(),
            package.join("LocalCache/Roaming/Claude")
        );
        let current = root.path().join("Claude-Data/claude_pzs8sxrjxfjjc");
        fs::create_dir_all(&current).unwrap();
        fs::write(current.join(FILENAME), b"{}").unwrap();
        assert_eq!(windows_profile(root.path()).unwrap(), current);
    }

    #[test]
    fn connect_and_disconnect_keep_unrelated_values_and_exact_backups() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(FILENAME);
        let original = br#"{ "future": 123456789012345678901234567890, "mcpServers": {"other":{"command":"other"}} }"#;
        fs::write(&path, original).unwrap();
        let first = update(&path, &entry(), true).unwrap();
        assert!(first.changed);
        assert_eq!(fs::read(first.backup.unwrap()).unwrap(), original);
        let connected = fs::read_to_string(&path).unwrap();
        assert!(connected.contains("123456789012345678901234567890"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&connected).unwrap()["mcpServers"],
            json!({"sandbox":entry(),"other":{"command":"other"}})
        );
        assert!(!update(&path, &entry(), true).unwrap().changed);
        let removed = update(&path, &entry(), false).unwrap();
        assert!(removed.changed);
        assert_eq!(
            fs::read_to_string(removed.backup.unwrap()).unwrap(),
            connected
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&fs::read(&path).unwrap()).unwrap()["mcpServers"],
            json!({"other":{"command":"other"}})
        );
    }

    #[test]
    fn invalid_and_ambiguous_json_is_backed_up_verbatim() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(FILENAME);
        for bytes in [
            &b"{ invalid"[..],
            &br#"{"mcpServers":[]}"#[..],
            &br#"{"mcpServers":{"duplicate":{},"duplicate":{}}}"#[..],
        ] {
            fs::write(&path, bytes).unwrap();
            let error = update(&path, &entry(), true).unwrap_err();
            assert_eq!(fs::read(error.backup.unwrap()).unwrap(), bytes);
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
    }

    #[test]
    fn never_changes_someone_elses_sandbox_or_creates_a_file_on_disconnect() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("Claude").join(FILENAME);
        assert!(!update(&path, &entry(), false).unwrap().changed);
        assert!(!path.exists());
        assert!(update(&path, &entry(), true).unwrap().changed);
        let foreign = br#"{"mcpServers":{"sandbox":{"command":"someone-else"}}}"#;
        fs::write(&path, foreign).unwrap();
        for connect in [true, false] {
            assert!(update(&path, &entry(), connect).is_err());
            assert_eq!(fs::read(&path).unwrap(), foreign);
        }
    }
}
