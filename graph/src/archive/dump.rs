use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    time::Duration,
};

use futures::Stream;

use crate::ChannelGraph;

/// Environment variable naming the file a periodic archive is written to. Unset or empty means no dump.
pub const PATH_VAR: &str = "HOPR_IMPLS_GRAPH_DUMP_STATE_PATH";

/// Environment variable with the time between two dumps, as a humantime duration (`10m`, `600s`) or a number of
/// seconds. Unset or empty means [`DEFAULT_FREQUENCY`].
pub const FREQUENCY_VAR: &str = "HOPR_IMPLS_GRAPH_DUMP_FREQUENCY";

/// The time between two dumps when [`FREQUENCY_VAR`] is not set.
pub const DEFAULT_FREQUENCY: Duration = Duration::from_secs(600);

/// The shortest time between two dumps.
pub const MIN_FREQUENCY: Duration = Duration::from_secs(5);

/// The longest time between two dumps.
pub const MAX_FREQUENCY: Duration = Duration::from_secs(24 * 60 * 60);

/// Where and how often to write the archive, as read from the environment.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DumpConfig {
    /// The file to write. `None` disables the dump.
    pub path: Option<PathBuf>,
    /// The time between two dumps.
    pub interval: Duration,
}

/// A value of the dump environment that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DumpConfigError {
    #[error("{var} is not valid UTF-8")]
    NotUnicode { var: &'static str },
    #[error("{var} must be a duration such as `10m` or `600s`, or a number of seconds: {reason}")]
    Unparsable { var: &'static str, reason: String },
    #[error("{var} must be between {min:?} and {max:?}")]
    OutOfRange {
        var: &'static str,
        min: Duration,
        max: Duration,
    },
}

impl DumpConfig {
    /// Reads [`PATH_VAR`] and [`FREQUENCY_VAR`] from the process environment.
    pub fn from_env() -> Result<Self, DumpConfigError> {
        Self::from_vars(std::env::var_os(PATH_VAR), std::env::var_os(FREQUENCY_VAR))
    }

    pub(crate) fn from_vars(path: Option<OsString>, frequency: Option<OsString>) -> Result<Self, DumpConfigError> {
        let _ = (path, frequency);
        Ok(Self {
            path: None,
            interval: DEFAULT_FREQUENCY,
        })
    }
}

/// Writes one full archive to `path`, replacing the file in one step.
pub(crate) fn write_dump(graph: &ChannelGraph, path: &Path) -> std::io::Result<()> {
    let _ = (graph, path);
    Ok(())
}

impl ChannelGraph {
    /// Writes the archive to the file named by the environment, at the interval it names, until cancelled.
    pub async fn run_archive_dumps(&self) -> Result<(), DumpConfigError> {
        let _ = DumpConfig::from_env()?;
        Ok(())
    }

    pub(crate) async fn run_dumps_on(&self, ticks: impl Stream<Item = ()> + Unpin, path: &Path) {
        let _ = (ticks, path);
    }

    pub(crate) async fn run_dumps_with(&self, config: DumpConfig) {
        let _ = config;
    }
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::OsString,
        fs,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    use anyhow::Context;
    use hopr_api::{
        OffchainPublicKey,
        graph::{
            NetworkGraphWrite,
            traits::{EdgeObservableWrite, EdgeWeightType},
        },
        types::crypto::prelude::{Keypair, OffchainKeypair},
    };
    use serde_json::Value;

    use super::*;

    /// A scratch directory that removes itself, also when a test fails.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> anyhow::Result<Self> {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
            let dir = std::env::temp_dir().join(format!("hopr-graph-dump-{name}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }

        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn key(i: u8) -> anyhow::Result<OffchainPublicKey> {
        Ok(*OffchainKeypair::from_secret(&[i; 32])?.public())
    }

    /// A graph of `me` and `peers` peers, each linked to `me` in both directions.
    fn graph_with(peers: u8) -> anyhow::Result<ChannelGraph> {
        let me = key(1)?;
        let graph = ChannelGraph::new(me);
        for i in 0..peers {
            let peer = key(10 + i)?;
            graph.add_node(peer);
            graph.upsert_edge(&me, &peer, |obs| obs.record(EdgeWeightType::Connected(true)));
            graph.upsert_edge(&peer, &me, |obs| obs.record(EdgeWeightType::Connected(true)));
        }
        Ok(graph)
    }

    fn lines(path: &Path) -> anyhow::Result<Vec<Value>> {
        fs::read_to_string(path)?
            .lines()
            .map(|line| serde_json::from_str(line).context("a line of the dump is not JSON"))
            .collect()
    }

    fn os(value: &str) -> Option<OsString> {
        Some(OsString::from(value))
    }

    #[test]
    fn config_should_be_disabled_with_the_default_frequency_when_nothing_is_set() -> anyhow::Result<()> {
        let config = DumpConfig::from_vars(None, None)?;

        assert_eq!(config.path, None);
        assert_eq!(config.interval, Duration::from_secs(600));
        Ok(())
    }

    #[test]
    fn config_should_treat_an_empty_path_and_an_empty_frequency_as_unset() -> anyhow::Result<()> {
        let config = DumpConfig::from_vars(os(""), os(""))?;

        assert_eq!(config.path, None);
        assert_eq!(config.interval, DEFAULT_FREQUENCY);
        Ok(())
    }

    #[test]
    fn config_should_use_the_path_and_keep_the_default_frequency_when_only_the_path_is_set() -> anyhow::Result<()> {
        let config = DumpConfig::from_vars(os("/var/lib/hopr/graph.ndjson"), None)?;

        assert_eq!(config.path, Some(PathBuf::from("/var/lib/hopr/graph.ndjson")));
        assert_eq!(config.interval, Duration::from_secs(600));
        Ok(())
    }

    #[test]
    fn config_should_accept_humantime_and_plain_seconds_when_the_frequency_is_set() -> anyhow::Result<()> {
        for (value, seconds) in [
            ("30s", 30),
            ("10m", 600),
            ("1h", 3_600),
            ("1m 30s", 90),
            ("90", 90),
            (" 15s ", 15),
            ("5s", 5),
            ("24h", 86_400),
        ] {
            let config = DumpConfig::from_vars(os("/tmp/g"), os(value))?;
            assert_eq!(config.interval, Duration::from_secs(seconds), "{value:?}");
        }
        Ok(())
    }

    #[test]
    fn config_should_reject_a_frequency_outside_five_seconds_to_a_day() {
        for value in ["4s", "0", "4", "0s", "25h", "90000", "1d 1s"] {
            let error = DumpConfig::from_vars(os("/tmp/g"), os(value)).expect_err(value);
            assert!(
                matches!(error, DumpConfigError::OutOfRange { var: FREQUENCY_VAR, .. }),
                "{value:?}: {error:?}"
            );
        }
    }

    #[test]
    fn config_should_reject_a_frequency_that_is_not_a_duration() {
        for value in ["abc", "-5", "10 parsecs", "1.5", "s"] {
            let error = DumpConfig::from_vars(os("/tmp/g"), os(value)).expect_err(value);
            assert!(
                matches!(error, DumpConfigError::Unparsable { var: FREQUENCY_VAR, .. }),
                "{value:?}: {error:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn config_should_reject_a_frequency_that_is_not_utf8() {
        use std::os::unix::ffi::OsStringExt;

        let error = DumpConfig::from_vars(os("/tmp/g"), Some(OsString::from_vec(vec![0xff, 0xfe])))
            .expect_err("bytes that are not UTF-8 are no duration");

        assert_eq!(error, DumpConfigError::NotUnicode { var: FREQUENCY_VAR });
    }

    // Command::env changes only the child process; parallel tests never mutate the process environment.
    #[test]
    fn config_should_read_the_environment_when_it_runs_in_an_isolated_process() -> anyhow::Result<()> {
        let cases = [
            (None, None, "disabled_default"),
            (Some("/tmp/graph.ndjson"), None, "path_default"),
            (Some("/tmp/graph.ndjson"), Some("2m"), "path_two_minutes"),
            (Some("/tmp/graph.ndjson"), Some("soon"), "frequency_error"),
            (None, Some("soon"), "frequency_error"),
        ];
        for (path, frequency, expected) in cases {
            let mut child = std::process::Command::new(std::env::current_exe()?);
            child
                .args(["--exact", "archive::dump::tests::environment_probe"])
                .env("HOPR_DUMP_ENV_TEST", expected)
                .env_remove(PATH_VAR)
                .env_remove(FREQUENCY_VAR);
            if let Some(path) = path {
                child.env(PATH_VAR, path);
            }
            if let Some(frequency) = frequency {
                child.env(FREQUENCY_VAR, frequency);
            }
            let output = child.output()?;
            assert!(
                output.status.success(),
                "{expected}: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"), "{expected}");
        }
        Ok(())
    }

    #[test]
    fn environment_probe() {
        let Ok(expected) = std::env::var("HOPR_DUMP_ENV_TEST") else {
            return;
        };
        let config = DumpConfig::from_env();
        match expected.as_str() {
            "disabled_default" => {
                let config = config.expect("an empty environment is valid");
                assert_eq!((config.path, config.interval), (None, DEFAULT_FREQUENCY));
            }
            "path_default" => {
                let config = config.expect("a path alone is valid");
                assert_eq!(config.path, Some(PathBuf::from("/tmp/graph.ndjson")));
                assert_eq!(config.interval, DEFAULT_FREQUENCY);
            }
            "path_two_minutes" => {
                let config = config.expect("a path and a frequency are valid");
                assert_eq!(config.interval, Duration::from_secs(120));
            }
            "frequency_error" => assert!(matches!(config, Err(DumpConfigError::Unparsable { .. }))),
            _ => panic!("unexpected environment scenario"),
        }
    }

    #[test]
    fn dump_should_write_a_full_archive_without_a_temporary_file_when_the_directory_exists() -> anyhow::Result<()> {
        let scratch = Scratch::new("write")?;
        let path = scratch.file("graph.ndjson");
        let graph = graph_with(3)?;

        write_dump(&graph, &path)?;

        let decoded = lines(&path)?;
        assert_eq!(decoded[0]["record"], "header");
        assert_eq!(decoded[0]["kind"], "full");
        assert_eq!(decoded[0]["edge_count"], 6);
        assert_eq!(decoded.iter().filter(|line| line["record"] == "edge").count(), 6);
        let leftovers: Vec<_> = fs::read_dir(&scratch.0)?.collect::<Result<_, _>>()?;
        assert_eq!(leftovers.len(), 1, "only the dump itself may remain");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dump_should_be_readable_only_by_its_owner_when_it_is_written() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("mode")?;
        let path = scratch.file("graph.ndjson");

        write_dump(&graph_with(1)?, &path)?;

        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        Ok(())
    }

    #[test]
    fn dump_should_replace_the_previous_file_when_it_runs_again() -> anyhow::Result<()> {
        let scratch = Scratch::new("replace")?;
        let path = scratch.file("graph.ndjson");
        let graph = graph_with(1)?;
        write_dump(&graph, &path)?;
        let first = lines(&path)?;
        let (me, peer) = (key(1)?, key(40)?);
        graph.add_node(peer);
        graph.upsert_edge(&me, &peer, |obs| obs.record(EdgeWeightType::Connected(true)));

        write_dump(&graph, &path)?;

        let second = lines(&path)?;
        assert_eq!(first[0]["edge_count"], 2);
        assert_eq!(second[0]["edge_count"], 3);
        assert!(second[0]["collected_at_ms"].as_u64() >= first[0]["collected_at_ms"].as_u64());
        Ok(())
    }

    #[test]
    fn dump_should_fail_and_leave_nothing_behind_when_the_directory_is_missing() -> anyhow::Result<()> {
        let scratch = Scratch::new("missing")?;
        let path = scratch.file("no-such-directory").join("graph.ndjson");

        let result = write_dump(&graph_with(1)?, &path);

        assert!(result.is_err());
        assert!(!scratch.file("no-such-directory").exists());
        Ok(())
    }

    #[test]
    fn dump_should_fail_and_remove_its_temporary_file_when_the_target_cannot_be_replaced() -> anyhow::Result<()> {
        let scratch = Scratch::new("blocked")?;
        let path = scratch.file("graph.ndjson");
        fs::create_dir(&path)?;
        fs::write(path.join("occupant"), b"a directory a file cannot replace")?;

        let result = write_dump(&graph_with(1)?, &path);

        assert!(result.is_err(), "a file cannot replace a directory that holds files");
        let names: Vec<_> = fs::read_dir(&scratch.0)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<_, _>>()?;
        assert_eq!(names, vec![OsString::from("graph.ndjson")], "the temporary file must not stay");
        Ok(())
    }

    #[tokio::test]
    async fn run_should_write_the_file_at_the_first_tick_and_keep_it_valid_when_ticks_follow() -> anyhow::Result<()> {
        let scratch = Scratch::new("run")?;
        let path = scratch.file("graph.ndjson");
        let graph = graph_with(2)?;

        graph.run_dumps_on(futures::stream::iter([(), (), ()]), &path).await;

        let decoded = lines(&path)?;
        assert_eq!(decoded[0]["edge_count"], 4);
        Ok(())
    }

    #[tokio::test]
    async fn run_should_survive_every_failing_tick_when_the_directory_is_missing() -> anyhow::Result<()> {
        let scratch = Scratch::new("run-missing")?;
        let path = scratch.file("no-such-directory").join("graph.ndjson");
        let graph = graph_with(1)?;

        graph.run_dumps_on(futures::stream::iter([(), (), ()]), &path).await;

        assert!(!scratch.file("no-such-directory").exists());
        Ok(())
    }

    #[tokio::test]
    async fn run_should_return_at_once_and_write_nothing_when_the_path_is_unset() -> anyhow::Result<()> {
        let graph = graph_with(1)?;
        let config = DumpConfig::from_vars(None, None)?;

        let finished = futures::future::FutureExt::now_or_never(graph.run_dumps_with(config));

        assert!(finished.is_some(), "a disabled dump must not wait for an interval");
        Ok(())
    }
}
