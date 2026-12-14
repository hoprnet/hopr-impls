//! Periodic archive files, driven by the environment.

use std::{
    ffi::OsString,
    fs::{self, OpenOptions},
    io::BufWriter,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use futures::{Stream, StreamExt};
use hopr_utils::runtime::prelude::spawn_blocking;
use humantime_serde::re::humantime;
use parking_lot::Mutex;

use super::GraphArchive;
use crate::ChannelGraph;

/// Environment variable naming the file a periodic archive is written to. Unset, empty or blank means no dump.
pub const PATH_VAR: &str = "HOPR_IMPLS_GRAPH_DUMP_STATE_PATH";

/// Environment variable with the time between two dumps, as a humantime duration (`10m`, `600s`) or a number of
/// seconds. Unset, empty or blank means [`DEFAULT_FREQUENCY`]. It is only read when a path is set.
pub const FREQUENCY_VAR: &str = "HOPR_IMPLS_GRAPH_DUMP_FREQUENCY";

/// The time between two dumps when [`FREQUENCY_VAR`] is not set.
pub const DEFAULT_FREQUENCY: Duration = Duration::from_secs(600);

/// The shortest time between two dumps.
pub const MIN_FREQUENCY: Duration = Duration::from_secs(5);

/// The longest time between two dumps.
pub const MAX_FREQUENCY: Duration = Duration::from_secs(24 * 60 * 60);

/// Where and how often to write the archive, as read from the environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DumpConfig {
    /// The file to write. `None` disables the dump.
    pub(crate) path: Option<PathBuf>,
    /// The time between two dumps.
    pub(crate) interval: Duration,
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
    ///
    /// # Errors
    ///
    /// Fails when a path is set and the frequency is set to a value that is not UTF-8, not a duration, or
    /// outside [`MIN_FREQUENCY`] to [`MAX_FREQUENCY`]. Without a path nothing is dumped, so the frequency is not
    /// checked. An unset, empty or blank variable is never an error.
    pub(crate) fn from_env() -> Result<Self, DumpConfigError> {
        Self::from_vars(std::env::var_os(PATH_VAR), std::env::var_os(FREQUENCY_VAR))
    }

    pub(crate) fn from_vars(path: Option<OsString>, frequency: Option<OsString>) -> Result<Self, DumpConfigError> {
        let path = path.filter(|path| !is_blank(path)).map(PathBuf::from);
        let interval = match (&path, frequency.filter(|value| !is_blank(value))) {
            (Some(_), Some(value)) => parse_frequency(&value)?,
            (Some(_), None) | (None, _) => DEFAULT_FREQUENCY,
        };
        Ok(Self { path, interval })
    }
}

/// An empty value, or one of whitespace only, as an environment file with a stray space or `\r` produces.
fn is_blank(value: &OsString) -> bool {
    value.is_empty() || value.to_str().is_some_and(|text| text.trim().is_empty())
}

/// A whole number of seconds, or a humantime duration, within [`MIN_FREQUENCY`] to [`MAX_FREQUENCY`].
fn parse_frequency(value: &OsString) -> Result<Duration, DumpConfigError> {
    let text = value
        .to_str()
        .ok_or(DumpConfigError::NotUnicode { var: FREQUENCY_VAR })?
        .trim();
    let parsed = if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) {
        text.parse::<u64>()
            .map(Duration::from_secs)
            .map_err(|error| error.to_string())
    } else {
        humantime::parse_duration(text).map_err(|error| error.to_string())
    }
    .map_err(|reason| DumpConfigError::Unparsable {
        var: FREQUENCY_VAR,
        reason,
    })?;

    if (MIN_FREQUENCY..=MAX_FREQUENCY).contains(&parsed) {
        Ok(parsed)
    } else {
        Err(DumpConfigError::OutOfRange {
            var: FREQUENCY_VAR,
            min: MIN_FREQUENCY,
            max: MAX_FREQUENCY,
        })
    }
}

/// Held while a dump is written, so two runners in one process cannot swap each other's temporary file.
static WRITERS: Mutex<()> = Mutex::new(());

/// What one dump wrote.
pub(crate) struct DumpStats {
    nodes: usize,
    edges: usize,
    bytes: u64,
}

/// Writes one full archive to `path`, replacing the file in one step.
///
/// The archive goes to `<path>.tmp` first, is synced, and is renamed over `path`, so a reader sees the previous
/// dump or the new one and never half of either. A file that already is at `<path>.tmp` is replaced. On Unix the
/// file is readable by its owner only, because it maps peer keys to this node's channels. A failed write removes
/// the temporary file. Writers in one process take turns, because they share the temporary name; separate
/// processes must not write one path. A relative `path` is resolved against the working directory at each call.
pub(crate) fn write_dump(graph: &ChannelGraph, path: &Path) -> std::io::Result<DumpStats> {
    let archive = graph.archive();
    let _one_writer_at_a_time = WRITERS.lock();
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);

    let written = write_file(&archive, &temporary).and_then(|bytes| fs::rename(&temporary, path).map(|()| bytes));
    match written {
        Ok(bytes) => Ok(DumpStats {
            nodes: archive.nodes.len(),
            edges: archive.edges.len(),
            bytes,
        }),
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            Err(error)
        }
    }
}

fn write_file(archive: &GraphArchive, path: &Path) -> std::io::Result<u64> {
    // A file left by an earlier run keeps its permissions, so it is removed and the new one must be created.
    let _ = fs::remove_file(path);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);

    let mut writer = BufWriter::new(options.open(path)?);
    archive.write_ndjson(&mut writer)?;
    let file = writer.into_inner().map_err(std::io::IntoInnerError::into_error)?;
    file.sync_all()?;
    Ok(file.metadata()?.len())
}

impl ChannelGraph {
    /// Writes the archive to the file named by `HOPR_IMPLS_GRAPH_DUMP_STATE_PATH`, until cancelled.
    ///
    /// Without that variable, or with an empty or blank one, it returns at once and writes nothing. Otherwise it
    /// writes a full dump at the start and another every `HOPR_IMPLS_GRAPH_DUMP_FREQUENCY`, 600 seconds when
    /// that is unset. Each dump replaces the previous file. A failed dump is logged and the next one is
    /// attempted. The interval runs between two ticks, so a dump that takes longer than the interval is followed
    /// by the next one at once. The capture and the file write run in `spawn_blocking`, so a host runs this on
    /// its async runtime.
    ///
    /// # Errors
    ///
    /// Returns [`DumpConfigError`] before it writes anything when a path is set and the frequency is not usable.
    /// The error is logged as well, so a host that spawns this and drops the result still shows it.
    pub async fn run_archive_dumps(&self) -> Result<(), DumpConfigError> {
        let config = DumpConfig::from_env().inspect_err(|error| {
            tracing::error!(%error, "the graph state dump is not configured, so no dump will be written");
        })?;
        self.run_dumps_with(config).await;
        Ok(())
    }

    pub(crate) async fn run_dumps_with(&self, config: DumpConfig) {
        let Some(path) = config.path else {
            return;
        };
        let ticks = futures::stream::once(std::future::ready(()))
            .chain(futures_time::stream::interval(futures_time::time::Duration::from(config.interval)).map(|_| ()));
        self.run_dumps_on(Box::pin(ticks), &path).await;
    }

    pub(crate) async fn run_dumps_on(&self, mut ticks: impl Stream<Item = ()> + Unpin, path: &Path) {
        while ticks.next().await.is_some() {
            let (graph, target) = (self.clone(), path.to_path_buf());
            let started = Instant::now();
            match spawn_blocking(move || write_dump(&graph, &target)).await {
                Ok(Ok(stats)) => tracing::info!(
                    event = "graph_state_dump",
                    path = %path.display(),
                    nodes = stats.nodes,
                    edges = stats.edges,
                    bytes = stats.bytes,
                    elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "wrote the graph state dump"
                ),
                Ok(Err(error)) => {
                    tracing::warn!(path = %path.display(), %error, "failed to write the graph state dump")
                }
                Err(error) => {
                    tracing::warn!(path = %path.display(), %error, "the graph state dump task did not finish")
                }
            }
        }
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
            (None, Some("soon"), "disabled_ignores_frequency"),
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
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{expected}"
            );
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
            "disabled_ignores_frequency" => {
                let config = config.expect("a frequency without a path has no effect, so it is not checked");
                assert_eq!((config.path, config.interval), (None, DEFAULT_FREQUENCY));
            }
            "end_to_end" => {
                use futures::future::Either;

                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a runtime");
                runtime.block_on(async {
                    let graph = graph_with(2).expect("a graph");
                    let running = Box::pin(graph.run_archive_dumps());
                    let waiting = Box::pin(futures_time::task::sleep(futures_time::time::Duration::from_millis(
                        1_500,
                    )));
                    match futures::future::select(running, waiting).await {
                        Either::Left((result, _)) => panic!("the dump loop ended on its own: {result:?}"),
                        Either::Right(_) => {}
                    }
                });
            }
            "run_reports_error" => {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a runtime");
                let result = runtime.block_on(graph_with(1).expect("a graph").run_archive_dumps());
                assert!(matches!(result, Err(DumpConfigError::Unparsable { .. })), "{result:?}");
            }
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
        assert_eq!(decoded[0]["edge_count"], 6);
        assert_eq!(decoded.iter().filter(|line| line["record"] == "node").count(), 4);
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

        assert!(result.is_err(), "a file cannot replace a directory");
        let names: Vec<_> = fs::read_dir(&scratch.0)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<_, _>>()?;
        assert_eq!(
            names,
            vec![OsString::from("graph.ndjson")],
            "the temporary file must not stay"
        );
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

    #[tokio::test]
    async fn run_should_write_again_at_every_interval_when_it_runs_on_a_timer() -> anyhow::Result<()> {
        use futures::future::Either;

        let scratch = Scratch::new("timer")?;
        let path = scratch.file("graph.ndjson");
        let graph = graph_with(1)?;
        let config = DumpConfig {
            path: Some(path.clone()),
            interval: Duration::from_millis(20),
        };
        // Polls the file until three different dumps showed up, which only a repeating timer produces.
        let watcher = async {
            let mut seen: Vec<u64> = Vec::new();
            for _ in 0..500 {
                let stamp = lines(&path)
                    .ok()
                    .and_then(|decoded| decoded.first()?["collected_at_ms"].as_u64());
                if let Some(stamp) = stamp.filter(|stamp| !seen.contains(stamp)) {
                    seen.push(stamp);
                }
                if seen.len() >= 3 {
                    break;
                }
                futures_time::task::sleep(futures_time::time::Duration::from_millis(10)).await;
            }
            seen
        };

        let seen = match futures::future::select(Box::pin(graph.run_dumps_with(config)), Box::pin(watcher)).await {
            Either::Right((seen, _)) => seen,
            Either::Left(_) => anyhow::bail!("the dump loop ended on its own"),
        };

        assert!(seen.len() >= 3, "expected three different dumps, saw {seen:?}");
        Ok(())
    }

    #[test]
    fn config_should_treat_a_blank_path_and_a_blank_frequency_as_unset() -> anyhow::Result<()> {
        let blank_path = DumpConfig::from_vars(os(" \t "), None)?;
        let blank_frequency = DumpConfig::from_vars(os("/tmp/g"), os("  "))?;

        assert_eq!(blank_path.path, None);
        assert_eq!(blank_frequency.interval, DEFAULT_FREQUENCY);
        Ok(())
    }

    #[test]
    fn config_should_not_check_the_frequency_when_the_path_is_unset() -> anyhow::Result<()> {
        let config = DumpConfig::from_vars(None, os("soon"))?;

        assert_eq!((config.path, config.interval), (None, DEFAULT_FREQUENCY));
        Ok(())
    }

    #[test]
    fn config_should_accept_fractions_and_spaces_inside_a_humantime_duration() -> anyhow::Result<()> {
        for (value, seconds) in [("1.5m", 90), ("1 0m", 600), ("2h 30m", 9_000)] {
            let config = DumpConfig::from_vars(os("/tmp/g"), os(value))?;
            assert_eq!(config.interval, Duration::from_secs(seconds), "{value:?}");
        }
        Ok(())
    }

    #[test]
    fn run_should_report_a_bad_frequency_when_it_runs_in_an_isolated_process() -> anyhow::Result<()> {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "archive::dump::tests::environment_probe"])
            .env("HOPR_DUMP_ENV_TEST", "run_reports_error")
            .env(PATH_VAR, "/tmp/graph.ndjson")
            .env(FREQUENCY_VAR, "soon")
            .output()?;

        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        Ok(())
    }

    #[test]
    fn run_should_write_the_file_the_environment_names_when_it_runs_in_an_isolated_process() -> anyhow::Result<()> {
        let scratch = Scratch::new("environment-run")?;
        let path = scratch.file("graph.ndjson");

        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "archive::dump::tests::environment_probe"])
            .env("HOPR_DUMP_ENV_TEST", "end_to_end")
            .env(PATH_VAR, &path)
            .env(FREQUENCY_VAR, "10s")
            .output()?;

        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let decoded = lines(&path)?;
        assert_eq!(decoded[0]["edge_count"], 4);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dump_should_replace_a_stale_temporary_file_when_an_earlier_run_left_one() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("stale")?;
        let path = scratch.file("graph.ndjson");
        let stale = scratch.file("graph.ndjson.tmp");
        fs::write(&stale, b"half a dump from a crashed run")?;
        fs::set_permissions(&stale, fs::Permissions::from_mode(0o644))?;

        write_dump(&graph_with(1)?, &path)?;

        assert_eq!(lines(&path)?[0]["record"], "header");
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        let names: Vec<_> = fs::read_dir(&scratch.0)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<_, _>>()?;
        assert_eq!(names, vec![OsString::from("graph.ndjson")]);
        Ok(())
    }

    #[test]
    fn dump_should_leave_a_whole_file_when_two_writers_target_one_path() -> anyhow::Result<()> {
        let scratch = Scratch::new("concurrent")?;
        let path = scratch.file("graph.ndjson");
        let graph = graph_with(30)?;

        std::thread::scope(|scope| -> anyhow::Result<()> {
            let writers: Vec<_> = (0..2)
                .map(|_| {
                    scope.spawn(|| -> anyhow::Result<()> {
                        for _ in 0..25 {
                            write_dump(&graph, &path)?;
                            let decoded = lines(&path)?;
                            let edges = decoded.iter().filter(|line| line["record"] == "edge").count();
                            anyhow::ensure!(
                                decoded[0]["edge_count"] == edges,
                                "a reader saw {edges} edge lines under a header that announces {}",
                                decoded[0]["edge_count"]
                            );
                        }
                        Ok(())
                    })
                })
                .collect();
            writers
                .into_iter()
                .try_for_each(|writer| writer.join().map_err(|_| anyhow::anyhow!("a writer panicked"))?)
        })
    }

    #[tokio::test]
    async fn run_should_write_before_the_first_interval_has_passed_when_it_runs_on_a_timer() -> anyhow::Result<()> {
        use futures::future::Either;

        let scratch = Scratch::new("first")?;
        let path = scratch.file("graph.ndjson");
        let graph = graph_with(1)?;
        let config = DumpConfig {
            path: Some(path.clone()),
            interval: MAX_FREQUENCY,
        };
        let watcher = async {
            for _ in 0..300 {
                if lines(&path).is_ok() {
                    return true;
                }
                futures_time::task::sleep(futures_time::time::Duration::from_millis(10)).await;
            }
            false
        };

        let written = match futures::future::select(Box::pin(graph.run_dumps_with(config)), Box::pin(watcher)).await {
            Either::Right((written, _)) => written,
            Either::Left(_) => anyhow::bail!("the dump loop ended on its own"),
        };

        assert!(
            written,
            "the first dump belongs to the start, not to the first interval"
        );
        Ok(())
    }

    #[tokio::test]
    async fn run_should_write_at_a_later_tick_when_an_earlier_tick_failed() -> anyhow::Result<()> {
        use futures::StreamExt;

        let scratch = Scratch::new("recover")?;
        let directory = scratch.file("later");
        let path = directory.join("graph.ndjson");
        let graph = graph_with(1)?;
        // The directory appears after the first tick, so only a loop that keeps going can write the file.
        let ticks = futures::stream::iter([0, 1, 2]).map(|tick| {
            if tick == 1 {
                let _ = fs::create_dir(&directory);
            }
        });

        graph.run_dumps_on(Box::pin(ticks), &path).await;

        assert_eq!(lines(&path)?[0]["record"], "header");
        Ok(())
    }
}
