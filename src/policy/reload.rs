//! v0.2 — SIGHUP-driven policy reload (Unix only).
//!
//! The proxy + control-plane hold an `Arc<RwLock<Policy>>` instead of a
//! plain `Arc<Policy>`. A spawned task listens for SIGHUP and swaps the
//! current policy with a freshly-loaded one from disk. Readers (scanner
//! hot-path) see the new policy on their next read-lock acquisition.
//!
//! Windows: no SIGHUP. The reload task is a no-op so the proxy still works,
//! but operators have to restart the process to re-read policy. (CLI
//! `mcp-armor policy reload` is the cross-platform alternative — it just
//! re-reads the file and prints the result; runtime swap requires SIGHUP.)
//!
//! Hot-path cost: a `RwLock::read()` on a contended lock is sub-microsecond
//! when no writer is pending (parking_lot would be a few ns faster but adds
//! a dep). The scanner pipeline holds the read guard for the duration of
//! the scan and drops it before the JSON-RPC envelope is forwarded — no
//! locking across the network boundary.

use crate::error::ArmorError;
use crate::policy::Policy;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

/// Spawn a background task that listens for SIGHUP and reloads
/// `current` from `path`. On Windows the task is spawned but immediately
/// completes — the function still returns Ok so callers do not need a
/// `cfg(unix)` block around the call.
///
/// Reload failures are logged at `warn!` level and the existing policy is
/// kept — losing telemetry to a parse error must not race the side-car
/// into a fail-open state.
pub fn spawn_reload_task(current: Arc<RwLock<Policy>>, path: PathBuf) -> Result<(), ArmorError> {
    configure_reload(current, path, true)
}

#[cfg(unix)]
fn read_owned_policy(path: &std::path::Path, owner: Option<u32>) -> Result<Policy, ArmorError> {
    use std::{io::Read, os::unix::fs::MetadataExt};
    let mut file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || Some(metadata.uid()) != owner || metadata.mode() & 0o022 != 0 {
        return Err(ArmorError::InvalidPattern(
            "unsafe policy ownership or mode, restart to change ownership".into(),
        ));
    }
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    let policy: Policy = toml::from_str(&text)?;
    policy.validate()?;
    Ok(policy)
}

pub fn configure_reload(
    current: Arc<RwLock<Policy>>,
    path: PathBuf,
    enabled: bool,
) -> Result<(), ArmorError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use tokio::signal::unix::{signal, SignalKind};
        let owner = std::fs::metadata(&path).ok().map(|m| m.uid());
        let mut sighup = signal(SignalKind::hangup())
            .map_err(|e| ArmorError::InvalidPattern(format!("install sighup handler: {e}")))?;
        tokio::spawn(async move {
            while sighup.recv().await.is_some() {
                if !enabled {
                    tracing::warn!("SIGHUP ignored, policy pinned until restart");
                    continue;
                }
                tracing::info!(
                    path = %path.display(),
                    "SIGHUP received, reloading policy"
                );
                match read_owned_policy(&path, owner) {
                    Ok(new_policy) => {
                        let version = new_policy.version.clone();
                        // v0.2 SECURITY FIX (Round 1 M2): recover the inner
                        // value on a poisoned lock and continue with the new
                        // policy installed. Previously we logged a warning
                        // and left the lock permanently poisoned — every
                        // subsequent reader on the hot-path would receive
                        // a poison error too, turning a single writer panic
                        // into a side-car-wide brown-out.
                        //
                        // `into_inner()` is the standard recovery idiom for
                        // an audit-grade workload: we know the previous
                        // writer panicked, the inner state may be partially
                        // mutated, but we are about to overwrite it
                        // wholesale with `new_policy` so any partial write
                        // is discarded.
                        let mut guard = match current.write() {
                            Ok(g) => g,
                            Err(poison) => {
                                tracing::warn!(
                                    "policy lock was poisoned by a prior writer; recovering inner state and overwriting with reload"
                                );
                                poison.into_inner()
                            }
                        };
                        if let (Ok(before), Ok(after)) = (
                            serde_json::to_value(&*guard),
                            serde_json::to_value(&new_policy),
                        ) {
                            if let Some(fields) = after.as_object() {
                                for (field, value) in fields {
                                    if &before[field] != value {
                                        tracing::warn!(field = %field,previous = %before[field],next = %value,"policy field changed on reload");
                                    }
                                }
                            }
                        }
                        *guard = new_policy;
                        tracing::info!(version = %version, "policy reloaded");
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "policy reload failed; keeping existing policy"
                        );
                    }
                }
            }
        });
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (current, path, enabled);
        tracing::info!(
            "SIGHUP reload not supported on this platform; restart sidecar to reload policy"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::FailMode;
    use tempfile::tempdir;

    /// Round-1-review M2 regression: the snapshot helper exposed in
    /// `policy::snapshot` recovers from a poisoned lock (does not panic).
    /// We exercise it directly so the reload-task path is also covered
    /// without needing to fire SIGHUP in a unit test.
    #[cfg(unix)]
    #[test]
    fn reload_requires_the_original_owner_and_safe_permissions() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let file = tempfile::NamedTempFile::new().expect("file");
        let path = file.path();
        std::fs::write(
            path,
            "version = \"test\"\nfail_mode = \"closed\"\nscan_unicode = true\n",
        )
        .expect("policy");
        let owner = file.as_file().metadata().expect("metadata").uid();
        assert!(read_owned_policy(path, Some(owner)).is_ok());
        assert!(read_owned_policy(path, Some(owner.wrapping_add(1))).is_err());
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).expect("mode");
        assert!(read_owned_policy(path, Some(owner)).is_err());
    }

    #[test]
    fn snapshot_recovers_from_poisoned_lock() {
        use crate::policy::snapshot;
        use std::thread;
        let lock: Arc<RwLock<Policy>> = Arc::new(RwLock::new(Policy::default()));
        let lock_clone = lock.clone();
        // Poison the lock by panicking while holding a write guard.
        let _ = thread::spawn(move || {
            let _guard = lock_clone.write().expect("write");
            panic!("intentional panic to poison the rwlock");
        })
        .join();
        // Both read paths the rest of the codebase uses must still
        // return a usable Policy after the poison.
        let snap = snapshot(&lock);
        assert_eq!(snap.version, "default");
        assert!(snap.scan_unicode);
    }

    /// Sanity: spawn_reload_task does not panic on a fresh runtime. We
    /// cannot actually fire SIGHUP in a unit test (would race the test
    /// harness), but constructing the handler verifies the API surface.
    #[tokio::test(flavor = "current_thread")]
    async fn spawn_does_not_panic() {
        let dir = tempdir().expect("tmp");
        let path = dir.path().join("policy.toml");
        std::fs::write(
            &path,
            r#"
fail_mode = "closed"
scan_unicode = true
version = "test"
"#,
        )
        .expect("write");
        let lock = Arc::new(RwLock::new(Policy::default()));
        spawn_reload_task(lock.clone(), path).expect("spawn");
        // Give the task a moment to register the signal handler.
        tokio::task::yield_now().await;
        let guard = lock.read().expect("read");
        assert_eq!(guard.fail_mode, FailMode::Closed);
    }
}
