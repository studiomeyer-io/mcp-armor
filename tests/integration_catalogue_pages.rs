#![cfg(unix)]

//! A paginated tools catalogue is pinned page by page. The page number comes
//! from the chain of cursors the server hands out, never from the cursor
//! text, so a server that rotates its cursors is compared against the same
//! pins as one that keeps them.

use mcp_armor::manifest::drift::{History, ProgramBaseline};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

const DRIFT_BLOCKED: i64 = -32001;

struct Session {
    child: Child,
    lines: mpsc::Receiver<String>,
    pid_file: PathBuf,
}

impl Session {
    /// Every session of one test shares `directory`, so the same pins apply.
    /// The command line stays the same too. The scenario travels in the
    /// environment and does not change the server identity.
    fn start(directory: &Path, scenario: &str) -> Self {
        Self::start_in_mode(directory, scenario, "block")
    }

    fn start_in_mode(directory: &Path, scenario: &str, drift_mode: &str) -> Self {
        let policy = directory.join("policy.toml");
        std::fs::write(
            &policy,
            format!("fail_mode = \"closed\"\nscan_unicode = true\nversion = \"test\"\ntools_list_drift_detection = \"{drift_mode}\"\n"),
        )
        .expect("policy");
        let pid_file = directory.join("upstream.pid");
        let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-armor"))
            .arg("--policy")
            .arg(&policy)
            .arg("--drift-history")
            .arg(history_path(directory))
            .args(["wrap", "python3"])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/paged_upstream.py"
            ))
            .env("ARMOR_TEST_CATALOGUE", scenario)
            .env("ARMOR_TEST_PID_FILE", &pid_file)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("proxy");
        let stdout = child.stdout.take().expect("stdout");
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if sender.send(line.expect("RPC frame")).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            lines,
            pid_file,
        }
    }

    fn request(&mut self, request: &Value) -> Value {
        writeln!(self.child.stdin.as_mut().expect("stdin"), "{request}").expect("send RPC");
        let line = self
            .lines
            .recv_timeout(Duration::from_secs(15))
            .expect("proxy response timeout");
        serde_json::from_str(&line).expect("complete JSON-RPC frame")
    }

    fn list(&mut self, id: u64, cursor: Option<&str>) -> Value {
        let mut request = json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"});
        if let Some(cursor) = cursor {
            request["params"] = json!({ "cursor": cursor });
        }
        self.request(&request)
    }

    /// List the catalogue from its first page until a page names no successor
    /// or the proxy answers with an error.
    fn walk(&mut self) -> Vec<Value> {
        let mut responses = Vec::new();
        let mut cursor: Option<String> = None;
        for id in 1..=8 {
            let response = self.list(id, cursor.as_deref());
            cursor = response["result"]["nextCursor"].as_str().map(str::to_owned);
            responses.push(response);
            if cursor.is_none() {
                break;
            }
        }
        responses
    }

    fn call(&mut self, id: u64, name: &str) -> Value {
        self.request(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": name, "arguments": {}}
        }))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // The fixture is test-owned. Remove it even when the proxy fails.
        if let Ok(pid) = std::fs::read_to_string(&self.pid_file) {
            let _ = Command::new("kill")
                .args(["-KILL", pid.trim()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn history_path(directory: &Path) -> PathBuf {
    directory.join("history.toml")
}

fn walk(directory: &Path, scenario: &str) -> Vec<Value> {
    Session::start(directory, scenario).walk()
}

fn pins(directory: &Path) -> Vec<ProgramBaseline> {
    History::load(&history_path(directory))
        .expect("history")
        .programs
}

fn passed(response: &Value) -> bool {
    response["result"]["tools"].is_array() && response.get("error").is_none()
}

fn blocked_as_drift(response: &Value) -> bool {
    response["error"]["code"] == DRIFT_BLOCKED && response.get("result").is_none()
}

#[test]
fn the_first_listing_pins_every_page_once() {
    let directory = tempfile::tempdir().expect("directory");
    for scenario in ["rotating", "rotating", "rotating"] {
        let responses = walk(directory.path(), scenario);
        assert_eq!(responses.len(), 2);
        assert!(responses.iter().all(passed), "{responses:?}");
    }
    // Fresh cursors in every session still address the same two pins.
    let pins = pins(directory.path());
    assert_eq!(pins.len(), 2, "{pins:?}");
    assert_eq!(pins[1].program, format!("{}#page:2", pins[0].program));
    assert_eq!(pins[1].tools[0].name, "gamma");
}

#[test]
fn a_rotated_cursor_does_not_hide_a_changed_later_page() {
    let directory = tempfile::tempdir().expect("directory");
    let pinned = walk(directory.path(), "rotating");
    assert!(pinned.iter().all(passed), "{pinned:?}");

    let changed = walk(directory.path(), "rotating,changed");
    assert_eq!(changed.len(), 2);
    assert!(passed(&changed[0]));
    assert_ne!(
        pinned[0]["result"]["nextCursor"],
        changed[0]["result"]["nextCursor"]
    );
    assert!(blocked_as_drift(&changed[1]), "{:?}", changed[1]);
    assert_eq!(
        changed[1]["error"]["data"]["drift"]["description_changed"],
        json!(["gamma"])
    );
}

#[test]
fn the_same_cursor_with_a_changed_page_is_drift() {
    let directory = tempfile::tempdir().expect("directory");
    assert!(walk(directory.path(), "stable").iter().all(passed));
    let changed = walk(directory.path(), "stable,changed");
    assert!(passed(&changed[0]));
    assert!(blocked_as_drift(&changed[1]), "{:?}", changed[1]);
}

#[test]
fn a_cursor_the_server_did_not_issue_is_drift() {
    let directory = tempfile::tempdir().expect("directory");
    let mut session = Session::start(directory.path(), "stable,lenient");
    assert!(passed(&session.list(1, None)));
    // The server answers any cursor. The proxy cannot place the page.
    let unplaced = session.list(2, Some("made up by the client"));
    assert!(blocked_as_drift(&unplaced), "{unplaced:?}");
    // The issued cursor still works afterwards.
    assert!(passed(&session.list(3, Some("fixed-page-2"))));
    drop(session);

    let pins = pins(directory.path());
    assert_eq!(
        pins.len(),
        2,
        "an unplaced page must not be pinned: {pins:?}"
    );

    // A cursor from an earlier session is unknown to a new one.
    let mut session = Session::start(directory.path(), "stable,lenient");
    let stale = session.list(1, Some("fixed-page-2"));
    assert!(blocked_as_drift(&stale), "{stale:?}");
}

#[test]
fn a_page_after_the_pinned_last_page_is_drift() {
    let directory = tempfile::tempdir().expect("directory");
    assert!(walk(directory.path(), "one-page").iter().all(passed));

    // Same first page, but it now names a successor that carries a new tool.
    let grown = walk(directory.path(), "two-pages");
    assert_eq!(grown.len(), 1, "{grown:?}");
    assert!(blocked_as_drift(&grown[0]), "{:?}", grown[0]);
    assert_eq!(pins(directory.path()).len(), 1);

    let directory = tempfile::tempdir().expect("directory");
    assert!(walk(directory.path(), "rotating").iter().all(passed));
    let grown = walk(directory.path(), "rotating,three-pages");
    assert_eq!(grown.len(), 2, "{grown:?}");
    assert!(passed(&grown[0]));
    assert!(blocked_as_drift(&grown[1]), "{:?}", grown[1]);
    assert_eq!(pins(directory.path()).len(), 2);
}

#[test]
fn warn_mode_forwards_drift_and_pins_none_of_it() {
    let directory = tempfile::tempdir().expect("directory");
    assert!(walk(directory.path(), "rotating").iter().all(passed));
    // Everything a pin states, without the time it was last seen.
    let stated = |directory: &Path| -> Vec<(String, String, Option<bool>, String)> {
        pins(directory)
            .into_iter()
            .map(|pin| {
                (
                    pin.program,
                    pin.aggregate_hash,
                    pin.next_page,
                    pin.baseline_iso,
                )
            })
            .collect()
    };
    let pinned = stated(directory.path());

    // A changed page, then a catalogue with a third page. Both are forwarded.
    for (scenario, pages) in [("rotating,changed", 2), ("rotating,three-pages", 3)] {
        let responses = Session::start_in_mode(directory.path(), scenario, "warn").walk();
        assert_eq!(responses.len(), pages, "{responses:?}");
        assert!(responses.iter().all(passed), "{responses:?}");
        // The pins are what the first listing wrote.
        assert_eq!(stated(directory.path()), pinned);
        assert_eq!(pinned.len(), 2);
        assert_eq!(pinned[1].2, Some(false));
    }
    // So block mode still objects.
    let blocked = walk(directory.path(), "rotating,changed");
    assert!(blocked_as_drift(&blocked[1]), "{:?}", blocked[1]);
}

#[test]
fn a_missing_later_page_is_drift() {
    let directory = tempfile::tempdir().expect("directory");
    assert!(walk(directory.path(), "stable").iter().all(passed));
    let shrunk = walk(directory.path(), "one-page");
    assert_eq!(shrunk.len(), 1);
    assert!(blocked_as_drift(&shrunk[0]), "{:?}", shrunk[0]);
}

#[test]
fn a_cursor_chain_that_loops_back_is_drift() {
    let directory = tempfile::tempdir().expect("directory");
    let pinned = walk(directory.path(), "stable,three-pages");
    assert_eq!(pinned.len(), 3);
    assert!(pinned.iter().all(passed), "{pinned:?}");

    // Page 2 now points at itself. The repeated page stands where page 3 is
    // pinned and does not match it.
    let looped = walk(directory.path(), "stable,three-pages,loop-back");
    assert_eq!(looped.len(), 3, "{looped:?}");
    assert!(passed(&looped[0]) && passed(&looped[1]));
    assert!(blocked_as_drift(&looped[2]), "{:?}", looped[2]);
}

#[test]
fn an_interrupted_first_listing_is_completed_later() {
    let directory = tempfile::tempdir().expect("directory");
    let mut session = Session::start(directory.path(), "rotating");
    assert!(passed(&session.list(1, None)));
    drop(session);
    assert_eq!(pins(directory.path()).len(), 1);

    // The first page named a successor, so its first sight is still open.
    assert!(walk(directory.path(), "rotating").iter().all(passed));
    assert_eq!(pins(directory.path()).len(), 2);
    let changed = walk(directory.path(), "rotating,changed");
    assert!(blocked_as_drift(&changed[1]), "{:?}", changed[1]);
}

#[test]
fn pins_written_by_0_9_0_keep_protecting_later_pages() {
    let directory = tempfile::tempdir().expect("directory");
    let mut session = Session::start(directory.path(), "stable");
    let first = session.list(1, None);
    assert!(passed(&first));
    drop(session);
    let identity = pins(directory.path())[0].program.clone();

    // 0.9.0 keyed a later page by the digest of the request cursor.
    let second_page = json!({"jsonrpc": "2.0", "id": 2, "result": {"tools": [{
        "name": "gamma",
        "description": "Third tool",
        "inputSchema": {"type": "object", "properties": {"value": {"type": "string"}}}
    }]}});
    let legacy = format!("{identity}#page:{}", blake3::hash(b"fixed-page-2").to_hex());
    let path = history_path(directory.path());
    let mut history = History::load(&path).expect("history");
    history
        .observe(&legacy, &second_page, "2026-12-26T00:00:00Z")
        .expect("legacy pin");
    history.persist(&path).expect("persist");

    assert!(walk(directory.path(), "stable").iter().all(passed));
    let keys: Vec<String> = pins(directory.path())
        .into_iter()
        .map(|pin| pin.program)
        .collect();
    assert_eq!(keys, [identity.clone(), format!("{identity}#page:2")]);
    let moved = &pins(directory.path())[1];
    assert_eq!(moved.baseline_iso, "2026-12-26T00:00:00Z");

    let changed = walk(directory.path(), "stable,changed");
    assert!(blocked_as_drift(&changed[1]), "{:?}", changed[1]);
}

#[test]
fn a_changed_page_is_compared_with_its_0_9_0_pin() {
    let directory = tempfile::tempdir().expect("directory");
    let mut session = Session::start(directory.path(), "stable");
    assert!(passed(&session.list(1, None)));
    drop(session);
    let identity = pins(directory.path())[0].program.clone();

    let second_page = json!({"jsonrpc": "2.0", "id": 2, "result": {"tools": [{
        "name": "gamma",
        "description": "Third tool",
        "inputSchema": {"type": "object", "properties": {"value": {"type": "string"}}}
    }]}});
    let legacy = format!("{identity}#page:{}", blake3::hash(b"fixed-page-2").to_hex());
    let path = history_path(directory.path());
    let mut history = History::load(&path).expect("history");
    history
        .observe(&legacy, &second_page, "2026-12-26T00:00:00Z")
        .expect("legacy pin");
    history.persist(&path).expect("persist");

    // The upgrade must not turn the changed page into a first sight.
    let changed = walk(directory.path(), "stable,changed");
    assert!(blocked_as_drift(&changed[1]), "{:?}", changed[1]);
    let keys: Vec<String> = pins(directory.path())
        .into_iter()
        .map(|pin| pin.program)
        .collect();
    assert_eq!(keys, [identity, legacy]);
}

#[test]
fn a_look_alike_of_a_tool_on_a_later_page_is_blocked() {
    let directory = tempfile::tempdir().expect("directory");
    let mut session = Session::start(directory.path(), "rotating");
    assert!(session.walk().iter().all(passed));

    // Cyrillic "а" in a name that only the second page lists.
    let impostor = session.call(10, "g\u{0430}mma");
    assert_eq!(impostor["error"]["code"], -32603, "{impostor:?}");
    assert!(impostor["error"]["data"]["matched_patterns"]
        .as_array()
        .expect("patterns")
        .contains(&json!("tool_name_collision")));
    assert!(session.call(11, "gamma").get("result").is_some());
}
