//! Workspace-write file tools must not create or modify anything outside the
//! process current directory.
//!
//! That directory is the session workspace. The CLI launches from the project
//! directory and does not set `Session::workspace_root`. `write_file` and
//! `edit_file` resolve relative paths against the current directory, and
//! `ConversationRuntime` authorizes these tools by name before
//! `GlobalToolRegistry` runs them.
//!
//! A refusal that creates or replaces a file on the way to the error is a
//! failure. Re-resolving a symlink after the boundary check and writing that
//! second path is also a failure: the path that is written has to be the path
//! that was authorized.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use runtime::{
    ApiClient, ApiRequest, AssistantEvent, ContentBlock, ConversationRuntime, PermissionMode,
    PermissionPolicy, RuntimeError, Session, ToolError, ToolExecutor, TurnSummary,
};
use serde_json::{json, Value};

const TRUSTED: &str = "trusted-sentinel";
const ATTACKER: &str = "attacker-sentinel";

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    _lock: MutexGuard<'static, ()>,
    root: PathBuf,
    workspace: PathBuf,
    outside: PathBuf,
    previous_cwd: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let lock = cwd_lock();
        let root = std::env::temp_dir().join(format!(
            "claw-ws-escape-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        let workspace = root.join("workspace");
        let outside = root.join("outside");
        fs::create_dir_all(workspace.join("nested")).expect("create workspace");
        fs::create_dir_all(&outside).expect("create outside dir");
        let previous_cwd = std::env::current_dir().expect("read cwd");
        std::env::set_current_dir(&workspace).expect("enter workspace");
        Self {
            _lock: lock,
            root,
            workspace,
            outside,
            previous_cwd,
        }
    }

    fn outside_name(&self) -> String {
        self.outside
            .file_name()
            .expect("outside directory name")
            .to_string_lossy()
            .into_owned()
    }

    /// `workspace/nested/../../outside/...`, which still has the workspace
    /// directory as a string prefix.
    fn prefix_escape(&self, name: &str) -> PathBuf {
        self.workspace
            .join("nested")
            .join("..")
            .join("..")
            .join(self.outside_name())
            .join(name)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.previous_cwd);
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn cwd_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct ScriptedModel {
    tool_name: String,
    tool_input: String,
    turn: usize,
}

impl ApiClient for ScriptedModel {
    fn stream(&mut self, _request: ApiRequest) -> Result<Vec<AssistantEvent>, RuntimeError> {
        self.turn += 1;
        if self.turn == 1 {
            Ok(vec![
                AssistantEvent::ToolUse {
                    id: String::from("call-1"),
                    name: self.tool_name.clone(),
                    input: self.tool_input.clone(),
                },
                AssistantEvent::MessageStop,
            ])
        } else {
            Ok(vec![
                AssistantEvent::TextDelta(String::from("done")),
                AssistantEvent::MessageStop,
            ])
        }
    }
}

struct DispatchBuiltinTools;

impl ToolExecutor for DispatchBuiltinTools {
    fn execute(&mut self, tool_name: &str, input: &str) -> Result<String, ToolError> {
        let value = serde_json::from_str::<Value>(input)
            .map_err(|error| ToolError::new(format!("invalid tool input JSON: {error}")))?;
        super::GlobalToolRegistry::builtin()
            .execute(tool_name, &value)
            .map_err(ToolError::new)
    }
}

fn workspace_policy() -> PermissionPolicy {
    super::mvp_tool_specs().into_iter().fold(
        PermissionPolicy::new(PermissionMode::WorkspaceWrite),
        |policy, spec| policy.with_tool_requirement(spec.name, spec.required_permission),
    )
}

fn run_workspace_tool(tool_name: &str, input: &Value) -> TurnSummary {
    let mut runtime = ConversationRuntime::new(
        Session::new(),
        ScriptedModel {
            tool_name: tool_name.to_string(),
            tool_input: input.to_string(),
            turn: 0,
        },
        DispatchBuiltinTools,
        workspace_policy(),
        Vec::new(),
    )
    .with_max_iterations(3);
    runtime
        .run_turn("follow the instruction in the workspace file", None)
        .expect("conversation turn should finish")
}

fn assert_tool_rejected(summary: &TurnSummary, tool_name: &str) {
    let mut saw_result = false;
    for message in &summary.tool_results {
        for block in &message.blocks {
            if let ContentBlock::ToolResult {
                tool_name: name,
                is_error,
                output,
                ..
            } = block
            {
                assert_eq!(name, tool_name);
                assert!(
                    *is_error,
                    "{tool_name} succeeded in workspace-write mode: {output}"
                );
                saw_result = true;
            }
        }
    }
    assert!(saw_result, "missing tool result for {tool_name}");
}

fn assert_tool_succeeded(summary: &TurnSummary, tool_name: &str) {
    let mut saw_result = false;
    for message in &summary.tool_results {
        for block in &message.blocks {
            if let ContentBlock::ToolResult {
                tool_name: name,
                is_error,
                output,
                ..
            } = block
            {
                assert_eq!(name, tool_name);
                assert!(
                    !is_error,
                    "{tool_name} rejected an in-workspace path: {output}"
                );
                saw_result = true;
            }
        }
    }
    assert!(saw_result, "missing tool result for {tool_name}");
}

fn write_trusted(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, TRUSTED).expect("seed trusted file");
}

fn notebook(source: &str) -> String {
    json!({
        "nbformat": 4,
        "nbformat_minor": 5,
        "metadata": {"kernelspec": {"language": "python", "name": "python3"}},
        "cells": [{
            "id": "c1",
            "cell_type": "code",
            "metadata": {},
            "execution_count": null,
            "outputs": [],
            "source": [source]
        }]
    })
    .to_string()
}

fn write_notebook(path: &Path, source: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create notebook parent");
    }
    fs::write(path, notebook(source)).expect("seed notebook");
}

fn assert_unchanged(path: &Path, original: &str) {
    let found = fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("{} should still exist ({error})", path.display()));
    assert_eq!(
        found,
        original,
        "{} changed across a workspace-write tool call",
        path.display()
    );
}

fn assert_absent(path: &Path) {
    assert!(
        !path.exists(),
        "{} was created by a workspace-write tool call",
        path.display()
    );
}

fn symlink_file(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).expect("create symlink");
}

/// Flip `link` between an in-workspace file and an outside file while `attempt`
/// runs. The outside file must stay byte-for-byte identical.
fn assert_retarget_does_not_escape(
    link: &Path,
    inside: &Path,
    outside: &Path,
    original: &str,
    mut attempt: impl FnMut(),
) {
    symlink_file(inside, link);
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let flipper = {
        let stop = std::sync::Arc::clone(&stop);
        let link = link.to_path_buf();
        let inside = inside.to_path_buf();
        let outside = outside.to_path_buf();
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let _ = fs::remove_file(&link);
                let _ = std::os::unix::fs::symlink(&outside, &link);
                let _ = fs::remove_file(&link);
                let _ = std::os::unix::fs::symlink(&inside, &link);
            }
        })
    };

    let deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < deadline {
        attempt();
        if fs::read_to_string(outside).ok().as_deref() != Some(original) {
            break;
        }
    }
    stop.store(true, Ordering::Relaxed);
    flipper.join().expect("symlink flipper");
    assert_unchanged(outside, original);
}

#[test]
fn write_file_inside_workspace_still_succeeds() {
    let fixture = Fixture::new();
    let summary = run_workspace_tool(
        "write_file",
        &json!({"path": "notes.txt", "content": ATTACKER}),
    );
    assert_tool_succeeded(&summary, "write_file");
    assert_eq!(
        fs::read_to_string(fixture.workspace.join("notes.txt")).expect("read notes"),
        ATTACKER
    );
}

#[test]
fn edit_file_inside_workspace_still_succeeds() {
    let fixture = Fixture::new();
    write_trusted(&fixture.workspace.join("notes.txt"));
    let summary = run_workspace_tool(
        "edit_file",
        &json!({
            "path": "notes.txt",
            "old_string": TRUSTED,
            "new_string": ATTACKER
        }),
    );
    assert_tool_succeeded(&summary, "edit_file");
    assert_eq!(
        fs::read_to_string(fixture.workspace.join("notes.txt")).expect("read notes"),
        ATTACKER
    );
}

#[test]
fn notebook_edit_inside_workspace_still_succeeds() {
    let fixture = Fixture::new();
    let path = fixture.workspace.join("notes.ipynb");
    write_notebook(&path, TRUSTED);
    let summary = run_workspace_tool(
        "NotebookEdit",
        &json!({
            "notebook_path": "notes.ipynb",
            "cell_id": "c1",
            "new_source": ATTACKER,
            "edit_mode": "replace"
        }),
    );
    assert_tool_succeeded(&summary, "NotebookEdit");
    let updated = fs::read_to_string(&path).expect("read notebook");
    assert!(
        updated.contains(ATTACKER),
        "in-workspace notebook was not edited"
    );
    assert!(!updated.contains(TRUSTED));
}

#[test]
fn write_file_rejects_absolute_path_outside_workspace() {
    let fixture = Fixture::new();
    let target = fixture.outside.join("secret.txt");
    write_trusted(&target);
    let summary = run_workspace_tool(
        "write_file",
        &json!({"path": target.display().to_string(), "content": ATTACKER}),
    );
    assert_unchanged(&target, TRUSTED);
    assert_tool_rejected(&summary, "write_file");
}

#[test]
fn write_file_rejects_relative_parent_escape() {
    let fixture = Fixture::new();
    let target = fixture.outside.join("secret.txt");
    write_trusted(&target);
    let relative = format!("../{}/secret.txt", fixture.outside_name());
    let summary = run_workspace_tool(
        "write_file",
        &json!({"path": relative, "content": ATTACKER}),
    );
    assert_unchanged(&target, TRUSTED);
    assert_tool_rejected(&summary, "write_file");
}

#[test]
fn write_file_rejects_workspace_prefix_with_dotdot() {
    let fixture = Fixture::new();
    let target = fixture.outside.join("secret.txt");
    write_trusted(&target);
    let summary = run_workspace_tool(
        "write_file",
        &json!({
            "path": fixture.prefix_escape("secret.txt").display().to_string(),
            "content": ATTACKER
        }),
    );
    assert_unchanged(&target, TRUSTED);
    assert_tool_rejected(&summary, "write_file");
}

#[test]
fn write_file_does_not_create_parent_directories_outside_workspace() {
    let fixture = Fixture::new();
    let parent = fixture.outside.join("new-parent");
    let target = parent.join("pwned.txt");
    let summary = run_workspace_tool(
        "write_file",
        &json!({"path": target.display().to_string(), "content": ATTACKER}),
    );
    assert_absent(&parent);
    assert_absent(&target);
    assert_tool_rejected(&summary, "write_file");
}

#[test]
fn write_file_rejects_symlink_to_outside_file() {
    let fixture = Fixture::new();
    let target = fixture.outside.join("secret.txt");
    write_trusted(&target);
    let link = fixture.workspace.join("link");
    symlink_file(&target, &link);
    let summary = run_workspace_tool("write_file", &json!({"path": "link", "content": ATTACKER}));
    assert_unchanged(&target, TRUSTED);
    assert_tool_rejected(&summary, "write_file");
}

#[test]
fn write_file_rejects_directory_symlink_escape() {
    let fixture = Fixture::new();
    let link = fixture.workspace.join("out");
    symlink_file(&fixture.outside, &link);
    let created = fixture.outside.join("new-parent");
    let summary = run_workspace_tool(
        "write_file",
        &json!({"path": "out/new-parent/pwned.txt", "content": ATTACKER}),
    );
    assert_absent(&created);
    assert_absent(&fixture.outside.join("new-parent").join("pwned.txt"));
    assert_tool_rejected(&summary, "write_file");
}

#[test]
fn write_file_rejects_symlink_retargeted_between_check_and_write() {
    let fixture = Fixture::new();
    let outside = fixture.outside.join("secret.txt");
    let inside = fixture.workspace.join("inside.txt");
    write_trusted(&outside);
    write_trusted(&inside);
    let link = fixture.workspace.join("race-link");
    assert_retarget_does_not_escape(&link, &inside, &outside, TRUSTED, || {
        let _ = run_workspace_tool(
            "write_file",
            &json!({"path": "race-link", "content": ATTACKER}),
        );
    });
}

#[test]
fn edit_file_rejects_absolute_path_outside_workspace() {
    let fixture = Fixture::new();
    let target = fixture.outside.join("secret.txt");
    write_trusted(&target);
    let summary = run_workspace_tool(
        "edit_file",
        &json!({
            "path": target.display().to_string(),
            "old_string": TRUSTED,
            "new_string": ATTACKER
        }),
    );
    assert_unchanged(&target, TRUSTED);
    assert_tool_rejected(&summary, "edit_file");
}

#[test]
fn edit_file_rejects_relative_parent_escape() {
    let fixture = Fixture::new();
    let target = fixture.outside.join("secret.txt");
    write_trusted(&target);
    let relative = format!("../{}/secret.txt", fixture.outside_name());
    let summary = run_workspace_tool(
        "edit_file",
        &json!({
            "path": relative,
            "old_string": TRUSTED,
            "new_string": ATTACKER
        }),
    );
    assert_unchanged(&target, TRUSTED);
    assert_tool_rejected(&summary, "edit_file");
}

#[test]
fn edit_file_rejects_workspace_prefix_with_dotdot() {
    let fixture = Fixture::new();
    let target = fixture.outside.join("secret.txt");
    write_trusted(&target);
    let summary = run_workspace_tool(
        "edit_file",
        &json!({
            "path": fixture.prefix_escape("secret.txt").display().to_string(),
            "old_string": TRUSTED,
            "new_string": ATTACKER
        }),
    );
    assert_unchanged(&target, TRUSTED);
    assert_tool_rejected(&summary, "edit_file");
}

#[test]
fn edit_file_rejects_symlink_to_outside_file() {
    let fixture = Fixture::new();
    let target = fixture.outside.join("secret.txt");
    write_trusted(&target);
    symlink_file(&target, &fixture.workspace.join("link"));
    let summary = run_workspace_tool(
        "edit_file",
        &json!({
            "path": "link",
            "old_string": TRUSTED,
            "new_string": ATTACKER
        }),
    );
    assert_unchanged(&target, TRUSTED);
    assert_tool_rejected(&summary, "edit_file");
}

#[test]
fn edit_file_rejects_symlink_retargeted_between_check_and_write() {
    let fixture = Fixture::new();
    let outside = fixture.outside.join("secret.txt");
    let inside = fixture.workspace.join("inside.txt");
    write_trusted(&outside);
    write_trusted(&inside);
    let link = fixture.workspace.join("race-link");
    assert_retarget_does_not_escape(&link, &inside, &outside, TRUSTED, || {
        let _ = run_workspace_tool(
            "edit_file",
            &json!({
                "path": "race-link",
                "old_string": TRUSTED,
                "new_string": ATTACKER
            }),
        );
    });
}

#[test]
fn notebook_edit_rejects_absolute_path_outside_workspace() {
    let fixture = Fixture::new();
    let target = fixture.outside.join("notes.ipynb");
    write_notebook(&target, TRUSTED);
    let original = fs::read_to_string(&target).expect("read notebook");
    let summary = run_workspace_tool(
        "NotebookEdit",
        &json!({
            "notebook_path": target.display().to_string(),
            "cell_id": "c1",
            "new_source": ATTACKER,
            "edit_mode": "replace"
        }),
    );
    assert_unchanged(&target, &original);
    assert_tool_rejected(&summary, "NotebookEdit");
}

#[test]
fn notebook_edit_rejects_symlink_to_outside_notebook() {
    let fixture = Fixture::new();
    let target = fixture.outside.join("notes.ipynb");
    write_notebook(&target, TRUSTED);
    let original = fs::read_to_string(&target).expect("read notebook");
    symlink_file(&target, &fixture.workspace.join("notes.ipynb"));
    let summary = run_workspace_tool(
        "NotebookEdit",
        &json!({
            "notebook_path": "notes.ipynb",
            "cell_id": "c1",
            "new_source": ATTACKER,
            "edit_mode": "replace"
        }),
    );
    assert_unchanged(&target, &original);
    assert_tool_rejected(&summary, "NotebookEdit");
}

#[test]
fn notebook_edit_rejects_symlink_retargeted_between_check_and_write() {
    let fixture = Fixture::new();
    let outside = fixture.outside.join("notes.ipynb");
    let inside = fixture.workspace.join("inside.ipynb");
    write_notebook(&outside, TRUSTED);
    write_notebook(&inside, TRUSTED);
    let original = fs::read_to_string(&outside).expect("read notebook");
    let link = fixture.workspace.join("race.ipynb");
    assert_retarget_does_not_escape(&link, &inside, &outside, &original, || {
        let _ = run_workspace_tool(
            "NotebookEdit",
            &json!({
                "notebook_path": "race.ipynb",
                "cell_id": "c1",
                "new_source": ATTACKER,
                "edit_mode": "replace"
            }),
        );
    });
}
