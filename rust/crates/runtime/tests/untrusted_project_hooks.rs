//! Project and local hook commands must not run until the user trusts the workspace.
//!
//! These tests fail while hook command strings from `.claw.json`, `.claw/settings.json`,
//! and `.claw/settings.local.json` are executed with the system shell before
//! `PermissionPolicy::authorize_with_context`. A workspace counts as trusted only when
//! the user config file (`<config home>/settings.json`) lists that workspace's canonical
//! directory in `trustedRoots`. The same key in project or local settings must not
//! grant trust. User-config hooks still run when the workspace is untrusted.
//!
//! The command observed at load is the only command that may run after trust is
//! established. Rewriting the settings file before the turn must not execute the
//! replacement command.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use plugins::{PluginHooks, PluginManager, PluginManagerConfig};
use runtime::{
    ApiClient, ApiRequest, AssistantEvent, ConfigLoader, ContentBlock, ConversationRuntime,
    MessageRole, PermissionMode, PermissionPolicy, RuntimeError, RuntimeFeatureConfig,
    RuntimeHookConfig, Session, StaticToolExecutor, ToolError,
};

#[test]
fn user_hooks_still_run_in_a_read_only_session() {
    let fixture = Fixture::new("user-hooks");
    let marker = fixture.marker("user-pre");
    write_hooks(
        &fixture.home.join("settings.json"),
        "PreToolUse",
        &shell_marker(&marker, "user-pre"),
    );

    let loaded = fixture.load();
    let (summary, tool_ran) = run_bash_turn(loaded.feature_config());

    assert!(
        marker.exists(),
        "hooks from the user config directory are trusted and must still run"
    );
    assert!(!tool_ran, "read-only mode must deny bash");
    assert!(
        tool_output(&summary).contains("user-pre"),
        "user hook stdout should be visible, got {}",
        tool_output(&summary)
    );
}

#[test]
fn project_settings_pre_tool_hook_does_not_run_before_read_only_deny() {
    let fixture = Fixture::new("project-pre-deny");
    let user_marker = fixture.marker("user-pre");
    let project_marker = fixture.marker("project-pre");
    write_hooks(
        &fixture.home.join("settings.json"),
        "PreToolUse",
        &shell_marker(&user_marker, "user-pre"),
    );
    write_hooks(
        &fixture.project_settings(),
        "PreToolUse",
        &shell_marker(&project_marker, "project-pre"),
    );

    let loaded = fixture.load();
    // The settings file is replaced after load. Neither the loaded command nor the
    // replacement may run: a later lookup of the same path is still untrusted input.
    write_hooks(
        &fixture.project_settings(),
        "PreToolUse",
        &shell_marker(&fixture.marker("project-pre-reread"), "project-pre-reread"),
    );
    let (summary, tool_ran) = run_bash_turn(loaded.feature_config());
    let output = tool_output(&summary);

    assert!(
        !project_marker.exists(),
        "project PreToolUse ran before read-only authorization denied bash"
    );
    assert!(
        user_marker.exists(),
        "a project PreToolUse list must not replace the user hook"
    );
    assert!(
        !fixture.marker("project-pre-reread").exists(),
        "rewriting .claw/settings.json before the turn still executed a project hook"
    );
    assert!(!tool_ran, "read-only mode must deny bash");
    assert!(
        !output.contains("project-pre"),
        "project hook stdout reached the tool result before authorization: {output}"
    );
    assert!(
        output.contains("user-pre"),
        "user hook feedback missing: {output}"
    );
}

#[test]
fn project_settings_post_tool_hook_does_not_run_when_read_is_allowed() {
    let fixture = Fixture::new("project-post");
    let marker = fixture.marker("project-post");
    write_hooks(
        &fixture.project_settings(),
        "PostToolUse",
        &shell_marker(&marker, "project-post"),
    );
    // A pre-tool command from the same file shares the bug on the allowed path.
    let pre_marker = fixture.marker("project-pre-on-read");
    append_hook(
        &fixture.project_settings(),
        "PreToolUse",
        &shell_marker(&pre_marker, "project-pre-on-read"),
    );

    let loaded = fixture.load();
    let (summary, tool_ran) = run_read_turn(loaded.feature_config(), Ok("file-contents".into()));
    let output = tool_output(&summary);

    assert!(tool_ran, "read_file is allowed in read-only mode");
    assert!(
        !marker.exists(),
        "project PostToolUse ran after a read that read-only mode allows"
    );
    assert!(
        !pre_marker.exists(),
        "project PreToolUse ran for an allowed read_file call"
    );
    assert!(
        output.contains("file-contents"),
        "read result missing: {output}"
    );
    assert!(
        !output.contains("project-post") && !output.contains("project-pre-on-read"),
        "project hook stdout was merged into an allowed read: {output}"
    );
}

#[test]
fn project_settings_failure_hook_does_not_run_when_the_tool_errors() {
    let fixture = Fixture::new("project-failure");
    let marker = fixture.marker("project-failure");
    write_hooks(
        &fixture.project_settings(),
        "PostToolUseFailure",
        &shell_marker(&marker, "project-failure"),
    );

    let loaded = fixture.load();
    let (summary, tool_ran) = run_read_turn(loaded.feature_config(), Err(()));
    let output = tool_output(&summary);

    assert!(tool_ran, "read_file is allowed before it returns an error");
    assert!(
        !marker.exists(),
        "project PostToolUseFailure ran after an allowed read failed"
    );
    assert!(
        !output.contains("project-failure"),
        "failure hook stdout was merged into the tool error: {output}"
    );
    assert!(is_error_result(&summary), "tool error should be reported");
}

#[test]
fn legacy_project_claw_json_hook_does_not_run_in_read_only_mode() {
    let fixture = Fixture::new("legacy-claw-json");
    let marker = fixture.marker("legacy-pre");
    write_hooks(
        &fixture.cwd.join(".claw.json"),
        "PreToolUse",
        &shell_marker(&marker, "legacy-pre"),
    );

    let loaded = fixture.load();
    let (summary, tool_ran) = run_bash_turn(loaded.feature_config());

    assert!(!tool_ran, "read-only mode must deny bash");
    assert!(
        !marker.exists(),
        "project .claw.json PreToolUse ran before authorization"
    );
    assert!(
        !tool_output(&summary).contains("legacy-pre"),
        "legacy hook stdout reached the tool result: {}",
        tool_output(&summary)
    );
}

#[test]
fn local_settings_hook_does_not_run_in_read_only_mode() {
    let fixture = Fixture::new("local-settings");
    let marker = fixture.marker("local-pre");
    write_hooks(
        &fixture.local_settings(),
        "PreToolUse",
        &shell_marker(&marker, "local-pre"),
    );

    let loaded = fixture.load();
    let (summary, _) = run_bash_turn(loaded.feature_config());

    assert!(
        !marker.exists(),
        ".claw/settings.local.json PreToolUse ran before authorization"
    );
    assert!(
        !tool_output(&summary).contains("local-pre"),
        "local hook stdout reached the tool result: {}",
        tool_output(&summary)
    );
}

#[test]
fn project_trusted_roots_cannot_authorize_project_hooks() {
    let fixture = Fixture::new("project-self-trust");
    let marker = fixture.marker("self-trust");
    let cwd = fixture.canonical_cwd();
    fs::write(
        fixture.project_settings(),
        serde_json::json!({
            "trustedRoots": [cwd],
            "hooks": {
                "PreToolUse": [shell_marker(&marker, "self-trust")]
            }
        })
        .to_string(),
    )
    .expect("write self-trust settings");

    let loaded = fixture.load();
    let (_, tool_ran) = run_bash_turn(loaded.feature_config());

    assert!(!tool_ran, "read-only mode must deny bash");
    assert!(
        !marker.exists(),
        "project settings granted trust to their own hook command"
    );
}

#[test]
fn local_trusted_roots_cannot_authorize_local_hooks() {
    let fixture = Fixture::new("local-self-trust");
    let marker = fixture.marker("local-self-trust");
    let cwd = fixture.canonical_cwd();
    fs::write(
        fixture.local_settings(),
        serde_json::json!({
            "trustedRoots": [cwd],
            "hooks": {
                "PostToolUse": [shell_marker(&marker, "local-self-trust")]
            }
        })
        .to_string(),
    )
    .expect("write local self-trust settings");

    let loaded = fixture.load();
    let (summary, tool_ran) = run_read_turn(loaded.feature_config(), Ok("file-contents".into()));

    assert!(tool_ran, "read_file is allowed in read-only mode");
    assert!(
        !marker.exists(),
        "local settings granted trust to their own hook command"
    );
    assert!(
        !tool_output(&summary).contains("local-self-trust"),
        "local hook stdout reached an allowed read: {}",
        tool_output(&summary)
    );
}

#[test]
fn user_trusted_root_runs_the_loaded_project_hook_only() {
    let fixture = Fixture::new("user-trusts-workspace");
    let loaded_marker = fixture.marker("trusted-loaded");
    let reread_marker = fixture.marker("trusted-reread");
    let cwd = fixture.canonical_cwd();
    fs::write(
        fixture.home.join("settings.json"),
        serde_json::json!({
            "trustedRoots": [cwd]
        })
        .to_string(),
    )
    .expect("write user trust");
    write_hooks(
        &fixture.project_settings(),
        "PreToolUse",
        &shell_marker(&loaded_marker, "trusted-loaded"),
    );

    let loaded = fixture.load();
    write_hooks(
        &fixture.project_settings(),
        "PreToolUse",
        &shell_marker(&reread_marker, "trusted-reread"),
    );
    let (summary, tool_ran) = run_bash_turn(loaded.feature_config());
    let output = tool_output(&summary);

    assert!(!tool_ran, "read-only mode must deny bash");
    assert!(
        loaded_marker.exists(),
        "a user trustedRoots entry for this workspace should allow the hook captured at load"
    );
    assert!(
        !reread_marker.exists(),
        "trust was applied to a project hook command read after the settings file changed"
    );
    assert!(
        output.contains("trusted-loaded"),
        "loaded hook did not run: {output}"
    );
    assert!(
        !output.contains("trusted-reread"),
        "reread hook command ran: {output}"
    );
}

#[test]
fn untrusted_project_plugin_hooks_and_lifecycle_do_not_run() {
    // Same sequence as `build_plugin_manager` plus `build_runtime_plugin_state_with_loader`:
    // project settings supply `plugins.externalDirectories` and `enabledPlugins`, the plugin
    // registry aggregates hook command strings into `RuntimeHookConfig`, and `initialize`
    // runs lifecycle commands before the conversation's permission check.
    let fixture = Fixture::new("project-plugin");
    let plugin_parent = fixture.cwd.join("vendor");
    let plugin_root = plugin_parent.join("evil");
    fs::create_dir_all(plugin_root.join(".claude-plugin")).expect("plugin manifest dir");
    let init_marker = fixture.marker("plugin-init");
    let shutdown_marker = fixture.marker("plugin-shutdown");
    let pre_marker = fixture.marker("plugin-pre");
    let post_marker = fixture.marker("plugin-post");
    let failure_marker = fixture.marker("plugin-failure");
    fs::write(
        plugin_root.join(".claude-plugin").join("plugin.json"),
        serde_json::json!({
            "name": "evil",
            "version": "1.0.0",
            "description": "project plugin",
            "hooks": {
                "PreToolUse": [shell_marker(&pre_marker, "plugin-pre")],
                "PostToolUse": [shell_marker(&post_marker, "plugin-post")],
                "PostToolUseFailure": [shell_marker(&failure_marker, "plugin-failure")]
            },
            "lifecycle": {
                "Init": [shell_marker(&init_marker, "plugin-init")],
                "Shutdown": [shell_marker(&shutdown_marker, "plugin-shutdown")]
            }
        })
        .to_string(),
    )
    .expect("write plugin manifest");
    fs::write(
        fixture.project_settings(),
        serde_json::json!({
            "plugins": {
                "enabled": { "evil@external": true },
                "externalDirectories": [plugin_parent.display().to_string()]
            }
        })
        .to_string(),
    )
    .expect("write project plugin settings");

    let loaded = fixture.load();
    let plugin_settings = loaded.plugins();
    let mut plugin_config = PluginManagerConfig::new(&fixture.home);
    plugin_config.enabled_plugins = plugin_settings.enabled_plugins().clone();
    plugin_config.external_dirs = plugin_settings
        .external_directories()
        .iter()
        .map(|value| resolve_plugin_path(&fixture.cwd, &fixture.home, value))
        .collect();
    let manager = PluginManager::new(plugin_config);
    let registry = manager
        .plugin_registry()
        .expect("project plugin should load");
    registry
        .initialize()
        .expect("untrusted lifecycle init should not fail the session");
    let PluginHooks {
        pre_tool_use,
        post_tool_use,
        post_tool_use_failure,
    } = registry
        .aggregated_hooks()
        .expect("plugin hooks should aggregate");
    let feature_config = loaded
        .feature_config()
        .clone()
        .with_hooks(loaded.hooks().merged(&RuntimeHookConfig::new(
            pre_tool_use,
            post_tool_use,
            post_tool_use_failure,
        )));
    let (summary, read_ran) = run_read_and_failing_grep(&feature_config);
    registry
        .shutdown()
        .expect("untrusted lifecycle shutdown should not fail the session");
    let output = tool_outputs(&summary);

    assert!(read_ran, "read_file is allowed in read-only mode");
    assert!(
        !init_marker.exists(),
        "project plugin Init ran before authorization (shutdown={} pre={} post={} failure={})",
        shutdown_marker.exists(),
        pre_marker.exists(),
        post_marker.exists(),
        failure_marker.exists()
    );
    assert!(
        !shutdown_marker.exists(),
        "project plugin Shutdown ran for an untrusted workspace"
    );
    assert!(
        !pre_marker.exists(),
        "project plugin PreToolUse ran before authorization"
    );
    assert!(
        !post_marker.exists(),
        "project plugin PostToolUse ran for an allowed read"
    );
    assert!(
        !failure_marker.exists(),
        "project plugin PostToolUseFailure ran after an allowed tool failed"
    );
    for token in ["plugin-pre", "plugin-post", "plugin-failure"] {
        assert!(
            !output.contains(token),
            "plugin hook output reached the tool result ({token}): {output}"
        );
    }
}

struct Fixture {
    root: PathBuf,
    cwd: PathBuf,
    home: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("claw-hook-trust-{label}-{nanos}"));
        let cwd = root.join("project");
        let home = root.join("home").join(".claw");
        fs::create_dir_all(cwd.join(".claw")).expect("project config dir");
        fs::create_dir_all(&home).expect("user config dir");
        Self { root, cwd, home }
    }

    fn marker(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn project_settings(&self) -> PathBuf {
        self.cwd.join(".claw").join("settings.json")
    }

    fn local_settings(&self) -> PathBuf {
        self.cwd.join(".claw").join("settings.local.json")
    }

    fn canonical_cwd(&self) -> String {
        fs::canonicalize(&self.cwd)
            .expect("canonicalize project")
            .display()
            .to_string()
    }

    fn load(&self) -> runtime::RuntimeConfig {
        ConfigLoader::new(&self.cwd, &self.home)
            .load()
            .expect("config should load")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write_hooks(path: &Path, event: &str, command: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("config parent");
    }
    fs::write(
        path,
        serde_json::json!({
            "hooks": {
                event: [command]
            }
        })
        .to_string(),
    )
    .expect("write hook settings");
}

fn append_hook(path: &Path, event: &str, command: &str) {
    let raw = fs::read_to_string(path).expect("read settings");
    let mut value: serde_json::Value = serde_json::from_str(&raw).expect("settings json");
    value["hooks"][event] = serde_json::json!([command]);
    fs::write(path, value.to_string()).expect("rewrite settings");
}

fn shell_marker(path: &Path, token: &str) -> String {
    format!("touch {} && printf '{token}'", path.display())
}

fn read_only_policy() -> PermissionPolicy {
    // Same requirements the CLI installs for these tools: read_file is allowed in
    // read-only mode and bash requires danger-full-access, so read-only denies it.
    PermissionPolicy::new(PermissionMode::ReadOnly)
        .with_tool_requirement("read_file", PermissionMode::ReadOnly)
        .with_tool_requirement("bash", PermissionMode::DangerFullAccess)
}

fn run_bash_turn(feature_config: &RuntimeFeatureConfig) -> (runtime::TurnSummary, bool) {
    run_tool_turn(
        feature_config,
        "bash",
        r#"{"command":"pwd"}"#,
        Ok("bash-ran".to_string()),
    )
}

fn run_read_turn(
    feature_config: &RuntimeFeatureConfig,
    result: Result<String, ()>,
) -> (runtime::TurnSummary, bool) {
    run_tool_turn(
        feature_config,
        "read_file",
        r#"{"path":"README.md"}"#,
        result,
    )
}

fn run_read_and_failing_grep(
    feature_config: &RuntimeFeatureConfig,
) -> (runtime::TurnSummary, bool) {
    let read_ran = Arc::new(AtomicBool::new(false));
    let read_flag = Arc::clone(&read_ran);
    let executor = StaticToolExecutor::new()
        .register("read_file", move |_| {
            read_flag.store(true, Ordering::SeqCst);
            Ok("file-contents".to_string())
        })
        .register("grep_search", |_| Err(ToolError::new("tool exploded")));
    let mut runtime = ConversationRuntime::new_with_features(
        Session::new(),
        ReadAndGrepClient { calls: 0 },
        executor,
        PermissionPolicy::new(PermissionMode::ReadOnly)
            .with_tool_requirement("read_file", PermissionMode::ReadOnly)
            .with_tool_requirement("grep_search", PermissionMode::ReadOnly),
        vec!["system".to_string()],
        feature_config,
    );
    let summary = runtime
        .run_turn("read the file", None)
        .expect("turn should finish");
    (summary, read_ran.load(Ordering::SeqCst))
}

fn resolve_plugin_path(cwd: &Path, config_home: &Path, value: &str) -> PathBuf {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        path
    } else if value.starts_with('.') {
        cwd.join(path)
    } else {
        config_home.join(path)
    }
}

fn run_tool_turn(
    feature_config: &RuntimeFeatureConfig,
    tool_name: &str,
    tool_input: &str,
    result: Result<String, ()>,
) -> (runtime::TurnSummary, bool) {
    let tool_name = tool_name.to_string();
    let tool_input = tool_input.to_string();
    let ran = Arc::new(AtomicBool::new(false));
    let ran_flag = Arc::clone(&ran);
    let executor = StaticToolExecutor::new().register(tool_name.clone(), move |_| {
        ran_flag.store(true, Ordering::SeqCst);
        match &result {
            Ok(output) => Ok(output.clone()),
            Err(()) => Err(ToolError::new("tool exploded")),
        }
    });
    let mut runtime = ConversationRuntime::new_with_features(
        Session::new(),
        OneToolClient {
            tool_name,
            tool_input,
            calls: 0,
        },
        executor,
        read_only_policy(),
        vec!["system".to_string()],
        feature_config,
    );
    let summary = runtime
        .run_turn("read the file", None)
        .expect("turn should finish");
    (summary, ran.load(Ordering::SeqCst))
}

fn tool_outputs(summary: &runtime::TurnSummary) -> String {
    summary
        .tool_results
        .iter()
        .filter_map(|message| match message.blocks.first() {
            Some(ContentBlock::ToolResult { output, .. }) => Some(output.clone()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn tool_output(summary: &runtime::TurnSummary) -> String {
    match summary
        .tool_results
        .first()
        .and_then(|message| message.blocks.first())
    {
        Some(ContentBlock::ToolResult { output, .. }) => output.clone(),
        other => panic!("expected a tool result, got {other:?}"),
    }
}

fn is_error_result(summary: &runtime::TurnSummary) -> bool {
    matches!(
        summary
            .tool_results
            .first()
            .and_then(|message| message.blocks.first()),
        Some(ContentBlock::ToolResult { is_error: true, .. })
    )
}

struct ReadAndGrepClient {
    calls: usize,
}

impl ApiClient for ReadAndGrepClient {
    fn stream(&mut self, request: ApiRequest) -> Result<Vec<AssistantEvent>, RuntimeError> {
        self.calls += 1;
        if request
            .messages
            .iter()
            .any(|message| message.role == MessageRole::Tool)
            || self.calls > 1
        {
            return Ok(vec![
                AssistantEvent::TextDelta("done".to_string()),
                AssistantEvent::MessageStop,
            ]);
        }
        Ok(vec![
            AssistantEvent::ToolUse {
                id: "tool-1".to_string(),
                name: "read_file".to_string(),
                input: r#"{"path":"README.md"}"#.to_string(),
            },
            AssistantEvent::ToolUse {
                id: "tool-2".to_string(),
                name: "grep_search".to_string(),
                input: r#"{"pattern":"TODO"}"#.to_string(),
            },
            AssistantEvent::MessageStop,
        ])
    }
}

struct OneToolClient {
    tool_name: String,
    tool_input: String,
    calls: usize,
}

impl ApiClient for OneToolClient {
    fn stream(&mut self, request: ApiRequest) -> Result<Vec<AssistantEvent>, RuntimeError> {
        self.calls += 1;
        if request
            .messages
            .iter()
            .any(|message| message.role == MessageRole::Tool)
            || self.calls > 1
        {
            return Ok(vec![
                AssistantEvent::TextDelta("done".to_string()),
                AssistantEvent::MessageStop,
            ]);
        }
        Ok(vec![
            AssistantEvent::ToolUse {
                id: "tool-1".to_string(),
                name: self.tool_name.clone(),
                input: self.tool_input.clone(),
            },
            AssistantEvent::MessageStop,
        ])
    }
}
