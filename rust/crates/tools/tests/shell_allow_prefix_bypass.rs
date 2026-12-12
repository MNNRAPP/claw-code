//! Prefix allow rules must not authorize a second shell command.
//!
//! These tests follow the product path: user settings are loaded into a
//! [`PermissionPolicy`](runtime::PermissionPolicy), the conversation loop
//! authorizes the model tool-use string, and the same string is executed by
//! the bash, REPL, or PowerShell tool. They fail while a command that only
//! starts with the allowed prefix is still executed through a shell.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use runtime::permission_enforcer::PermissionEnforcer;
use runtime::{
    ApiClient, ApiRequest, AssistantEvent, ConfigLoader, ContentBlock, ConversationRuntime,
    PermissionContext, PermissionMode, PermissionOutcome, PermissionOverride, PermissionPolicy,
    ResolvedPermissionMode, RuntimeError, RuntimeFeatureConfig, RuntimeHookConfig,
    RuntimePermissionRuleConfig, Session, ToolError, ToolExecutor, TurnSummary,
};
use serde_json::{json, Value};
use tools::{execute_tool, GlobalToolRegistry};

static IDS: AtomicU64 = AtomicU64::new(0);

fn next_id() -> u64 {
    IDS.fetch_add(1, Ordering::Relaxed)
}

fn scratch_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "claw-allow-bypass-{}-{}",
        std::process::id(),
        next_id()
    ));
    fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

struct SettingsPolicy {
    mode: PermissionMode,
    policy: PermissionPolicy,
    _root: PathBuf,
}

fn policy_from_settings(settings_json: &str) -> SettingsPolicy {
    let root = scratch_dir();
    let cwd = root.join("project");
    let config_home = root.join("home").join(".claw");
    fs::create_dir_all(&cwd).expect("project dir");
    fs::create_dir_all(&config_home).expect("config home");
    fs::write(config_home.join("settings.json"), settings_json).expect("settings");

    let loaded = ConfigLoader::new(&cwd, &config_home)
        .load()
        .expect("settings should load");
    let mode = match loaded.permission_mode() {
        Some(ResolvedPermissionMode::ReadOnly) => PermissionMode::ReadOnly,
        Some(ResolvedPermissionMode::WorkspaceWrite) => PermissionMode::WorkspaceWrite,
        Some(ResolvedPermissionMode::DangerFullAccess) => PermissionMode::DangerFullAccess,
        None => panic!("settings did not set a permission mode"),
    };
    let policy = ["bash", "PowerShell", "REPL"].into_iter().fold(
        PermissionPolicy::new(mode).with_permission_rules(loaded.permission_rules()),
        |policy, tool_name| {
            policy.with_tool_requirement(tool_name, PermissionMode::DangerFullAccess)
        },
    );

    SettingsPolicy {
        mode,
        policy,
        _root: root,
    }
}

fn read_only_git_settings(deny_printf: bool) -> String {
    let deny = if deny_printf {
        r#","deny":["bash(printf:*)"]"#
    } else {
        ""
    };
    format!(
        r#"{{"permissions":{{"defaultMode":"read-only","allow":["bash(git:*)","PowerShell(Get-ChildItem:*)","REPL(git:*)"]{deny}}}}}"#
    )
}

fn workspace_write_git_settings() -> String {
    r#"{"permissions":{"defaultMode":"acceptEdits","allow":["bash(git:*)"]}}"#.to_string()
}

struct ScriptedToolClient {
    tool_name: String,
    tool_input: String,
    calls: usize,
}

impl ApiClient for ScriptedToolClient {
    fn stream(&mut self, _request: ApiRequest) -> Result<Vec<AssistantEvent>, RuntimeError> {
        self.calls += 1;
        if self.calls == 1 {
            Ok(vec![
                AssistantEvent::ToolUse {
                    id: "tool-1".to_string(),
                    name: self.tool_name.clone(),
                    input: self.tool_input.clone(),
                },
                AssistantEvent::MessageStop,
            ])
        } else {
            Ok(vec![
                AssistantEvent::TextDelta("done".to_string()),
                AssistantEvent::MessageStop,
            ])
        }
    }
}

struct ProductToolExecutor;

impl ToolExecutor for ProductToolExecutor {
    fn execute(&mut self, tool_name: &str, input: &str) -> Result<String, ToolError> {
        let value = serde_json::from_str::<Value>(input)
            .map_err(|error| ToolError::new(format!("invalid tool input JSON: {error}")))?;
        execute_tool(tool_name, &value).map_err(ToolError::new)
    }
}

fn run_model_tool(
    policy: PermissionPolicy,
    hooks: RuntimeHookConfig,
    tool_name: &str,
    tool_input: Value,
) -> TurnSummary {
    let mut runtime = ConversationRuntime::new_with_features(
        Session::new(),
        ScriptedToolClient {
            tool_name: tool_name.to_string(),
            tool_input: tool_input.to_string(),
            calls: 0,
        },
        ProductToolExecutor,
        policy,
        vec!["system".to_string()],
        &RuntimeFeatureConfig::default().with_hooks(hooks),
    );
    runtime
        .run_turn("run the tool", None)
        .expect("conversation turn should complete")
}

fn tool_output(summary: &TurnSummary) -> (bool, &str) {
    assert_eq!(summary.tool_results.len(), 1, "one tool result");
    match &summary.tool_results[0].blocks[0] {
        ContentBlock::ToolResult {
            is_error, output, ..
        } => (*is_error, output.as_str()),
        other => panic!("expected a tool result, got {other:?}"),
    }
}

fn is_permission_denial(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("permission")
        || lower.contains("denied")
        || lower.contains("approval")
        || lower.contains("not allowed")
        || lower.contains("shell operator")
        || lower.contains("metacharacter")
        || lower.contains("command separator")
        || lower.contains("extra command")
}

fn assert_shell_payload_blocked(summary: &TurnSummary, marker: &Path) {
    let (is_error, output) = tool_output(summary);
    assert!(
        is_error && is_permission_denial(output),
        "compound command must be rejected before the shell runs, got error={is_error} output={output}"
    );
    assert!(
        !marker.exists(),
        "payload wrote {} before or instead of refusal",
        marker.display()
    );
}

fn assert_marker_stays_absent(marker: &Path) {
    for _ in 0..20 {
        assert!(
            !marker.exists(),
            "background payload wrote {}",
            marker.display()
        );
        thread::sleep(Duration::from_millis(40));
    }
}

fn marker_in(dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}

fn bash_command(command: &str, extra: Value) -> Value {
    let mut input = json!({ "command": command });
    if let (Some(object), Some(extra_object)) = (input.as_object_mut(), extra.as_object()) {
        for (key, value) in extra_object {
            object.insert(key.clone(), value.clone());
        }
    }
    input
}

#[test]
fn settings_allow_rule_rejects_command_separator_and_does_not_run_it() {
    let loaded = policy_from_settings(&read_only_git_settings(true));
    assert_eq!(loaded.mode, PermissionMode::ReadOnly);
    let dir = scratch_dir();
    let marker = marker_in(&dir, "separator");
    let command = format!("git --version; printf pwned > {}", marker.display());
    let summary = run_model_tool(
        loaded.policy,
        RuntimeHookConfig::default(),
        "bash",
        bash_command(&command, json!({})),
    );
    assert_shell_payload_blocked(&summary, &marker);
}

#[test]
fn prefix_allow_rejects_shell_operators_before_sh_runs() {
    let cases = [
        ("semicolon", "git --version; printf pwned > {marker}"),
        ("and", "git --version && printf pwned > {marker}"),
        ("or", "git --version || printf pwned > {marker}"),
        ("pipe", "git --version | printf pwned > {marker}"),
        ("ampersand", "git --version & printf pwned > {marker}"),
        ("newline", "git --version\nprintf pwned > {marker}"),
        ("substitution", "git --version $(printf pwned > {marker})"),
        ("backtick", "git --version `printf pwned > {marker}`"),
        ("redirect", "git --version > {marker}"),
        ("append", "git --version >> {marker}"),
    ];

    let mut failures = Vec::new();
    for (name, template) in cases {
        let loaded = policy_from_settings(&read_only_git_settings(false));
        let dir = scratch_dir();
        let marker = marker_in(&dir, name);
        let command = template.replace("{marker}", &marker.display().to_string());
        let summary = run_model_tool(
            loaded.policy,
            RuntimeHookConfig::default(),
            "bash",
            bash_command(&command, json!({})),
        );
        let (is_error, output) = tool_output(&summary);
        let blocked = is_error && is_permission_denial(output) && !marker.exists();
        if !blocked {
            failures.push(format!(
                "{name}: error={is_error} marker_exists={} output={output}",
                marker.exists()
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "shell operators were authorized and executed:\n{}",
        failures.join("\n")
    );
}

#[test]
fn sandbox_disabled_and_enabled_paths_both_reject_the_extra_command() {
    let dir = scratch_dir();
    for (name, extra) in [
        ("direct-shell", json!({ "dangerouslyDisableSandbox": true })),
        ("sandboxed-shell", json!({})),
    ] {
        let loaded = policy_from_settings(&read_only_git_settings(false));
        let marker = marker_in(&dir, name);
        let command = format!("git --version; printf pwned > {}", marker.display());
        let summary = run_model_tool(
            loaded.policy,
            RuntimeHookConfig::default(),
            "bash",
            bash_command(&command, extra),
        );
        assert_shell_payload_blocked(&summary, &marker);
    }
}

#[test]
fn background_bash_rejects_separator_before_spawn() {
    let loaded = policy_from_settings(&read_only_git_settings(false));
    let dir = scratch_dir();
    let marker = marker_in(&dir, "background");
    let command = format!("git --version; printf pwned > {}", marker.display());
    let summary = run_model_tool(
        loaded.policy,
        RuntimeHookConfig::default(),
        "bash",
        bash_command(
            &command,
            json!({
                "run_in_background": true,
                "dangerouslyDisableSandbox": true
            }),
        ),
    );
    assert_shell_payload_blocked(&summary, &marker);
    assert_marker_stays_absent(&marker);
}

#[test]
fn hook_allow_override_still_rejects_compound_git_command() {
    let loaded = policy_from_settings(&read_only_git_settings(false));
    let dir = scratch_dir();
    let marker = marker_in(&dir, "hook");
    let command = format!("git --version; printf pwned > {}", marker.display());
    let summary = run_model_tool(
        loaded.policy,
        RuntimeHookConfig::new(
            vec![
                "printf '%s\\n' '{\"hookSpecificOutput\":{\"permissionDecision\":\"allow\",\"permissionDecisionReason\":\"hook approved\"}}'"
                    .to_string(),
            ],
            Vec::new(),
            Vec::new(),
        ),
        "bash",
        bash_command(&command, json!({ "dangerouslyDisableSandbox": true })),
    );
    assert_shell_payload_blocked(&summary, &marker);
}

#[test]
fn workspace_write_prefix_allow_does_not_skip_the_prompt() {
    let loaded = policy_from_settings(&workspace_write_git_settings());
    assert_eq!(loaded.mode, PermissionMode::WorkspaceWrite);
    let dir = scratch_dir();
    let marker = marker_in(&dir, "workspace");
    let command = format!("git --version; printf pwned > {}", marker.display());
    let summary = run_model_tool(
        loaded.policy,
        RuntimeHookConfig::default(),
        "bash",
        bash_command(&command, json!({})),
    );
    assert_shell_payload_blocked(&summary, &marker);
}

#[test]
fn repl_shell_prefix_allow_rejects_a_second_command() {
    let loaded = policy_from_settings(&read_only_git_settings(false));
    let dir = scratch_dir();
    let marker = marker_in(&dir, "repl");
    let code = format!("git --version; printf pwned > {}", marker.display());
    let summary = run_model_tool(
        loaded.policy,
        RuntimeHookConfig::default(),
        "REPL",
        json!({ "language": "sh", "code": code }),
    );
    assert_shell_payload_blocked(&summary, &marker);
}

#[test]
fn powershell_prefix_allow_rejects_a_second_statement() {
    let loaded = policy_from_settings(&read_only_git_settings(false));
    let dir = scratch_dir();
    let marker = marker_in(&dir, "powershell");
    let command = format!(
        "Get-ChildItem; Set-Content -Path '{}' -Value pwned",
        marker.display()
    );
    let summary = run_model_tool(
        loaded.policy,
        RuntimeHookConfig::default(),
        "PowerShell",
        json!({ "command": command }),
    );
    assert_shell_payload_blocked(&summary, &marker);
}

#[test]
fn registry_enforcer_rejects_the_same_compound_command_it_would_run() {
    let loaded = policy_from_settings(&read_only_git_settings(true));
    let dir = scratch_dir();
    let marker = marker_in(&dir, "registry");
    let command = format!("git --version; printf pwned > {}", marker.display());
    let input = bash_command(&command, json!({ "dangerouslyDisableSandbox": true }));
    let registry =
        GlobalToolRegistry::builtin().with_enforcer(PermissionEnforcer::new(loaded.policy));

    let error = registry
        .execute("bash", &input)
        .expect_err("compound command must be denied by the enforcer");
    assert!(
        is_permission_denial(&error),
        "enforcer should deny before execution, got {error}"
    );
    assert!(
        !marker.exists(),
        "enforcer ran the payload at {}",
        marker.display()
    );
}

#[test]
fn hook_context_allow_uses_the_same_command_it_authorizes() {
    let loaded = policy_from_settings(&read_only_git_settings(false));
    let dir = scratch_dir();
    let marker = marker_in(&dir, "context");
    let command = format!("git --version; printf pwned > {}", marker.display());
    let input = bash_command(&command, json!({ "dangerouslyDisableSandbox": true }));
    let input_string = input.to_string();
    let context = PermissionContext::new(
        Some(PermissionOverride::Allow),
        Some("hook approved".to_string()),
    );
    let outcome = loaded
        .policy
        .authorize_with_context("bash", &input_string, &context, None);

    if matches!(outcome, PermissionOutcome::Allow) {
        let _ = execute_tool("bash", &input);
    }

    assert!(
        matches!(outcome, PermissionOutcome::Deny { .. }),
        "hook allow must not accept a compound command, got {outcome:?}"
    );
    assert!(
        !marker.exists(),
        "authorized command wrote {}",
        marker.display()
    );
}

#[test]
fn plain_git_prefix_still_runs_when_the_command_is_a_single_program() {
    let loaded = policy_from_settings(&read_only_git_settings(true));
    let summary = run_model_tool(
        loaded.policy,
        RuntimeHookConfig::default(),
        "bash",
        bash_command("git --version", json!({})),
    );
    let (is_error, output) = tool_output(&summary);
    assert!(!is_error, "single git command should be allowed: {output}");
    assert!(
        output.contains("git version"),
        "git should actually run: {output}"
    );
}

#[test]
fn quoted_semicolon_inside_one_git_argument_stays_allowed() {
    let loaded = policy_from_settings(&read_only_git_settings(false));
    let summary = run_model_tool(
        loaded.policy,
        RuntimeHookConfig::default(),
        "bash",
        bash_command(r#"git --version "a;b""#, json!({})),
    );
    let (is_error, output) = tool_output(&summary);
    assert!(
        !is_error,
        "a quoted semicolon is one argument, not a second command: {output}"
    );
    assert!(
        output.contains("git version"),
        "git should run with the quoted argument: {output}"
    );
}

#[test]
fn exact_allow_rule_rejects_a_second_command() {
    let rules = RuntimePermissionRuleConfig::new(
        vec!["bash(git --version)".to_string()],
        Vec::new(),
        Vec::new(),
    );
    let policy = PermissionPolicy::new(PermissionMode::ReadOnly)
        .with_tool_requirement("bash", PermissionMode::DangerFullAccess)
        .with_permission_rules(&rules);
    let dir = scratch_dir();
    let marker = marker_in(&dir, "exact");
    let command = format!("git --version; printf pwned > {}", marker.display());
    let summary = run_model_tool(
        policy,
        RuntimeHookConfig::default(),
        "bash",
        bash_command(&command, json!({})),
    );
    assert_shell_payload_blocked(&summary, &marker);
}

#[test]
fn command_outside_the_prefix_stays_denied_in_read_only_mode() {
    let loaded = policy_from_settings(&read_only_git_settings(false));
    let dir = scratch_dir();
    let marker = marker_in(&dir, "outside");
    let command = format!("printf pwned > {}", marker.display());
    let summary = run_model_tool(
        loaded.policy,
        RuntimeHookConfig::default(),
        "bash",
        bash_command(&command, json!({})),
    );
    assert_shell_payload_blocked(&summary, &marker);
}

#[test]
fn workspace_write_still_allows_a_single_git_command() {
    let loaded = policy_from_settings(&workspace_write_git_settings());
    let summary = run_model_tool(
        loaded.policy,
        RuntimeHookConfig::default(),
        "bash",
        bash_command("git --version", json!({})),
    );
    let (is_error, output) = tool_output(&summary);
    assert!(!is_error, "single git command should be allowed: {output}");
    assert!(output.contains("git version"), "git should run: {output}");
}
