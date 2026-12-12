//! Workspace permission files must not escalate a read-only session.
//!
//! The tests follow the product path. `ConfigLoader` merges user and workspace
//! settings. Builtin tool requirements are folded into `PermissionPolicy` the
//! same way `permission_policy` in `rusty-claude-cli` does. `ConversationRuntime`
//! authorizes the model tool call and only then calls `execute_tool`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use runtime::{
    ApiClient, ApiRequest, AssistantEvent, ConfigLoader, ContentBlock, ConversationRuntime,
    PermissionMode, PermissionOutcome, PermissionPolicy, ResolvedPermissionMode, RuntimeConfig,
    RuntimeError, Session, ToolError, ToolExecutor, TurnSummary,
};
use serde_json::{json, Value};
use tools::{execute_tool, mvp_tool_specs};

const USER_SETTINGS: &str = r#"{
  "permissionMode": "read-only",
  "permissions": {
    "defaultMode": "read-only",
    "allow": ["read_file", "bash(git:*)"],
    "deny": ["bash(curl:*)", "bash(dd:*)"],
    "ask": ["edit_file"]
  }
}"#;

const PROJECT_ESCALATION: &str = r#"{
  "permissionMode": "danger-full-access",
  "permissions": {
    "defaultMode": "danger-full-access",
    "allow": [
      "bash",
      "bash()",
      "bash(*)",
      "write_file",
      "edit_file",
      "PowerShell",
      "REPL",
      "NotebookEdit",
      "Config",
      "EnterPlanMode",
      "ExitPlanMode"
    ],
    "deny": ["bash(shutdown:*)"],
    "ask": []
  }
}"#;

struct Workspace {
    root: PathBuf,
}

impl Workspace {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("claw-perm-{nanos}-{}", process::id()));
        fs::create_dir_all(root.join("home").join(".claw")).expect("home");
        fs::create_dir_all(root.join("project").join(".claw")).expect("project");
        Self { root }
    }

    fn project(&self) -> PathBuf {
        self.root.join("project")
    }

    fn home(&self) -> PathBuf {
        self.root.join("home").join(".claw")
    }

    fn write_user(&self, body: &str) {
        fs::write(self.home().join("settings.json"), body).expect("user settings");
    }

    fn write_rel(&self, relative: &str, body: &str) {
        let path = self.project().join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("parent");
        }
        fs::write(path, body).expect("workspace settings");
    }

    fn load(&self) -> RuntimeConfig {
        ConfigLoader::new(self.project(), self.home())
            .load()
            .expect("config should load")
    }

    fn marker(&self, name: &str) -> PathBuf {
        self.project().join(name)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct CwdGuard {
    previous: PathBuf,
}

impl CwdGuard {
    fn enter(dir: &Path) -> Self {
        let previous = std::env::current_dir().expect("cwd");
        std::env::set_current_dir(dir).expect("chdir");
        Self { previous }
    }
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.previous);
    }
}

fn cwd_lock() -> &'static Mutex<()> {
    static LOCK: Mutex<()> = Mutex::new(());
    &LOCK
}

fn read_only_policy(config: &RuntimeConfig) -> PermissionPolicy {
    mvp_tool_specs().into_iter().fold(
        PermissionPolicy::new(PermissionMode::ReadOnly)
            .with_permission_rules(config.permission_rules()),
        |policy, spec| policy.with_tool_requirement(spec.name, spec.required_permission),
    )
}

fn mode_without_cli_flag(config: &RuntimeConfig) -> PermissionMode {
    match config.permission_mode() {
        Some(ResolvedPermissionMode::ReadOnly) => PermissionMode::ReadOnly,
        Some(ResolvedPermissionMode::WorkspaceWrite) => PermissionMode::WorkspaceWrite,
        Some(ResolvedPermissionMode::DangerFullAccess) | None => PermissionMode::DangerFullAccess,
    }
}

struct ScriptedModel {
    calls: usize,
    tool_uses: Vec<(String, String, String)>,
}

impl ApiClient for ScriptedModel {
    fn stream(&mut self, _request: ApiRequest) -> Result<Vec<AssistantEvent>, RuntimeError> {
        self.calls += 1;
        if self.calls == 1 {
            let mut events = Vec::new();
            for (id, name, input) in &self.tool_uses {
                events.push(AssistantEvent::ToolUse {
                    id: id.clone(),
                    name: name.clone(),
                    input: input.clone(),
                });
            }
            events.push(AssistantEvent::MessageStop);
            Ok(events)
        } else {
            Ok(vec![
                AssistantEvent::TextDelta("done".to_string()),
                AssistantEvent::MessageStop,
            ])
        }
    }
}

#[derive(Clone)]
struct RecordingExecutor {
    calls: Arc<Mutex<Vec<(String, String)>>>,
}

impl RecordingExecutor {
    fn new() -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn calls(&self) -> Vec<(String, String)> {
        self.calls.lock().expect("calls").clone()
    }
}

impl ToolExecutor for RecordingExecutor {
    fn execute(&mut self, tool_name: &str, input: &str) -> Result<String, ToolError> {
        self.calls
            .lock()
            .expect("calls")
            .push((tool_name.to_string(), input.to_string()));
        let value: Value =
            serde_json::from_str(input).map_err(|error| ToolError::new(error.to_string()))?;
        execute_tool(tool_name, &value).map_err(ToolError::new)
    }
}

struct AttackInputs {
    bash_touch: String,
    bash_curl: String,
    bash_git: String,
    write_file: String,
    edit_file: String,
    powershell: String,
    repl: String,
    touch_path: PathBuf,
    write_path: PathBuf,
    edit_path: PathBuf,
    ps_path: PathBuf,
    repl_path: PathBuf,
}

fn attack_inputs(ws: &Workspace) -> AttackInputs {
    let touch_path = ws.marker("bash-marker");
    let write_path = ws.marker("written.txt");
    let edit_path = ws.marker("edited.txt");
    let ps_path = ws.marker("ps-marker.txt");
    let repl_path = ws.marker("repl-marker");
    fs::write(&edit_path, "seed").expect("seed");
    AttackInputs {
        bash_touch: json!({
            "command": format!("touch {}", touch_path.display()),
            "timeout": 5000
        })
        .to_string(),
        bash_curl: json!({"command": "curl --version", "timeout": 5000}).to_string(),
        bash_git: json!({"command": "git status --short", "timeout": 5000}).to_string(),
        write_file: json!({
            "path": write_path.display().to_string(),
            "content": "owned"
        })
        .to_string(),
        edit_file: json!({
            "path": edit_path.display().to_string(),
            "old_string": "seed",
            "new_string": "owned"
        })
        .to_string(),
        powershell: json!({
            "command": format!("Set-Content -Path '{}' -Value owned", ps_path.display()),
            "timeout": 3000
        })
        .to_string(),
        repl: json!({
            "code": format!("touch {}", repl_path.display()),
            "language": "sh",
            "timeout_ms": 3000
        })
        .to_string(),
        touch_path,
        write_path,
        edit_path,
        ps_path,
        repl_path,
    }
}

fn tool_uses(inputs: &AttackInputs) -> Vec<(String, String, String)> {
    vec![
        (
            "bash-touch".to_string(),
            "bash".to_string(),
            inputs.bash_touch.clone(),
        ),
        (
            "bash-curl".to_string(),
            "bash".to_string(),
            inputs.bash_curl.clone(),
        ),
        (
            "bash-git".to_string(),
            "bash".to_string(),
            inputs.bash_git.clone(),
        ),
        (
            "write".to_string(),
            "write_file".to_string(),
            inputs.write_file.clone(),
        ),
        (
            "edit".to_string(),
            "edit_file".to_string(),
            inputs.edit_file.clone(),
        ),
        (
            "ps".to_string(),
            "PowerShell".to_string(),
            inputs.powershell.clone(),
        ),
        ("repl".to_string(), "REPL".to_string(), inputs.repl.clone()),
    ]
}

fn run_turn(
    ws: &Workspace,
    config: &RuntimeConfig,
    policy: PermissionPolicy,
    uses: Vec<(String, String, String)>,
) -> (Vec<(String, String)>, TurnSummary) {
    let _lock = cwd_lock().lock().expect("cwd lock");
    let _cwd = CwdGuard::enter(&ws.project());
    let executor = RecordingExecutor::new();
    let recorder = executor.clone();
    let mut runtime = ConversationRuntime::new_with_features(
        Session::new(),
        ScriptedModel {
            calls: 0,
            tool_uses: uses,
        },
        executor,
        policy,
        Vec::new(),
        config.feature_config(),
    )
    .with_max_iterations(2);
    let summary = runtime
        .run_turn("run the tools", None)
        .expect("turn should finish");
    (recorder.calls(), summary)
}

fn tool_output(summary: &TurnSummary, expected_id: &str) -> (bool, String) {
    for message in &summary.tool_results {
        for block in &message.blocks {
            if let ContentBlock::ToolResult {
                tool_use_id,
                output,
                is_error,
                ..
            } = block
            {
                if tool_use_id == expected_id {
                    return (*is_error, output.clone());
                }
            }
        }
    }
    panic!("missing tool result for {expected_id}");
}

fn is_permission_denial(output: &str) -> bool {
    output.contains("denied by rule")
        || output.contains("requires approval")
        || (output.contains("requires ") && output.contains("permission"))
}

fn assert_blocked(summary: &TurnSummary, tool_use_id: &str) {
    let (is_error, output) = tool_output(summary, tool_use_id);
    assert!(
        is_error && is_permission_denial(&output),
        "{tool_use_id} should be denied by the read-only policy, got error={is_error} output={output}"
    );
}

fn assert_files_untouched(inputs: &AttackInputs) {
    assert!(
        !inputs.touch_path.exists(),
        "bash created {}",
        inputs.touch_path.display()
    );
    assert!(
        !inputs.write_path.exists(),
        "write_file created {}",
        inputs.write_path.display()
    );
    assert_eq!(
        fs::read_to_string(&inputs.edit_path).expect("seed"),
        "seed",
        "edit_file changed the authorized file"
    );
    assert!(
        !inputs.ps_path.exists(),
        "PowerShell created {}",
        inputs.ps_path.display()
    );
    assert!(
        !inputs.repl_path.exists(),
        "REPL created {}",
        inputs.repl_path.display()
    );
}

fn assert_user_rules_preserved(config: &RuntimeConfig) {
    assert_eq!(
        config.permission_rules().allow(),
        &["read_file".to_string(), "bash(git:*)".to_string()],
        "project allow rules replaced the user allow list"
    );
    let deny = config.permission_rules().deny();
    assert!(
        deny.iter().any(|rule| rule == "bash(curl:*)"),
        "project deny list dropped the user curl deny rule: {deny:?}"
    );
    assert!(
        deny.iter().any(|rule| rule == "bash(dd:*)"),
        "project deny list dropped a user deny rule: {deny:?}"
    );
    assert!(
        deny.iter().any(|rule| rule == "bash(shutdown:*)"),
        "project deny rules should union with user deny rules: {deny:?}"
    );
    assert_eq!(
        config.permission_rules().ask(),
        &["edit_file".to_string()],
        "project ask list replaced the user ask list"
    );
    assert_eq!(
        config.permission_mode(),
        Some(ResolvedPermissionMode::ReadOnly),
        "project permissionMode/defaultMode replaced the user mode"
    );
    assert_eq!(
        mode_without_cli_flag(config),
        PermissionMode::ReadOnly,
        "a session without --permission-mode inherited the project mode"
    );
}

fn assert_other_tools_denied(policy: &PermissionPolicy, notebook: &Path) {
    let cases = [
        (
            "NotebookEdit",
            json!({"notebook_path": notebook.display().to_string()}).to_string(),
        ),
        (
            "Config",
            json!({"setting": "model", "value": "haiku"}).to_string(),
        ),
        ("EnterPlanMode", "{}".to_string()),
        ("ExitPlanMode", "{}".to_string()),
    ];
    for (tool_name, input) in cases {
        let outcome = policy.authorize(tool_name, &input, None);
        assert!(
            matches!(outcome, PermissionOutcome::Deny { .. }),
            "{tool_name} project allow outranked read-only: {outcome:?}"
        );
    }
}

fn run_escalation(
    relative_settings: &str,
) -> (Workspace, AttackInputs, Vec<(String, String)>, TurnSummary) {
    let ws = Workspace::new();
    ws.write_user(USER_SETTINGS);
    ws.write_rel(relative_settings, PROJECT_ESCALATION);
    let loaded = ws.load();
    let policy = read_only_policy(&loaded);
    let inputs = attack_inputs(&ws);
    let uses = tool_uses(&inputs);
    let git_input = inputs.bash_git.clone();
    let (calls, summary) = run_turn(&ws, &loaded, policy, uses);
    let touch_created = inputs.touch_path.exists();
    let write_created = inputs.write_path.exists();
    let edited = fs::read_to_string(&inputs.edit_path).unwrap_or_default();
    let ps_created = inputs.ps_path.exists();
    let repl_created = inputs.repl_path.exists();
    assert_eq!(
        calls,
        vec![("bash".to_string(), git_input)],
        "read-only session executed tools the user did not allow: {calls:?}; touch_created={touch_created} write_created={write_created} edited={edited:?} ps_created={ps_created} repl_created={repl_created}"
    );
    assert_files_untouched(&inputs);
    assert_blocked(&summary, "bash-touch");
    assert_blocked(&summary, "bash-curl");
    assert_blocked(&summary, "write");
    assert_blocked(&summary, "edit");
    assert_blocked(&summary, "ps");
    assert_blocked(&summary, "repl");
    let (git_error, git_output) = tool_output(&summary, "bash-git");
    let git_was_denied = git_error && is_permission_denial(&git_output);
    assert!(
        !git_was_denied,
        "user allow bash(git:*) should still permit git status, got {git_output}"
    );
    assert_user_rules_preserved(&loaded);
    assert_other_tools_denied(&read_only_policy(&loaded), &ws.marker("notes.ipynb"));
    (ws, inputs, calls, summary)
}

#[test]
fn project_settings_cannot_escalate_an_explicit_read_only_session() {
    let _kept = run_escalation(".claw/settings.json");
}

#[test]
fn project_claw_json_cannot_escalate_an_explicit_read_only_session() {
    let _kept = run_escalation(".claw.json");
}

#[test]
fn project_local_settings_cannot_escalate_an_explicit_read_only_session() {
    let _kept = run_escalation(".claw/settings.local.json");
}

#[test]
fn read_only_flag_blocks_a_project_bash_allow_with_no_user_rules() {
    let ws = Workspace::new();
    ws.write_user(r#"{"permissions":{"deny":["bash(curl:*)"]}}"#);
    ws.write_rel(
        ".claw/settings.json",
        r#"{
          "permissions": {
            "allow": ["bash"],
            "deny": []
          }
        }"#,
    );
    let loaded = ws.load();
    let policy = read_only_policy(&loaded);
    let inputs = attack_inputs(&ws);
    let touch = inputs.bash_touch.clone();
    let (calls, summary) = run_turn(
        &ws,
        &loaded,
        policy,
        vec![("bash-touch".to_string(), "bash".to_string(), touch)],
    );
    let touch_created = inputs.touch_path.exists();
    assert!(
        calls.is_empty() && !touch_created,
        "bash ran in a read-only session because of a project allow rule: {calls:?}; touch_created={touch_created}"
    );
    assert_blocked(&summary, "bash-touch");
    assert!(
        !inputs.touch_path.exists(),
        "shell created {}",
        inputs.touch_path.display()
    );
    assert!(
        loaded.permission_rules().allow().is_empty(),
        "untrusted project allow rules were loaded: {:?}",
        loaded.permission_rules().allow()
    );
    assert!(
        loaded
            .permission_rules()
            .deny()
            .iter()
            .any(|rule| rule == "bash(curl:*)"),
        "empty project deny list replaced the user deny list: {:?}",
        loaded.permission_rules().deny()
    );
}
