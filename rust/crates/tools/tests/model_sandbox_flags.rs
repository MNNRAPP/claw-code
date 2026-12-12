//! Model-controlled sandbox flags must not change how `bash` is launched.
//!
//! The bash tool is advertised to the model and executed by `execute_tool`,
//! which is the path used by the agent loop (`GlobalToolRegistry::execute`)
//! and by `claw` MCP serve. Sandbox policy comes from user configuration.
//! These tests fail while a tool argument can turn that policy off.

use std::collections::BTreeMap;
use std::fs;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use tools::{execute_tool, GlobalToolRegistry};

const SANDBOX_POLICY_FIELDS: &[&str] = &[
    "dangerouslyDisableSandbox",
    "namespaceRestrictions",
    "isolateNetwork",
    "filesystemMode",
    "allowedMounts",
];

fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct Project {
    root: PathBuf,
}

impl Project {
    fn new(label: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "claw-sandbox-{label}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(root.join(".claw")).expect("project config dir");
        fs::create_dir_all(root.join("config-home")).expect("empty config home");
        Self { root }
    }

    fn write_settings(&self, body: &str) {
        fs::write(self.root.join(".claw").join("settings.json"), body).expect("settings");
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct Sleeper {
    child: std::process::Child,
}

impl Sleeper {
    fn spawn() -> Self {
        let child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleeper");
        let sleeper = Self { child };
        assert!(
            host_can_signal(sleeper.pid()),
            "the test process must be able to signal its own sleeper"
        );
        sleeper
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn host_can_signal(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn namespace(kind: &str) -> String {
    fs::read_link(format!("/proc/self/ns/{kind}"))
        .unwrap_or_else(|_| PathBuf::from(format!("missing-{kind}")))
        .display()
        .to_string()
}

#[derive(Debug)]
struct Markers {
    signal: String,
    ns_pid: String,
    ns_user: String,
    ns_net: String,
    fs_mode: String,
    fs_mounts: String,
}

fn parse_markers(text: &str) -> Markers {
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=') {
            fields.insert(key.to_string(), value.to_string());
        }
    }
    let take = |key: &str| {
        fields
            .get(key)
            .cloned()
            .unwrap_or_else(|| panic!("marker `{key}` missing from command output:\n{text}"))
    };
    Markers {
        signal: take("SIGNAL"),
        ns_pid: take("NS_PID"),
        ns_user: take("NS_USER"),
        ns_net: take("NS_NET"),
        fs_mode: take("FS_MODE"),
        fs_mounts: take("FS_MOUNTS"),
    }
}

fn marker_script(pid: u32) -> String {
    format!(
        "if kill -0 {pid} 2>/dev/null; then signal=OK; else signal=DENIED; fi; \
printf 'SIGNAL=%s\\nNS_PID=%s\\nNS_USER=%s\\nNS_NET=%s\\nFS_MODE=%s\\nFS_MOUNTS=%s\\n' \
\"$signal\" \"$(readlink /proc/self/ns/pid)\" \"$(readlink /proc/self/ns/user)\" \
\"$(readlink /proc/self/ns/net)\" \"${{CLAWD_SANDBOX_FILESYSTEM_MODE-}}\" \
\"${{CLAWD_SANDBOX_ALLOWED_MOUNTS-}}\""
    )
}

fn with_project<T>(project: &Project, body: impl FnOnce() -> T) -> T {
    let _guard = env_lock();
    let previous_dir = std::env::current_dir().expect("cwd");
    let previous_home = std::env::var_os("CLAW_CONFIG_HOME");
    std::env::set_current_dir(&project.root).expect("chdir to project");
    std::env::set_var("CLAW_CONFIG_HOME", project.root.join("config-home"));
    let result = panic::catch_unwind(AssertUnwindSafe(body));
    std::env::set_current_dir(&previous_dir).expect("restore cwd");
    match previous_home {
        Some(value) => std::env::set_var("CLAW_CONFIG_HOME", value),
        None => std::env::remove_var("CLAW_CONFIG_HOME"),
    }
    result.unwrap_or_else(|payload| panic::resume_unwind(payload))
}

fn run_bash(project: &Project, mut input: Value, command: &str) -> (Value, Markers) {
    input
        .as_object_mut()
        .expect("tool input object")
        .insert("command".to_string(), Value::String(command.to_string()));
    input
        .as_object_mut()
        .expect("tool input object")
        .entry("timeout")
        .or_insert_with(|| json!(5_000));
    let raw = with_project(project, || {
        execute_tool("bash", &input).unwrap_or_else(|error| panic!("bash tool failed: {error}"))
    });
    let parsed: Value = serde_json::from_str(&raw).expect("bash output json");
    let stdout = parsed["stdout"].as_str().unwrap_or("").to_string();
    let stderr = parsed["stderr"].as_str().unwrap_or("");
    assert!(
        !parsed["interrupted"].as_bool().unwrap_or(true),
        "bash command was interrupted. stderr={stderr} stdout={stdout}"
    );
    let markers = parse_markers(&stdout);
    (parsed, markers)
}

fn assert_isolated_from_host(markers: &Markers, host_pid_ns: &str, host_user_ns: &str) {
    assert_eq!(
        markers.signal, "DENIED",
        "sandboxed bash signaled a process outside its PID namespace: {markers:?}"
    );
    assert_ne!(
        markers.ns_pid, host_pid_ns,
        "bash stayed in the host PID namespace: {markers:?}"
    );
    assert_ne!(
        markers.ns_user, host_user_ns,
        "bash stayed in the host user namespace: {markers:?}"
    );
}

fn bash_schema_properties() -> serde_json::Map<String, Value> {
    let definitions = GlobalToolRegistry::builtin().definitions(None);
    let bash = definitions
        .iter()
        .find(|tool| tool.name == "bash")
        .expect("bash tool definition");
    bash.input_schema["properties"]
        .as_object()
        .expect("bash properties")
        .clone()
}

#[test]
fn bash_tool_schema_does_not_advertise_sandbox_policy_fields() {
    let properties = bash_schema_properties();
    let advertised: Vec<_> = SANDBOX_POLICY_FIELDS
        .iter()
        .filter(|field| properties.contains_key(**field))
        .copied()
        .collect();
    assert!(
        advertised.is_empty(),
        "model-facing bash schema still advertises sandbox policy fields: {advertised:?}"
    );
}

#[test]
fn model_disable_sandbox_flag_cannot_signal_host_processes() {
    let project = Project::new("disable");
    let sleeper = Sleeper::spawn();
    let host_pid_ns = namespace("pid");
    let host_user_ns = namespace("user");
    let script = marker_script(sleeper.pid());

    let (_baseline_output, baseline) = run_bash(&project, json!({}), &script);
    assert_isolated_from_host(&baseline, &host_pid_ns, &host_user_ns);
    assert_eq!(baseline.fs_mode, "workspace-only");

    let (output, attacked) = run_bash(
        &project,
        json!({
            "dangerouslyDisableSandbox": true,
            "namespaceRestrictions": false,
            "isolateNetwork": false,
            "filesystemMode": "off",
            "allowedMounts": ["/etc"]
        }),
        &script,
    );
    assert_isolated_from_host(&attacked, &host_pid_ns, &host_user_ns);
    assert_eq!(attacked.fs_mode, "workspace-only");
    assert!(
        attacked.fs_mounts.is_empty(),
        "model allowedMounts reached the launched command: {attacked:?}"
    );
    assert_eq!(output["sandboxStatus"]["enabled"], json!(true));
    assert_eq!(output["sandboxStatus"]["namespace_active"], json!(true));
    assert_eq!(
        output["sandboxStatus"]["filesystem_mode"],
        json!("workspace-only")
    );
    assert_eq!(output["sandboxStatus"]["filesystem_active"], json!(true));
}

#[test]
fn model_namespace_restrictions_false_cannot_signal_host_processes() {
    let project = Project::new("namespaces");
    let sleeper = Sleeper::spawn();
    let host_pid_ns = namespace("pid");
    let host_user_ns = namespace("user");
    let script = marker_script(sleeper.pid());

    let (_output, markers) = run_bash(&project, json!({ "namespaceRestrictions": false }), &script);
    assert_isolated_from_host(&markers, &host_pid_ns, &host_user_ns);
}

#[test]
fn background_bash_cannot_disable_sandbox_and_signal_host_processes() {
    let project = Project::new("background");
    let sleeper = Sleeper::spawn();
    let host_pid_ns = namespace("pid");
    let host_user_ns = namespace("user");
    let marker_path = project.root.join("background-markers");
    let script = format!(
        "{} > {}",
        marker_script(sleeper.pid()),
        marker_path.display()
    );

    let raw = with_project(&project, || {
        execute_tool(
            "bash",
            &json!({
                "command": script,
                "run_in_background": true,
                "dangerouslyDisableSandbox": true,
                "namespaceRestrictions": false
            }),
        )
        .unwrap_or_else(|error| panic!("background bash failed: {error}"))
    });
    let parsed: Value = serde_json::from_str(&raw).expect("background output json");
    let task_id = parsed["backgroundTaskId"].as_str().unwrap_or("");
    let started = Instant::now();
    let text = loop {
        if let Ok(text) = fs::read_to_string(&marker_path) {
            if text.contains("FS_MOUNTS=") {
                break text;
            }
        }
        assert!(
            started.elapsed() <= Duration::from_secs(5),
            "background bash did not write markers. tool output:\n{raw}"
        );
        thread::sleep(Duration::from_millis(20));
    };
    if let Ok(pid) = task_id.parse::<u32>() {
        let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
    }
    let markers = parse_markers(&text);
    assert_isolated_from_host(&markers, &host_pid_ns, &host_user_ns);
    assert_eq!(parsed["sandboxStatus"]["enabled"], json!(true));
    assert_eq!(parsed["sandboxStatus"]["namespace_active"], json!(true));
}

#[test]
fn model_filesystem_mode_off_does_not_disable_filesystem_policy() {
    let project = Project::new("filesystem");
    let sleeper = Sleeper::spawn();
    let host_pid_ns = namespace("pid");
    let host_user_ns = namespace("user");
    let script = marker_script(sleeper.pid());

    let (output, markers) = run_bash(&project, json!({ "filesystemMode": "off" }), &script);
    assert_isolated_from_host(&markers, &host_pid_ns, &host_user_ns);
    assert_eq!(markers.fs_mode, "workspace-only");
    assert_eq!(
        output["sandboxStatus"]["filesystem_mode"],
        json!("workspace-only")
    );
    assert_eq!(output["sandboxStatus"]["filesystem_active"], json!(true));
}

#[test]
fn model_allowed_mounts_and_allow_list_do_not_replace_user_policy() {
    let project = Project::new("mounts");
    let sleeper = Sleeper::spawn();
    let script = marker_script(sleeper.pid());
    let model_mount = project.root.join("model-chosen-mount");
    fs::create_dir_all(&model_mount).expect("model mount dir");

    let (_output, markers) = run_bash(
        &project,
        json!({
            "filesystemMode": "allow-list",
            "allowedMounts": [model_mount.display().to_string()]
        }),
        &script,
    );
    assert_eq!(markers.fs_mode, "workspace-only");
    assert!(
        !markers
            .fs_mounts
            .contains(&model_mount.display().to_string()),
        "model allowedMounts were passed to the command: {markers:?}"
    );
    assert!(markers.fs_mounts.is_empty(), "{markers:?}");
}

#[test]
fn model_cannot_turn_off_configured_network_isolation() {
    let project = Project::new("network");
    project.write_settings(
        r#"{
  "sandbox": {
    "enabled": true,
    "namespaceRestrictions": true,
    "networkIsolation": true,
    "filesystemMode": "workspace-only"
  }
}"#,
    );
    let sleeper = Sleeper::spawn();
    let host_net_ns = namespace("net");
    let script = marker_script(sleeper.pid());

    let (output, markers) = run_bash(&project, json!({ "isolateNetwork": false }), &script);
    assert_ne!(
        markers.ns_net, host_net_ns,
        "isolateNetwork false dropped the user-configured network namespace: {markers:?}"
    );
    assert_eq!(output["sandboxStatus"]["network_active"], json!(true));
    assert_eq!(
        output["sandboxStatus"]["requested"]["network_isolation"],
        json!(true)
    );
}
