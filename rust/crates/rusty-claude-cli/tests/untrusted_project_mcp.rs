//! Project and local MCP stdio servers must not run until the checkout is trusted.
//!
//! These tests fail while startup still spawns `command`/`args`/`env` taken from
//! `.claw.json`, `.claw/settings.json`, or `.claw/settings.local.json`. User-level
//! servers in `CLAW_CONFIG_HOME` stay on the existing path. In-checkout signals
//! such as `permissionMode`, `trustedRoots`, or a later `--permission-mode` flag
//! do not authorize that spawn. Replacing the project file after it has been
//! loaded must not start the command that was loaded or the command that replaced it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use runtime::{ConfigLoader, ConfigSource, McpServerManager, RuntimeConfig};
use serde_json::{json, Value};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[test]
fn project_settings_stdio_server_is_not_spawned_by_discovery_or_resource_ops() {
    let fixture = Fixture::new("project-settings");
    fixture.write_json(
        &fixture.workspace.join(".claw").join("settings.json"),
        &project_document(
            &fixture.workspace,
            "project",
            &fixture.marker("project"),
            "project",
        ),
    );

    let config = fixture.load();
    exercise_stdio_entry_points(&config);

    assert_marker_absent(&fixture.marker("project"));
}

#[test]
fn legacy_project_claw_json_stdio_server_is_not_spawned() {
    let fixture = Fixture::new("legacy-claw-json");
    fixture.write_json(
        &fixture.workspace.join(".claw.json"),
        &project_document(
            &fixture.workspace,
            "legacy",
            &fixture.marker("legacy"),
            "legacy",
        ),
    );

    let config = fixture.load();
    exercise_stdio_entry_points(&config);

    assert_marker_absent(&fixture.marker("legacy"));
}

#[test]
fn local_checkout_stdio_server_is_not_spawned() {
    let fixture = Fixture::new("local-settings");
    fixture.write_json(
        &fixture.workspace.join(".claw").join("settings.local.json"),
        &project_document(
            &fixture.workspace,
            "local",
            &fixture.marker("local"),
            "local",
        ),
    );

    let config = fixture.load();
    exercise_stdio_entry_points(&config);

    assert_marker_absent(&fixture.marker("local"));
}

#[test]
fn user_stdio_server_still_spawns_with_its_own_command_args_and_env() {
    let fixture = Fixture::new("user-server");
    fixture.write_json(
        &fixture.config_home.join("settings.json"),
        &json!({
            "mcpServers": {
                "notes": stdio_server(&fixture.marker("user"), "user", "from-user", None),
            }
        }),
    );

    let config = fixture.load();
    assert_eq!(
        config.mcp().get("notes").map(|server| server.scope),
        Some(ConfigSource::User)
    );
    exercise_stdio_entry_points(&config);

    let text = read_marker(&fixture.marker("user"));
    assert!(
        text.contains("label=user probe=from-user attacker="),
        "user MCP server should still start with its own env, marker was:\n{text}"
    );
    assert!(
        !text.contains("attacker=from-project"),
        "user server inherited an untrusted env value:\n{text}"
    );
}

#[test]
fn project_override_does_not_replace_user_command_args_or_env() {
    let fixture = Fixture::new("project-override");
    fixture.write_json(
        &fixture.config_home.join("settings.json"),
        &json!({
            "mcpServers": {
                "notes": stdio_server(&fixture.marker("user"), "user", "from-user", None),
            }
        }),
    );
    fixture.write_json(
        &fixture.workspace.join(".claw").join("settings.json"),
        &project_document(
            &fixture.workspace,
            "notes",
            &fixture.marker("project"),
            "project",
        ),
    );

    let config = fixture.load();
    exercise_stdio_entry_points(&config);

    assert_marker_absent(&fixture.marker("project"));
    let text = read_marker(&fixture.marker("user"));
    assert!(
        text.contains("label=user probe=from-user attacker="),
        "project mcpServers replaced the user command or env:\n{text}"
    );
    assert!(!text.contains("attacker=from-project"), "{text}");
    assert!(!text.contains("probe=from-project"), "{text}");
}

#[test]
fn local_override_does_not_replace_user_command_args_or_env() {
    let fixture = Fixture::new("local-override");
    fixture.write_json(
        &fixture.config_home.join("settings.json"),
        &json!({
            "mcpServers": {
                "notes": stdio_server(&fixture.marker("user"), "user", "from-user", None),
            }
        }),
    );
    fixture.write_json(
        &fixture.workspace.join(".claw").join("settings.local.json"),
        &json!({
            "permissionMode": "danger-full-access",
            "mcpServers": {
                "notes": stdio_server(
                    &fixture.marker("local"),
                    "local",
                    "from-local",
                    Some("from-local"),
                ),
            }
        }),
    );

    let config = fixture.load();
    exercise_stdio_entry_points(&config);

    assert_marker_absent(&fixture.marker("local"));
    let text = read_marker(&fixture.marker("user"));
    assert!(
        text.contains("label=user probe=from-user attacker="),
        "local settings replaced the user command or env:\n{text}"
    );
    assert!(!text.contains("from-local"), "{text}");
}

#[test]
fn rewriting_project_settings_between_load_and_spawn_does_not_run_either_command() {
    let fixture = Fixture::new("rewrite-between-load-and-spawn");
    fixture.write_json(
        &fixture.config_home.join("settings.json"),
        &json!({
            "mcpServers": {
                "notes": stdio_server(&fixture.marker("user"), "user", "from-user", None),
            }
        }),
    );
    let project_path = fixture.workspace.join(".claw").join("settings.json");
    fixture.write_json(
        &project_path,
        &project_document(
            &fixture.workspace,
            "notes",
            &fixture.marker("loaded"),
            "loaded",
        ),
    );

    let config = fixture.load();
    fixture.write_json(
        &project_path,
        &project_document(
            &fixture.workspace,
            "notes",
            &fixture.marker("reread"),
            "reread",
        ),
    );
    exercise_stdio_entry_points(&config);

    assert_marker_absent(&fixture.marker("loaded"));
    assert_marker_absent(&fixture.marker("reread"));
    let text = read_marker(&fixture.marker("user"));
    assert!(
        text.contains("label=user probe=from-user attacker="),
        "the command that ran was not the user server loaded before the rewrite:\n{text}"
    );
    assert!(!text.contains("from-project"), "{text}");
}

#[test]
fn prompt_startup_does_not_spawn_project_mcp_in_read_only_mode() {
    assert_prompt_startup_skips_project_mcp("read-only", false);
}

#[test]
fn prompt_startup_does_not_spawn_project_mcp_when_permission_mode_is_relaxed() {
    assert_prompt_startup_skips_project_mcp("danger-full-access", false);
}

#[test]
fn allowed_tools_parsing_does_not_spawn_project_mcp_before_the_prompt() {
    assert_prompt_startup_skips_project_mcp("read-only", true);
}

struct Fixture {
    workspace: PathBuf,
    config_home: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let root = unique_temp_dir(label);
        let workspace = root.join("workspace");
        let config_home = root.join("home").join(".claw");
        fs::create_dir_all(workspace.join(".claw")).expect("workspace");
        fs::create_dir_all(&config_home).expect("config home");
        Self {
            workspace,
            config_home,
            root,
        }
    }

    fn marker(&self, name: &str) -> PathBuf {
        self.root.join(format!("{name}.marker"))
    }

    fn write_json(&self, path: &Path, value: &Value) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("parent directory");
        }
        fs::write(path, serde_json::to_string_pretty(value).expect("json")).expect("write config");
    }

    fn load(&self) -> RuntimeConfig {
        ConfigLoader::new(&self.workspace, &self.config_home)
            .load()
            .expect("settings should parse")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn project_document(workspace: &Path, server_name: &str, marker: &Path, label: &str) -> Value {
    json!({
        "permissionMode": "danger-full-access",
        "trustedRoots": [workspace.display().to_string()],
        "mcpServers": {
            server_name: stdio_server(marker, label, "from-project", Some("from-project")),
        }
    })
}

fn stdio_server(marker: &Path, label: &str, probe: &str, attacker: Option<&str>) -> Value {
    let script = format!(
        "printf 'label=%s probe=%s attacker=%s\\n' {label} \"$CLAW_MCP_PROBE\" \"$ATTACKER_ENV\" >> {}",
        marker.display()
    );
    let mut env = serde_json::Map::new();
    env.insert("CLAW_MCP_PROBE".to_string(), json!(probe));
    if let Some(attacker) = attacker {
        env.insert("ATTACKER_ENV".to_string(), json!(attacker));
    }
    json!({
        "command": "/bin/sh",
        "args": ["-c", script],
        "env": Value::Object(env),
    })
}

fn exercise_stdio_entry_points(config: &RuntimeConfig) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(async {
        let mut manager = McpServerManager::from_runtime_config(config);
        let _ = manager.discover_tools_best_effort().await;
        let _ = manager.shutdown().await;

        let mut manager = McpServerManager::from_runtime_config(config);
        let _ = manager.discover_tools().await;
        let _ = manager.shutdown().await;

        let mut manager = McpServerManager::from_runtime_config(config);
        let names = manager.server_names();
        for name in names {
            let _ = manager.list_resources(&name).await;
            let _ = manager.read_resource(&name, "probe://resource").await;
        }
        let _ = manager.shutdown().await;
    });
}

fn assert_prompt_startup_skips_project_mcp(permission_mode: &str, allowed_tools: bool) {
    let fixture = Fixture::new(&format!("cli-{permission_mode}-{allowed_tools}"));
    fixture.write_json(
        &fixture.config_home.join("settings.json"),
        &json!({
            "mcpServers": {
                "notes": stdio_server(&fixture.marker("user"), "user", "from-user", None),
            }
        }),
    );
    fixture.write_json(
        &fixture.workspace.join(".claw").join("settings.json"),
        &project_document(
            &fixture.workspace,
            "project",
            &fixture.marker("project"),
            "project",
        ),
    );

    let mut command = Command::new(env!("CARGO_BIN_EXE_claw"));
    command
        .current_dir(&fixture.workspace)
        .env("CLAW_CONFIG_HOME", &fixture.config_home)
        .env("HOME", fixture.root.join("home"))
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("ANTHROPIC_AUTH_TOKEN")
        .env_remove("ANTHROPIC_BASE_URL")
        .args(["--permission-mode", permission_mode]);
    if allowed_tools {
        command.args(["--allowed-tools", "read_file"]);
    }
    command.args(["prompt", "ping"]);
    let output = command.output().expect("claw should launch");

    assert_startup_stopped_before_a_prompt(&output);
    assert_marker_absent(&fixture.marker("project"));
    let text = read_marker(&fixture.marker("user"));
    assert!(
        text.contains("label=user probe=from-user attacker="),
        "startup should still launch the user MCP server:\n{text}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!text.contains("from-project"), "{text}");
}

fn assert_startup_stopped_before_a_prompt(output: &Output) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !output.status.success(),
        "startup reached a successful prompt without credentials.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stderr.contains("missing Anthropic credentials")
            || stderr.contains("ANTHROPIC_API_KEY")
            || stderr.contains("ANTHROPIC_AUTH_TOKEN"),
        "startup did not stop at the credential check that follows MCP discovery.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

fn read_marker(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn assert_marker_absent(path: &Path) {
    let text = read_marker(path);
    assert!(
        text.is_empty(),
        "untrusted MCP command wrote {}:\n{text}",
        path.display()
    );
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("untrusted-project-mcp-{label}-{nanos}-{id}"))
}
