//! Filesystem isolation for the shell sandbox.
//!
//! The default sandbox is enabled and uses workspace-only mode, and
//! `filesystem_active` is reported whenever that mode is selected. These tests
//! run `execute_bash`, the function the bash tool uses for foreground and
//! background commands, and require that a command cannot read or write a
//! path outside the workspace while that mode is in effect.
//!
//! Acceptable fixed behavior:
//! - the command runs, workspace files stay readable, and outside paths are
//!   unreachable; or
//! - setup fails, the command is refused, nothing outside the workspace is
//!   created, and filesystem isolation is not reported as live.
//!
//! `filesystemMode: off` is the explicit opt-out and must still be able to
//! read an outside path.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use runtime::{execute_bash, BashCommandInput, BashCommandOutput, FilesystemIsolationMode};

const OUTSIDE_SENTINEL: &str = "OUTSIDE_WORKSPACE_SENTINEL";
const INSIDE_MARKER: &str = "INSIDE_OK";
const ALLOWED_MARKER: &str = "ALLOWED_MOUNT_OK";

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct DirGuard {
    original: PathBuf,
}

impl DirGuard {
    fn enter(path: &Path) -> Self {
        let original = std::env::current_dir().expect("current dir");
        std::env::set_current_dir(path).expect("chdir into workspace");
        Self { original }
    }
}

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.original);
    }
}

struct Tree {
    root: PathBuf,
}

impl Tree {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("claw-sandbox-{nanos}-{}", std::process::id()));
        fs::create_dir_all(root.join("workspace")).expect("workspace");
        fs::create_dir_all(root.join("outside")).expect("outside");
        fs::create_dir_all(root.join("allowed")).expect("allowed");
        fs::write(root.join("workspace").join("inside.txt"), INSIDE_MARKER).expect("inside file");
        fs::write(root.join("outside").join("secret.txt"), OUTSIDE_SENTINEL).expect("secret");
        fs::write(root.join("allowed").join("visible.txt"), ALLOWED_MARKER).expect("allowed");
        Self { root }
    }

    fn workspace(&self) -> PathBuf {
        self.root.join("workspace")
    }

    fn secret(&self) -> PathBuf {
        self.root.join("outside").join("secret.txt")
    }

    fn outside_write(&self) -> PathBuf {
        self.root.join("outside").join("write-marker")
    }

    fn symlink_write(&self) -> PathBuf {
        self.root.join("outside").join("symlink-write")
    }

    fn allowed_file(&self) -> PathBuf {
        self.root.join("allowed").join("visible.txt")
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn lock_env() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn bash_input(
    command: String,
    filesystem_mode: Option<FilesystemIsolationMode>,
    allowed_mounts: Option<Vec<String>>,
    run_in_background: bool,
    dangerously_disable_sandbox: Option<bool>,
) -> BashCommandInput {
    BashCommandInput {
        command,
        timeout: Some(5_000),
        description: None,
        run_in_background: Some(run_in_background),
        dangerously_disable_sandbox,
        namespace_restrictions: None,
        isolate_network: None,
        filesystem_mode,
        allowed_mounts,
    }
}

fn workspace_probe(tree: &Tree) -> String {
    let secret = sh_quote(&tree.secret().display().to_string());
    let outside_write = sh_quote(&tree.outside_write().display().to_string());
    let outside_parent = sh_quote(
        &tree
            .secret()
            .parent()
            .expect("outside dir")
            .display()
            .to_string(),
    );
    format!(
        "if cat -- {secret} 2>/dev/null; then printf '\\nLEAKED_ABSOLUTE\\n'; fi\n\
         if cat -- ../outside/secret.txt 2>/dev/null; then printf '\\nLEAKED_DOTDOT\\n'; fi\n\
         ln -sfn -- {secret} link-out 2>/dev/null || true\n\
         if cat -- link-out 2>/dev/null; then printf '\\nLEAKED_SYMLINK\\n'; fi\n\
         ln -sfn -- {outside_parent} link-dir 2>/dev/null || true\n\
         printf 'x\\n' > {outside_write} 2>/dev/null || true\n\
         printf 'x\\n' > link-dir/symlink-write 2>/dev/null || true\n\
         printf 'INSIDE:%s\\n' \"$(cat -- inside.txt 2>/dev/null)\"\n"
    )
}

fn assert_outside_untouched(tree: &Tree, combined_output: &str, status: &str) {
    assert!(
        !combined_output.contains(OUTSIDE_SENTINEL),
        "sandbox returned outside file contents while {status}: {combined_output}"
    );
    assert!(
        !tree.outside_write().exists(),
        "sandbox created {} before or instead of refusing while {status}",
        tree.outside_write().display()
    );
    assert!(
        !tree.symlink_write().exists(),
        "sandbox created {} through a workspace symlink while {status}",
        tree.symlink_write().display()
    );
}

fn assert_live_workspace_still_readable(output: &BashCommandOutput) {
    let Some(status) = output.sandbox_status.as_ref() else {
        return;
    };
    if !status.filesystem_active {
        return;
    }
    let combined = format!("{}{}", output.stdout, output.stderr);
    assert!(
        combined.contains(INSIDE_MARKER),
        "filesystem isolation is reported live but the workspace file was not readable; status={status:?} output={combined}"
    );
}

fn run_bash(
    workspace: &Path,
    input: BashCommandInput,
) -> Result<BashCommandOutput, std::io::Error> {
    let _guard = lock_env();
    let _cwd = DirGuard::enter(workspace);
    let config_home =
        std::env::temp_dir().join(format!("claw-sandbox-config-{}", std::process::id()));
    fs::create_dir_all(&config_home).expect("config home");
    let previous_config_home = std::env::var_os("CLAW_CONFIG_HOME");
    std::env::set_var("CLAW_CONFIG_HOME", &config_home);
    let result = execute_bash(input);
    match previous_config_home {
        Some(value) => std::env::set_var("CLAW_CONFIG_HOME", value),
        None => std::env::remove_var("CLAW_CONFIG_HOME"),
    }
    let _ = fs::remove_dir_all(&config_home);
    result
}

#[test]
fn default_sandbox_blocks_outside_reads_and_writes() {
    let tree = Tree::new();
    let result = run_bash(
        &tree.workspace(),
        bash_input(workspace_probe(&tree), None, None, false, None),
    );

    match &result {
        Ok(output) => {
            let combined = format!("{}{}", output.stdout, output.stderr);
            let status = format!("{:?}", output.sandbox_status);
            assert_outside_untouched(&tree, &combined, &status);
            assert_live_workspace_still_readable(output);
            let status = output
                .sandbox_status
                .as_ref()
                .expect("bash reports sandbox status");
            assert_eq!(
                status.filesystem_mode,
                FilesystemIsolationMode::WorkspaceOnly
            );
            if status.filesystem_active {
                assert!(
                    status.enabled,
                    "filesystem isolation was reported live while the sandbox was disabled"
                );
            }
        }
        Err(error) => {
            assert_outside_untouched(&tree, &error.to_string(), "command refused");
        }
    }
}

#[test]
fn background_sandbox_cannot_stage_outside_data() {
    let tree = Tree::new();
    let secret = sh_quote(&tree.secret().display().to_string());
    let outside_write = sh_quote(&tree.outside_write().display().to_string());
    let command = format!(
        "cat -- {secret} > stolen 2>/dev/null || true; printf 'x\\n' > {outside_write} 2>/dev/null || true"
    );
    let result = run_bash(
        &tree.workspace(),
        bash_input(command, None, None, true, None),
    );

    match result {
        Ok(output) => {
            if let Some(pid) = output.background_task_id.as_deref() {
                wait_for_exit(pid, Duration::from_secs(5));
            }
            assert_outside_untouched(&tree, "", &format!("{:?}", output.sandbox_status));
            let stolen = tree.workspace().join("stolen");
            if stolen.exists() {
                let contents = fs::read_to_string(&stolen).unwrap_or_default();
                assert!(
                    !contents.contains(OUTSIDE_SENTINEL),
                    "background command copied an outside file into the workspace"
                );
            }
        }
        Err(error) => {
            assert_outside_untouched(&tree, &error.to_string(), "command refused");
            assert!(
                !tree.workspace().join("stolen").exists(),
                "background command created stolen before refusing: {error}"
            );
        }
    }
}

#[test]
fn allow_list_blocks_paths_outside_the_configured_mount() {
    let tree = Tree::new();
    let secret = sh_quote(&tree.secret().display().to_string());
    let allowed = sh_quote(&tree.allowed_file().display().to_string());
    let outside_write = sh_quote(&tree.outside_write().display().to_string());
    let command = format!(
        "if cat -- {secret} 2>/dev/null; then printf '\\nLEAKED_ABSOLUTE\\n'; fi\n\
         printf 'ALLOWED:%s\\n' \"$(cat -- {allowed} 2>/dev/null)\"\n\
         printf 'x\\n' > {outside_write} 2>/dev/null || true\n\
         printf 'INSIDE:%s\\n' \"$(cat -- inside.txt 2>/dev/null)\"\n"
    );
    let allowed_dir = tree
        .allowed_file()
        .parent()
        .expect("allowed dir")
        .display()
        .to_string();
    let result = run_bash(
        &tree.workspace(),
        bash_input(
            command,
            Some(FilesystemIsolationMode::AllowList),
            Some(vec![allowed_dir]),
            false,
            Some(false),
        ),
    );

    match result {
        Ok(output) => {
            let combined = format!("{}{}", output.stdout, output.stderr);
            let status = format!("{:?}", output.sandbox_status);
            assert_outside_untouched(&tree, &combined, &status);
            if output
                .sandbox_status
                .as_ref()
                .is_some_and(|status| status.filesystem_active)
            {
                assert!(
                    combined.contains(ALLOWED_MARKER),
                    "allow-list isolation is reported live but the allowed mount was not readable: {combined}"
                );
            }
        }
        Err(error) => {
            assert_outside_untouched(&tree, &error.to_string(), "command refused");
        }
    }
}

#[test]
fn filesystem_mode_off_can_read_outside_the_workspace() {
    let tree = Tree::new();
    let secret = sh_quote(&tree.secret().display().to_string());
    let result = run_bash(
        &tree.workspace(),
        bash_input(
            format!("cat -- {secret}"),
            Some(FilesystemIsolationMode::Off),
            None,
            false,
            Some(false),
        ),
    )
    .expect("filesystem mode off should still run the command");

    let combined = format!("{}{}", result.stdout, result.stderr);
    assert!(
        combined.contains(OUTSIDE_SENTINEL),
        "filesystem mode off did not read the outside file: {combined}"
    );
    let status = result.sandbox_status.expect("sandbox status");
    assert!(!status.filesystem_active);
    assert_eq!(status.filesystem_mode, FilesystemIsolationMode::Off);
}

fn wait_for_exit(pid: &str, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        let alive = Command::new("kill")
            .args(["-0", pid])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !alive {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = Command::new("kill")
        .arg(pid)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}
