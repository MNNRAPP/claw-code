//! Permissions on the OAuth credential store.
//!
//! Login and token refresh call `save_oauth_credentials`. Logout calls
//! `clear_oauth_credentials`. Both persist `credentials.json` through the same
//! writer. With umask 022 that writer must leave the credential directory at
//! mode 0700 and `credentials.json` at mode 0600, including the file created
//! for the atomic replace, and another local account must not be able to read
//! the stored tokens.

#![cfg(unix)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::time::{SystemTime, UNIX_EPOCH};

use runtime::{
    clear_oauth_credentials, credentials_path, load_oauth_credentials, save_oauth_credentials,
    OAuthTokenSet,
};

#[test]
fn oauth_credential_files_are_owner_only() {
    if std::env::var_os("CLAW_CREDENTIAL_PERMS_CHILD").is_none() {
        let status = reexec_named("oauth_credential_files_are_owner_only");
        assert!(
            status.success(),
            "credential permission checks failed under umask 022"
        );
        return;
    }

    let scratch = Scratch::new();
    assert_eq!(
        probe_created_file_mode(&scratch.root),
        0o644,
        "expected umask 022 to create an ordinary file as mode 0644"
    );

    let tokens = placeholder_token_set();
    assert_saved_store_is_owner_only(&scratch, "home-traversable", &tokens);
    assert_explicit_config_home_is_owner_only(&scratch, &tokens);
    assert_preexisting_loose_store_is_tightened(&scratch, &tokens);
    assert_clear_creates_owner_only_store(&scratch);
}

fn reexec_named(test_name: &str) -> ExitStatus {
    let exe = std::env::current_exe().expect("current test executable");
    Command::new("sh")
        .arg("-c")
        .arg("umask 022 && exec \"$0\" \"$@\"")
        .arg(exe)
        .arg("--exact")
        .arg("--test-threads=1")
        .arg(test_name)
        .env("CLAW_CREDENTIAL_PERMS_CHILD", "1")
        .status()
        .expect("re-exec")
}

fn assert_saved_store_is_owner_only(scratch: &Scratch, name: &str, tokens: &OAuthTokenSet) {
    let home = scratch.child(name);
    fs::create_dir_all(&home).expect("create home");
    set_mode(&home, 0o755);
    std::env::remove_var("CLAW_CONFIG_HOME");
    std::env::remove_var("USERPROFILE");
    std::env::set_var("HOME", &home);

    save_oauth_credentials(tokens).expect("save credentials");
    let path = credentials_path().expect("credentials path");
    assert_eq!(
        load_oauth_credentials().expect("load credentials"),
        Some(tokens.clone()),
        "owner must still be able to load saved credentials"
    );
    assert_store_is_owner_only(&path);

    save_oauth_credentials(tokens).expect("rewrite credentials");
    assert_eq!(
        load_oauth_credentials().expect("reload credentials"),
        Some(tokens.clone())
    );
    assert_store_is_owner_only(&path);

    clear_oauth_credentials().expect("clear credentials");
    assert_eq!(load_oauth_credentials().expect("load cleared"), None);
    assert_store_is_owner_only(&path);
}

fn assert_explicit_config_home_is_owner_only(scratch: &Scratch, tokens: &OAuthTokenSet) {
    let config_home = scratch.child("explicit-config");
    std::env::set_var("CLAW_CONFIG_HOME", &config_home);
    save_oauth_credentials(tokens).expect("save credentials in CLAW_CONFIG_HOME");
    let path = credentials_path().expect("explicit credentials path");
    assert_eq!(path.parent(), Some(config_home.as_path()));
    assert_store_is_owner_only(&path);
}

fn assert_preexisting_loose_store_is_tightened(scratch: &Scratch, tokens: &OAuthTokenSet) {
    let config_home = scratch.child("preexisting");
    fs::create_dir_all(&config_home).expect("preexisting config home");
    set_mode(&config_home, 0o755);
    let path = config_home.join("credentials.json");
    fs::write(&path, "{}\n").expect("seed loose credentials file");
    set_mode(&path, 0o644);
    std::env::set_var("CLAW_CONFIG_HOME", &config_home);

    save_oauth_credentials(tokens).expect("replace loose credentials");
    assert_store_is_owner_only(&path);
}

fn assert_clear_creates_owner_only_store(scratch: &Scratch) {
    let config_home = scratch.child("clear-first");
    std::env::set_var("CLAW_CONFIG_HOME", &config_home);
    clear_oauth_credentials().expect("clear creates credential store");
    let path = credentials_path().expect("cleared credentials path");
    assert_store_is_owner_only(&path);
}

fn assert_store_is_owner_only(credentials: &Path) {
    let directory = credentials.parent().expect("credential directory");
    let temp = credentials.with_extension("json.tmp");
    assert!(
        !temp.exists(),
        "temporary credential file must not remain at {}",
        temp.display()
    );
    let file_mode = unix_mode(credentials);
    let directory_mode = unix_mode(directory);
    assert!(
        !other_local_user_can_read(credentials),
        "another local account read {} (file mode {file_mode:04o}, directory mode {directory_mode:04o})",
        credentials.display()
    );
    assert_eq!(
        file_mode, 0o600,
        "credentials.json must be owner read/write only"
    );
    assert_eq!(
        directory_mode, 0o700,
        "credential directory must be owner access only"
    );
}

fn other_local_user_can_read(path: &Path) -> bool {
    let output = Command::new("sudo")
        .args(["-n", "-u", "nobody", "cat", "--"])
        .arg(path)
        .output()
        .expect("switch to nobody and read the credential file");
    if output.status.success() {
        return !output.stdout.is_empty();
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("a password is required") && !stderr.contains("password is required"),
        "sudo -n could not switch to nobody: {stderr}"
    );
    false
}

fn probe_created_file_mode(directory: &Path) -> u32 {
    let probe = directory.join("umask-probe");
    fs::write(&probe, b"probe").expect("write umask probe");
    unix_mode(&probe)
}

fn placeholder_token_set() -> OAuthTokenSet {
    OAuthTokenSet {
        access_token: "placeholder-access".to_string(),
        refresh_token: Some("placeholder-refresh".to_string()),
        expires_at: Some(1),
        scopes: vec!["placeholder:scope".to_string()],
    }
}

fn unix_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .unwrap_or_else(|error| panic!("metadata for {}: {error}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path)
        .unwrap_or_else(|error| panic!("metadata for {}: {error}", path.display()))
        .permissions();
    permissions.set_mode(mode);
    fs::set_permissions(path, permissions)
        .unwrap_or_else(|error| panic!("chmod {}: {error}", path.display()));
}

struct Scratch {
    root: PathBuf,
    saved_home: Option<OsString>,
    saved_userprofile: Option<OsString>,
    saved_claw: Option<OsString>,
}

impl Scratch {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("claw-oauth-perms-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&root).expect("create scratch directory");
        set_mode(&root, 0o755);
        Self {
            root,
            saved_home: std::env::var_os("HOME"),
            saved_userprofile: std::env::var_os("USERPROFILE"),
            saved_claw: std::env::var_os("CLAW_CONFIG_HOME"),
        }
    }

    fn child(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        restore_env("HOME", &self.saved_home);
        restore_env("USERPROFILE", &self.saved_userprofile);
        restore_env("CLAW_CONFIG_HOME", &self.saved_claw);
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn restore_env(key: &str, value: &Option<OsString>) {
    match value {
        Some(value) => std::env::set_var(key, value),
        None => std::env::remove_var(key),
    }
}
