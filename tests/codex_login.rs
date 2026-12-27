#![cfg(unix)]

use agent_switch::crypto::env::EnvCryptoProvider;
use agent_switch::vault::{classify_snapshot, SnapshotFrame, Store};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn synthetic_jwt(account_id: &str, user_id: &str, email: &str, plan: &str) -> String {
    let payload = json!({
        "sub": user_id,
        "email": email,
        "https://api.openai.com/auth": {
            "chatgpt_account_id": account_id,
            "chatgpt_user_id": user_id,
            "chatgpt_plan_type": plan,
        }
    });
    format!(
        "e30.{}.synthetic-signature",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
    )
}

fn write_mock_login_codex(path: &Path, mode: &str) {
    let script = format!(
        r#"#!/bin/sh
LOG="${{TEST_CODEX_LOG_DIR:?missing mock log dir}}/invocation.$$"
mkdir -p "${{TMPDIR:?missing tmp dir}}/mock-codex-active"
printf '%s' "$$" > "${{TMPDIR}}/mock-codex-active/pid"
{{
  printf 'BEGIN\n'
  printf 'ARGS'
  for arg in "$@"; do printf ' <%s>' "$arg"; done
  printf '\n'
  printf 'ENV CODEX_HOME=%s\n' "${{CODEX_HOME-<unset>}}"
  for name in AGS_HOME AGS_KEY AGS_CRYPTO_PROVIDER OPENAI_API_KEY OPENAI_BASE_URL OPENAI_ACCESS_TOKEN CODEX_AUTH_PATH CODEX_API_KEY CODEX_ACCESS_TOKEN RUST_LOG; do
    eval "is_set=\${{$name+x}}"
    if [ "$is_set" = x ]; then printf 'ENV %s=<set>\n' "$name"; else printf 'ENV %s=<unset>\n' "$name"; fi
  done
  if [ -n "${{CODEX_CA_CERTIFICATE-}}" ]; then
    printf 'ENV CODEX_CA_CERTIFICATE=<set>\n'
  else
    printf 'ENV CODEX_CA_CERTIFICATE=<unset>\n'
  fi
  printf 'END\n'
}} >> "$LOG"
mode={mode}
case "$mode" in
  fail) exit 7 ;;
  hang)
    printf '%s' '{{"auth_mode":"chatgpt","tokens":{{"access_token":"{access}","refresh_token":"{refresh}"}}}}' > "$CODEX_HOME/auth.json"
    sleep 30
    exit 0
    ;;
  invalid) printf '{{not-json' > "$CODEX_HOME/auth.json"; exit 0 ;;
  missing) exit 0 ;;
  apikey) printf '%s' '{{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-api-key"}}' > "$CODEX_HOME/auth.json"; exit 0 ;;
  ok)
    printf '%s' '{{"auth_mode":"chatgpt","tokens":{{"access_token":"{access}","refresh_token":"{refresh}","id_token":"{id}","account_id":"{account}"}}}}' > "$CODEX_HOME/auth.json"
    exit 0
    ;;
esac
"#,
        mode = mode,
        access = synthetic_jwt(
            "synthetic-account",
            "synthetic-user",
            "synthetic@example.invalid",
            "team"
        ),
        refresh = "synthetic-refresh-token-not-real",
        id = synthetic_jwt(
            "synthetic-account",
            "synthetic-user",
            "synthetic@example.invalid",
            "team"
        ),
        account = "synthetic-account",
    );
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn run_login(
    root: &Path,
    mode: &str,
    extra_args: &[&str],
    ags_key: Option<&str>,
) -> std::process::Output {
    let _ = mode;
    let mut command = Command::new(env!("CARGO_BIN_EXE_ags"));
    command
        .env_clear()
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", root.join("bin").display()),
        )
        .env("HOME", root.join("home"))
        .env("TMPDIR", root.join("tmp"))
        .env("LANG", "C")
        .env("TEST_CODEX_LOG_DIR", root.join("logs"))
        .env("AGS_HOME", root.join("ags-home"))
        .env("AGS_CRYPTO_PROVIDER", "env")
        .env("CODEX_HOME", root.join("default-codex"))
        .env("CODEX_CA_CERTIFICATE", "/synthetic/ca-cert.pem")
        .env("OPENAI_API_KEY", "synthetic-openai-secret")
        .env("CODEX_ACCESS_TOKEN", "synthetic-codex-secret")
        .env("RUST_LOG", "trace");
    if let Some(key) = ags_key {
        command.env("AGS_KEY", key);
    };
    command.args(["codex", "login"]);
    command.args(extra_args);
    command.output().unwrap()
}

fn run_login_command(root: &Path, extra_args: &[&str], ags_key: Option<&str>) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ags"));
    command
        .env_clear()
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", root.join("bin").display()),
        )
        .env("HOME", root.join("home"))
        .env("TMPDIR", root.join("tmp"))
        .env("LANG", "C")
        .env("TEST_CODEX_LOG_DIR", root.join("logs"))
        .env("AGS_HOME", root.join("ags-home"))
        .env("AGS_CRYPTO_PROVIDER", "env")
        .env("CODEX_HOME", root.join("default-codex"))
        .env("CODEX_CA_CERTIFICATE", "/synthetic/ca-cert.pem")
        .env("OPENAI_API_KEY", "synthetic-openai-secret")
        .env("CODEX_ACCESS_TOKEN", "synthetic-codex-secret")
        .env("RUST_LOG", "trace");
    if let Some(key) = ags_key {
        command.env("AGS_KEY", key);
    }
    command.args(["codex", "login"]);
    command.args(extra_args);
    command
}

fn prepare_root(mode: &str) -> tempfile::TempDir {
    let dir = tempdir().unwrap();
    let root = dir.path();
    for sub in [
        "bin",
        "home/.codex",
        "default-codex",
        "tmp",
        "logs",
        "ags-home",
    ] {
        fs::create_dir_all(root.join(sub)).unwrap();
    }
    fs::write(root.join("home/.codex/auth.json"), b"desktop-sentinel").unwrap();
    fs::write(root.join("default-codex/auth.json"), b"default-sentinel").unwrap();
    write_mock_login_codex(&root.join("bin/codex"), mode);
    dir
}

fn assert_no_sensitive_tree(root: &Path, secrets: &[&str]) {
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    walk(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
    }
    let mut files = Vec::new();
    walk(root, &mut files);
    for path in files {
        if path.starts_with(root.join("bin")) {
            continue;
        }
        if let Ok(bytes) = fs::read(&path) {
            let text = String::from_utf8_lossy(&bytes);
            for secret in secrets {
                assert!(
                    !text.contains(secret),
                    "secret leaked into {}",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn login_imports_synthetic_oauth_only_from_isolated_home_and_cleans_up() {
    let dir = prepare_root("ok");
    let root = dir.path();
    let key = "synthetic-ags-key-not-real";
    let output = run_login(root, "ok", &["work"], Some(key));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("work") || stdout.contains("synthetic@example.invalid"));
    assert_eq!(
        fs::read(root.join("home/.codex/auth.json")).unwrap(),
        b"desktop-sentinel"
    );
    assert_eq!(
        fs::read(root.join("default-codex/auth.json")).unwrap(),
        b"default-sentinel"
    );

    let store = Store::new(root.join("ags-home/codex"));
    let crypto = EnvCryptoProvider::with_explicit_key(Some(key));
    let reg = store.load_registry().unwrap();
    assert_eq!(reg.accounts.len(), 1);
    assert_eq!(reg.accounts[0].alias.as_deref(), Some("work"));
    assert_eq!(reg.accounts[0].email, "synthetic@example.invalid");
    assert_eq!(reg.active, None, "login must not change global active");
    let account_key = reg.accounts[0].key.clone();
    let ciphertext = store.read_account_ciphertext(&account_key).unwrap();
    assert_eq!(classify_snapshot(&ciphertext), SnapshotFrame::AesV1);
    let raw = store.read_account(&account_key, &crypto).unwrap();
    let raw_text = String::from_utf8_lossy(&raw);
    assert!(raw_text.contains("synthetic-refresh-token-not-real"));
    assert!(raw_text.contains("synthetic-signature"));

    let log = fs::read_dir(root.join("logs"))
        .unwrap()
        .map(|e| fs::read_to_string(e.unwrap().path()).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        log.contains("ARGS <-c> <cli_auth_credentials_store=\"file\"> <login>"),
        "log:\n{log}"
    );
    assert!(log.contains("ENV CODEX_HOME="));
    assert!(!log.contains(&root.join("default-codex").display().to_string()));
    assert!(log.contains("ENV CODEX_CA_CERTIFICATE=<set>"));
    for name in [
        "AGS_HOME",
        "AGS_KEY",
        "AGS_CRYPTO_PROVIDER",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OPENAI_ACCESS_TOKEN",
        "CODEX_AUTH_PATH",
        "CODEX_API_KEY",
        "CODEX_ACCESS_TOKEN",
        "RUST_LOG",
    ] {
        assert!(log.contains(&format!("ENV {name}=<unset>")), "log:\n{log}");
    }
    assert!(!root.join("tmp").read_dir().unwrap().flatten().any(|e| e
        .file_name()
        .to_string_lossy()
        .starts_with("ags-codex-login-")));
    assert!(!root.join("ags-home/codex/backups").exists());
    assert_no_sensitive_tree(
        root,
        &[
            key,
            "synthetic-refresh-token-not-real",
            "synthetic-signature",
        ],
    );
}

#[test]
fn repeat_replaces_existing_account_atomically() {
    let dir = prepare_root("ok");
    let root = dir.path();
    let key = "synthetic-ags-key-not-real";
    assert!(run_login(root, "ok", &["work"], Some(key)).status.success());
    let store = Store::new(root.join("ags-home/codex"));
    let account_key = store.load_registry().unwrap().accounts[0].key.clone();
    let before = store.read_account_ciphertext(&account_key).unwrap();

    let repeat = run_login(root, "ok", &["work"], Some(key));
    assert!(repeat.status.success());
    let after = store.read_account_ciphertext(&account_key).unwrap();
    assert_ne!(after, before);
    assert_eq!(classify_snapshot(&after), SnapshotFrame::AesV1);
    assert_eq!(store.load_registry().unwrap().accounts.len(), 1);
}

#[test]
fn failures_cancel_without_changing_existing_account_or_leaking_auth() {
    let dir = prepare_root("fail");
    let root = dir.path();
    let key = "synthetic-ags-key-not-real";
    let output = run_login(root, "fail", &["work"], Some(key));
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Official Codex login"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!root.join("ags-home/codex/registry.json").exists());
    for mode in ["invalid", "missing", "apikey"] {
        write_mock_login_codex(&root.join("bin/codex"), mode);
        let output = run_login(root, mode, &["work"], Some(key));
        assert!(!output.status.success(), "mode {mode} should fail");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("synthetic-refresh-token-not-real")
                && !stderr.contains("synthetic-signature"),
            "failure leaked synthetic auth: {stderr}"
        );
        assert!(!root.join("ags-home/codex/registry.json").exists());
    }
    assert_no_sensitive_tree(root, &["synthetic-openai-secret", "synthetic-codex-secret"]);
}

#[test]
fn device_auth_flag_is_passed_to_official_login() {
    let dir = prepare_root("ok");
    let root = dir.path();
    let key = "synthetic-ags-key-not-real";
    let output = run_login(root, "ok", &["work", "--device-auth"], Some(key));
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let log = fs::read_dir(root.join("logs"))
        .unwrap()
        .map(|entry| fs::read_to_string(entry.unwrap().path()).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        log.contains("ARGS <-c> <cli_auth_credentials_store=\"file\"> <login> <--device-auth>"),
        "log:\n{log}"
    );
}

#[test]
fn unavailable_env_storage_fails_before_launching_codex() {
    let dir = prepare_root("ok");
    let root = dir.path();
    let mut command = run_login_command(root, &["work"], None);
    command.env("AGS_CRYPTO_PROVIDER", "env");
    command.env_remove("AGS_KEY");
    let output = command.output().unwrap();
    assert!(!output.status.success(), "env without AGS_KEY must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("AGS_KEY") || stderr.contains("write"),
        "stderr: {stderr}"
    );
    assert!(
        fs::read_dir(root.join("logs")).unwrap().next().is_none(),
        "mock codex must not run when env key is unavailable"
    );
    assert!(!root.join("tmp").read_dir().unwrap().flatten().any(|e| e
        .file_name()
        .to_string_lossy()
        .starts_with("ags-codex-login-")));
    assert!(!root.join("ags-home/codex/registry.json").exists());
}

#[test]
fn explicit_plain_storage_saves_login_with_agsplain_frame() {
    let dir = prepare_root("ok");
    let root = dir.path();
    let mut command = run_login_command(root, &["work"], None);
    command.env("AGS_CRYPTO_PROVIDER", "plain");
    command.env_remove("AGS_KEY");
    let output = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stdout={stdout}\nstderr={stderr}");

    let store = Store::new(root.join("ags-home/codex"));
    let account_key = store.load_registry().unwrap().accounts[0].key.clone();
    let ciphertext = store.read_account_ciphertext(&account_key).unwrap();
    assert_eq!(classify_snapshot(&ciphertext), SnapshotFrame::Plaintext);
    assert!(ciphertext.starts_with(b"AGSPLAIN"));
    assert!(String::from_utf8_lossy(&ciphertext).contains("synthetic-refresh-token-not-real"));
}

#[test]
fn failed_or_cancelled_login_preserves_existing_account_and_cleans_up() {
    let dir = prepare_root("ok");
    let root = dir.path();
    let key = "synthetic-ags-key-not-real";
    assert!(run_login(root, "ok", &["work"], Some(key)).status.success());
    let store = Store::new(root.join("ags-home/codex"));
    let reg_before = store.load_registry().unwrap();
    let key_before = reg_before.accounts[0].key.clone();
    let ciphertext_before = store.read_account_ciphertext(&key_before).unwrap();
    let registry_before = fs::read(store.registry_path()).unwrap();

    for mode in ["fail", "invalid", "missing", "apikey"] {
        write_mock_login_codex(&root.join("bin/codex"), mode);
        let output = run_login(root, mode, &["work"], Some(key));
        assert!(!output.status.success(), "mode {mode} should fail");
        assert_eq!(
            store.read_account_ciphertext(&key_before).unwrap(),
            ciphertext_before
        );
        assert_eq!(fs::read(store.registry_path()).unwrap(), registry_before);
    }

    write_mock_login_codex(&root.join("bin/codex"), "hang");
    let mut child = run_login_command(root, &["work"], Some(key))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let ags_pid = child.id() as i32;
    let pid_file = root.join("tmp/mock-codex-active/pid");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !pid_file.exists() {
        assert!(Instant::now() < deadline, "mock codex did not start");
        std::thread::sleep(Duration::from_millis(25));
    }
    let mock_pid: i32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let _ = fs::remove_file(&pid_file);
    // 测试环境没有控制终端，不能依赖 tty 下发 Ctrl-C；直接向 AGS 发送
    // SIGINT 以覆盖其 tokio::signal::ctrl_c() 取消清理分支。
    let _ = mock_pid;
    assert_eq!(unsafe { libc::kill(ags_pid, libc::SIGINT) }, 0);
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "cancelled AGS did not exit");
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(!status.success(), "cancelled AGS must exit non-zero");
    assert_eq!(
        store.read_account_ciphertext(&key_before).unwrap(),
        ciphertext_before
    );
    assert_eq!(fs::read(store.registry_path()).unwrap(), registry_before);
    assert!(
        unsafe { libc::kill(mock_pid, 0) } != 0,
        "mock codex child must be terminated on cancellation"
    );
    assert!(!root.join("tmp").read_dir().unwrap().flatten().any(|e| e
        .file_name()
        .to_string_lossy()
        .starts_with("ags-codex-login-")));
    assert_eq!(
        fs::read(root.join("home/.codex/auth.json")).unwrap(),
        b"desktop-sentinel"
    );
    assert_eq!(
        fs::read(root.join("default-codex/auth.json")).unwrap(),
        b"default-sentinel"
    );
}
