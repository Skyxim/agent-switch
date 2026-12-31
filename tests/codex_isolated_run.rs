#![cfg(unix)]

use agent_switch::crypto::env::EnvCryptoProvider;
use agent_switch::vault::{Account, Registry, Store};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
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

fn write_mock_codex(path: &Path) {
    let script = r#"#!/bin/sh
LOG="${TEST_CODEX_LOG_DIR:?missing mock codex log dir}/invocation.$$"
{
  printf 'BEGIN\n'
  printf 'ARGS'
  for arg in "$@"; do
    printf ' <%s>' "$arg"
  done
  printf '\n'
  printf 'ENV CODEX_HOME=%s\n' "${CODEX_HOME-<unset>}"
  printf 'ENV CODEX_CA_CERTIFICATE=%s\n' "${CODEX_CA_CERTIFICATE-<unset>}"
  printf 'ENV CODEX_INTERNAL_APP_SERVER_REMOTE_CONTROL_DISABLED=%s\n' "${CODEX_INTERNAL_APP_SERVER_REMOTE_CONTROL_DISABLED-<unset>}"
  for name in AGS_HOME AGS_KEY AGS_CRYPTO_PROVIDER OPENAI_API_KEY OPENAI_BASE_URL OPENAI_ACCESS_TOKEN CODEX_API_KEY CODEX_ACCESS_TOKEN RUST_LOG; do
    eval "is_set=\${$name+x}"
    if [ "$is_set" = x ]; then
      printf 'ENV %s=<set>\n' "$name"
    else
      printf 'ENV %s=<unset>\n' "$name"
    fi
  done
  printf 'END\n'
} >> "$LOG"
if [ "$1" = "--version" ]; then
  printf 'codex-cli 0.180.0\n'
fi
exit 0
"#;
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn isolated_run_cli_passes_profile_only_to_tui_and_cleans_up_on_app_server_exit() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let ags_home = root.join("ags-home");
    let codex_home = root.join("codex-home");
    let tmp_dir = root.join("tmp");
    let bin_dir = root.join("bin");
    fs::create_dir_all(ags_home.join("codex")).unwrap();
    fs::create_dir_all(&codex_home).unwrap();
    let expected_codex_home = fs::canonicalize(&codex_home).unwrap();
    fs::create_dir_all(&tmp_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let mock_codex = bin_dir.join("codex");
    write_mock_codex(&mock_codex);
    let log_dir = root.join("codex-logs");
    fs::create_dir_all(&log_dir).unwrap();

    let synthetic_key = "synthetic-env-key-not-a-real-secret";
    let synthetic_access = synthetic_jwt(
        "synthetic-account",
        "synthetic-user",
        "synthetic@example.invalid",
        "team",
    );
    let synthetic_refresh = "synthetic-refresh-token-not-real";
    let synthetic_id = synthetic_jwt(
        "synthetic-account",
        "synthetic-user",
        "synthetic@example.invalid",
        "team",
    );

    let store = Store::new(ags_home.join("codex"));
    let account = Account {
        key: "codex:synthetic-user".to_string(),
        alias: Some("work".to_string()),
        email: "synthetic@example.invalid".to_string(),
        plan: Some("team".to_string()),
        mode: Some("oauth".to_string()),
        added_at: Utc::now(),
        updated_at: None,
    };
    let mut registry = Registry::default();
    registry.accounts.push(account.clone());
    store.save_registry(&registry).unwrap();

    let raw = serde_json::to_vec(&json!({
        "auth_mode": "chatgpt",
        "tokens": {
            "access_token": synthetic_access,
            "refresh_token": synthetic_refresh,
            "id_token": synthetic_id,
            "account_id": "synthetic-account",
        }
    }))
    .unwrap();
    let crypto = EnvCryptoProvider::with_explicit_key(Some(synthetic_key));
    store.write_account(&account.key, &raw, &crypto).unwrap();
    let ciphertext_before = store.read_account_ciphertext(&account.key).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ags"))
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", bin_dir.display()))
        .env("HOME", root)
        .env("TMPDIR", &tmp_dir)
        .env("LANG", "C")
        .env("TEST_CODEX_LOG_DIR", &log_dir)
        .env("AGS_HOME", &ags_home)
        .env("AGS_CRYPTO_PROVIDER", "env")
        .env("AGS_KEY", synthetic_key)
        .env("CODEX_HOME", &codex_home)
        .env("CODEX_CA_CERTIFICATE", "/synthetic/ca-cert.pem")
        .env("OPENAI_API_KEY", "synthetic-openai-env-secret")
        .env("OPENAI_BASE_URL", "https://synthetic.invalid/v1")
        .env("OPENAI_ACCESS_TOKEN", "synthetic-openai-access-secret")
        .env("CODEX_API_KEY", "synthetic-codex-api-env-secret")
        .env("CODEX_ACCESS_TOKEN", "synthetic-codex-access-env-secret")
        .env("RUST_LOG", "trace")
        .args([
            "codex", "run", "work", "--", "-p", "team", "resume", "--last",
        ])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let secrets = [
        synthetic_key,
        synthetic_access.as_str(),
        synthetic_refresh,
        synthetic_id.as_str(),
        "synthetic-openai-env-secret",
        "synthetic-openai-access-secret",
        "synthetic-codex-api-env-secret",
        "synthetic-codex-access-env-secret",
    ];

    assert!(
        !output.status.success(),
        "mock app-server exit should fail fast"
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr.contains("Codex isolated session"));
    assert!(stderr.contains("Team/Workspace"));
    assert!(
        stderr.contains("Codex app-server"),
        "unexpected stderr: {stderr}"
    );
    for secret in secrets {
        assert!(!stdout.contains(secret), "stdout leaked a synthetic secret");
        assert!(!stderr.contains(secret), "stderr leaked a synthetic secret");
    }

    let log = fs::read_dir(&log_dir)
        .unwrap()
        .map(|entry| fs::read_to_string(entry.unwrap().path()).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    for secret in secrets {
        assert!(
            !log.contains(secret),
            "mock invocation log leaked a synthetic secret"
        );
    }
    let blocks: Vec<&str> = log
        .split("BEGIN\n")
        .skip(1)
        .map(|block| block.split("END\n").next().unwrap())
        .collect();
    assert_eq!(
        blocks.len(),
        3,
        "expected version, app-server and TUI invocations; log:\n{log}"
    );

    let version_blocks: Vec<&str> = blocks
        .iter()
        .copied()
        .filter(|block| block.contains("ARGS <--version>"))
        .collect();
    let coding_blocks: Vec<&str> = blocks
        .iter()
        .copied()
        .filter(|block| block.contains("<app-server>"))
        .collect();
    let tui_blocks: Vec<&str> = blocks
        .iter()
        .copied()
        .filter(|block| block.contains("<--remote>"))
        .collect();
    assert_eq!(version_blocks.len(), 1, "log:\n{log}");
    assert_eq!(coding_blocks.len(), 1, "log:\n{log}");
    assert_eq!(tui_blocks.len(), 1, "log:\n{log}");

    let coding = coding_blocks[0];
    assert!(
        coding.contains("ARGS <-c> <cli_auth_credentials_store=\"ephemeral\">"),
        "coding block:\n{coding}"
    );
    assert!(
        coding.contains("<app-server> <--stdio>"),
        "coding block:\n{coding}\nfull log:\n{log}"
    );
    assert!(
        !coding.contains("<-p>"),
        "app-server must not receive -p/--profile"
    );
    assert!(!coding.contains("<--profile>"));

    let tui = tui_blocks[0];
    assert!(
        !tui.contains("cli_auth_credentials_store"),
        "remote TUI cannot receive config overrides:\n{tui}"
    );
    assert!(tui.contains("<--remote> <unix://"));
    assert!(tui.contains("<-p> <team> <resume> <--last>"));

    for block in [coding, tui] {
        assert!(
            block.contains(&format!("ENV CODEX_HOME={}", expected_codex_home.display())),
            "CODEX_HOME mismatch (expected canonical {}; raw {}):\n{block}",
            expected_codex_home.display(),
            codex_home.display()
        );
        assert!(block.contains("ENV CODEX_CA_CERTIFICATE=/synthetic/ca-cert.pem"));
        for removed in [
            "AGS_HOME",
            "AGS_KEY",
            "AGS_CRYPTO_PROVIDER",
            "OPENAI_API_KEY",
            "OPENAI_BASE_URL",
            "OPENAI_ACCESS_TOKEN",
            "CODEX_API_KEY",
            "CODEX_ACCESS_TOKEN",
            "RUST_LOG",
        ] {
            assert!(
                block.contains(&format!("ENV {removed}=<unset>")),
                "{removed} reached the Codex child process:\n{block}"
            );
        }
    }

    assert!(
        fs::read_dir(&tmp_dir).unwrap().next().is_none(),
        "isolated socket directory must be removed after exit"
    );
    assert!(
        !codex_home.join("auth.json").exists(),
        "isolated run must not write desktop auth.json"
    );
    let registry_after = store.load_registry().unwrap();
    assert!(registry_after.active.is_none());
    assert!(registry_after.previous.is_none());
    assert_eq!(registry_after.accounts, vec![account.clone()]);
    assert_eq!(
        store.read_account_ciphertext(&account.key).unwrap(),
        ciphertext_before
    );
}
