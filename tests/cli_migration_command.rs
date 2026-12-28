use std::process::Command;
use tempfile::tempdir;

fn isolated_command(home: &std::path::Path, provider: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ags"));
    command.env_clear();
    command.env("PATH", std::env::var_os("PATH").unwrap_or_default());
    command.env("AGS_HOME", home);
    command.env("AGS_CRYPTO_PROVIDER", provider);
    command
}

#[test]
fn crypto_migrate_preview_is_read_only_and_does_not_touch_keychain() {
    let home = tempdir().unwrap();
    let output = isolated_command(home.path(), "system")
        .args(["crypto", "migrate", "--preview"])
        .output()
        .expect("ags should start");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Credential storage migration"));
    assert!(stdout.contains("Preview only"));
    assert!(!home.path().join("codex").exists());
    assert!(!home.path().join("agy").exists());
}

#[test]
fn crypto_migrate_apply_accepts_explicit_env_key_without_echoing_it() {
    let home = tempdir().unwrap();
    let synthetic_key = "synthetic-migration-test-key";
    let output = isolated_command(home.path(), "env")
        .env("AGS_KEY", synthetic_key)
        .args(["crypto", "migrate", "--yes"])
        .output()
        .expect("ags should start");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("Migration complete"));
    assert!(!combined.contains(synthetic_key));
}

#[test]
fn top_level_migrate_env_preview_and_apply_use_config_without_touching_keychain() {
    let home = tempdir().unwrap();
    let vault = agent_switch::vault::Store::new(home.path().join("codex"));
    let secret = b"{\"token\":\"synthetic-cli-migrate-secret\"}";
    agent_switch::util::atomic_write(
        &vault.snapshot_path("codex:cli"),
        &[b"AGSPLAIN".as_slice(), secret].concat(),
    )
    .unwrap();
    let mut registry = agent_switch::vault::Registry::default();
    registry.accounts.push(agent_switch::vault::Account {
        key: "codex:cli".to_string(),
        alias: Some("cli".to_string()),
        email: "synthetic-cli@example.com".to_string(),
        plan: None,
        mode: None,
        added_at: chrono::Utc::now(),
        updated_at: None,
    });
    vault.save_registry(&registry).unwrap();
    std::fs::write(
        home.path().join("config.json"),
        r#"{"crypto_provider":"plain"}"#,
    )
    .unwrap();

    let preview = isolated_command(home.path(), "plain")
        .env_remove("AGS_KEY")
        .env_remove("AGS_CRYPTO_PROVIDER")
        .args(["migrate", "env", "--preview"])
        .output()
        .expect("ags should start");
    assert!(
        preview.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let preview_out = String::from_utf8_lossy(&preview.stdout);
    assert!(preview_out.contains("Current storage:   plain"));
    assert!(preview_out.contains("Preview only"));
    assert_eq!(
        std::fs::read_to_string(home.path().join("config.json")).unwrap(),
        r#"{"crypto_provider":"plain"}"#
    );

    let applied = isolated_command(home.path(), "plain")
        .env_remove("AGS_CRYPTO_PROVIDER")
        .env("AGS_KEY", "synthetic-cli-env-key")
        .args(["migrate", "env", "--yes"])
        .output()
        .expect("ags should start");
    assert!(
        applied.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(home.path().join("config.json")).unwrap(),
        "{\n  \"crypto_provider\": \"env\"\n}\n"
    );
    let snapshot = std::fs::read(vault.snapshot_path("codex:cli")).unwrap();
    assert_eq!(agent_switch::vault::snapshot_aes_scheme(&snapshot), Some(2));
}

#[test]
fn top_level_migrate_without_yes_fails_in_non_interactive_mode() {
    let home = tempdir().unwrap();
    let output = isolated_command(home.path(), "plain")
        .env_remove("AGS_CRYPTO_PROVIDER")
        .args(["migrate", "plain"])
        .output()
        .expect("ags should start");

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--yes"));
    assert!(!home.path().join("config.json").exists());
}
