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
