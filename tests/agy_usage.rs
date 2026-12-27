#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use tempfile::tempdir;

#[test]
fn agy_usage_delegates_to_cli_without_vault_credentials() {
    let dir = tempdir().unwrap();
    let agy = dir.path().join("agy");
    fs::write(
        &agy,
        r#"#!/bin/sh
set -eu
[ "$#" -eq 2 ] && [ "$1" = '-p' ] && [ "$2" = '/usage' ] || exit 20
[ -z "${AGS_KEY+x}" ] && [ -z "${AGY_KEYRING_DATA+x}" ] || exit 21
if read -r ignored; then exit 22; fi
if [ "${AGY_TEST_FAIL:-}" = '1' ]; then
    printf '%s\n' '<SECRET>' >&2
    exit 3
fi
printf '%s\n' 'Gemini  5h  80%'
"#,
    )
    .unwrap();
    fs::set_permissions(&agy, fs::Permissions::from_mode(0o700)).unwrap();

    // 无效注册表用于验证用量查询独立于本地凭证库。
    let vault = dir.path().join("vault");
    fs::create_dir_all(vault.join("agy")).unwrap();
    fs::write(vault.join("agy/registry.json"), b"invalid registry").unwrap();
    let stdin = dir.path().join("stdin");
    fs::write(&stdin, b"unexpected input\n").unwrap();

    let run_ags = |args: &[&str], fail: bool| {
        Command::new(env!("CARGO_BIN_EXE_ags"))
            .args(args)
            .env_clear()
            .env("PATH", dir.path())
            .env("AGS_HOME", &vault)
            .env("AGS_KEY", "<SECRET>")
            .env("AGY_KEYRING_DATA", "<SECRET>")
            .env("AGY_TEST_FAIL", if fail { "1" } else { "0" })
            .stdin(fs::File::open(&stdin).unwrap())
            .output()
            .unwrap()
    };

    for args in [&["agy", "usage"][..], &["usage", "agy"], &["usage"]] {
        let output = run_ags(args, false);
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(stdout.matches("Gemini  5h  80%").count(), 1);
        if args == ["usage"] {
            assert!(stdout.contains("No saved Codex accounts"));
        }
    }

    let output = run_ags(&["agy", "usage"], true);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("`agy -p /usage` failed"));
    assert!(!stderr.contains("<SECRET>"));
}
