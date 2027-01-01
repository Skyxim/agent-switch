use std::process::Command;

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ags"));
    command.env_clear();
    command.env("PATH", std::env::var_os("PATH").unwrap_or_default());
    command
}

#[test]
fn codex_run_help_documents_isolated_use_and_passthrough() {
    let output = binary()
        .args(["codex", "run", "--help"])
        .output()
        .expect("ags should start");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Use a saved Codex account"));
    assert!(stdout.contains("[CODEX_ARGS]"));
    assert!(
        stdout.contains("alias: use") || stdout.contains("aliases: use") || stdout.contains("use")
    );
    assert!(stdout.contains("passed through unchanged"));
}

#[test]
fn crypto_migrate_help_requires_explicit_preview_or_apply() {
    let output = binary()
        .args(["crypto", "migrate", "--help"])
        .output()
        .expect("ags should start");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--preview"));
    assert!(stdout.contains("--yes"));
}

#[test]
fn top_level_migrate_help_documents_safe_workflow() {
    let output = binary()
        .args(["migrate", "--help"])
        .output()
        .expect("ags should start");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("system (alias: keyring), env, or plain (alias: none)"));
    assert!(stdout.contains("--preview"));
    assert!(stdout.contains("--yes"));
}

#[test]
fn top_level_migrate_without_target_is_rejected_during_parsing() {
    let output = binary()
        .args(["migrate"])
        .output()
        .expect("ags should start");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("ENGINE") || stderr.contains("required"));
}

#[test]
fn crypto_migrate_without_mode_is_rejected_during_parsing() {
    let output = binary()
        .args(["crypto", "migrate"])
        .output()
        .expect("ags should start");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--preview") || stderr.contains("--yes"));
}

#[test]
fn codex_help_distinguishes_global_switch_from_isolated_run() {
    let output = binary()
        .args(["codex", "--help"])
        .output()
        .expect("ags should start");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("run"));
    assert!(stdout.contains("use"));
    assert!(stdout.contains("Switch the active Codex account"));
    assert!(stdout.contains("isolated session"));
}

#[test]
fn codex_and_agy_without_arguments_list_accounts() {
    let dir = tempfile::tempdir().unwrap();
    for agent in ["codex", "agy"] {
        let output = binary()
            .args([agent, "--no-usage"])
            .env("AGS_HOME", dir.path())
            .output()
            .expect("ags should start");
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("No saved"));
    }
}

#[test]
fn help_documents_default_lists_and_no_usage() {
    for args in [&["--help"][..], &["codex", "--help"], &["agy", "--help"]] {
        let output = binary().args(args).output().expect("ags should start");
        assert!(output.status.success());
        let help = String::from_utf8_lossy(&output.stdout);
        assert!(help.contains("--no-usage"));
        assert!(help.contains("--show-email"));
        assert!(help.contains("usage"));
    }
}

#[test]
fn codex_and_agy_reject_unknown_options_and_mixed_subcommands() {
    for agent in ["codex", "agy"] {
        let output = binary()
            .args([agent, "--bogus"])
            .output()
            .expect("ags should start");

        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("--bogus"));
    }

    for args in [
        &["codex", "work", "switch", "personal"][..],
        &["codex", "work", "list"][..],
        &["agy", "work", "sw", "personal"][..],
        &["agy", "work", "list"][..],
    ] {
        let output = binary().args(args).output().expect("ags should start");

        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be used with"));
    }
}

#[test]
fn codex_and_agy_help_document_direct_account_switch() {
    for agent in ["codex", "agy"] {
        let output = binary()
            .args([agent, "--help"])
            .output()
            .expect("ags should start");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(&format!("ags {agent} work")));
        assert!(stdout.contains("ACCOUNT"));
        assert!(stdout.contains("alias, email, 1-based index, or '-'"));
        assert!(stdout.contains("switch"));
    }
}

#[test]
fn codex_login_help_documents_official_isolated_flow() {
    let output = binary()
        .args(["codex", "login", "--help"])
        .output()
        .expect("ags should start");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("official Codex CLI"));
    assert!(stdout.contains("--device-auth"));
    assert!(stdout.contains("CODEX_HOME"));
    assert!(stdout.contains("desktop login"));
}
