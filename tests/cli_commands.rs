use clap::Parser;

#[test]
fn cli_help_exposes_new_safe_workflows() {
    let err = agent_switch::commands::Cli::try_parse_from(["ags", "--help"])
        .expect_err("--help exits through clap's DisplayHelp error");
    let help = err.to_string();
    assert!(help.contains("crypto"));
    assert!(help.contains("codex"));

    let err = agent_switch::commands::Cli::try_parse_from(["ags", "codex", "--help"])
        .expect_err("codex --help exits through clap's DisplayHelp error");
    let help = err.to_string();
    assert!(help.contains("run"));
    assert!(help.contains("switch"));
    assert!(help.contains("usage"));

    let err = agent_switch::commands::Cli::try_parse_from(["ags", "codex", "run", "--help"])
        .expect_err("codex run --help must be available");
    assert!(err.to_string().contains("CODEX_ARGS"));
}

#[test]
fn cli_run_alias_and_old_sw_compatibility() {
    let run = agent_switch::commands::Cli::try_parse_from([
        "ags",
        "codex",
        "run",
        "work",
        "--",
        "--profile",
        "team",
        "resume",
        "--last",
    ])
    .unwrap();
    assert!(matches!(
        run.command,
        Some(agent_switch::commands::Commands::Codex {
            account: None,
            subcommand: Some(agent_switch::commands::CodexCommands::Run { .. }),
            ..
        })
    ));

    let alias = agent_switch::commands::Cli::try_parse_from([
        "ags", "codex", "use", "work", "--", "-p", "team",
    ])
    .unwrap();
    assert!(matches!(
        alias.command,
        Some(agent_switch::commands::Commands::Codex {
            account: None,
            subcommand: Some(agent_switch::commands::CodexCommands::Run { .. }),
            ..
        })
    ));

    let old = agent_switch::commands::Cli::try_parse_from(["ags", "codex", "sw", "work"]).unwrap();
    assert!(matches!(
        old.command,
        Some(agent_switch::commands::Commands::Codex {
            account: None,
            subcommand: Some(agent_switch::commands::CodexCommands::Switch { .. }),
            ..
        })
    ));
}

#[test]
fn cli_codex_login_parses_isolated_login_options() {
    let command = agent_switch::commands::Cli::try_parse_from([
        "ags",
        "codex",
        "login",
        "work",
        "--device-auth",
    ])
    .unwrap();
    assert!(matches!(
        command.command,
        Some(agent_switch::commands::Commands::Codex {
            account: None,
            subcommand: Some(agent_switch::commands::CodexCommands::Login {
                name: Some(name),
                device_auth: true,
            }),
            ..
        }) if name == "work"
    ));

    let minimal = agent_switch::commands::Cli::try_parse_from(["ags", "codex", "login"]).unwrap();
    assert!(matches!(
        minimal.command,
        Some(agent_switch::commands::Commands::Codex {
            account: None,
            subcommand: Some(agent_switch::commands::CodexCommands::Login {
                name: None,
                device_auth: false,
            }),
            ..
        })
    ));
}

#[test]
fn cli_migrate_does_not_accept_inline_secret_flags() {
    let err = agent_switch::commands::Cli::try_parse_from([
        "ags",
        "crypto",
        "migrate",
        "--preview",
        "--key",
        "synthetic-secret",
    ])
    .expect_err("migration must never accept a key on the command line");
    assert!(!err.to_string().contains("synthetic-secret"));
}
