pub mod agy;
pub mod codex;
pub mod common;
pub mod crypto;
pub mod export;
pub mod import;
pub mod info;
pub mod list;
pub mod migrate;
pub mod run;
pub mod update;
pub mod usage;

pub use agy::{handle_agy, handle_agy_command};
pub use codex::{handle_codex, handle_codex_command};
pub use crypto::handle_crypto;
pub use export::{handle_export, ExportArgs};
pub use import::{handle_import, ImportArgs};
pub use info::handle_info;
pub use list::handle_list;
pub use migrate::{handle_migrate, handle_migrate_with_providers};
pub use run::handle_codex_run;
pub use update::{detect_install_source, handle_update, InstallSource, UpdateArgs};
pub use usage::handle_usage;

use anyhow::{bail, Result};
use clap::{ArgGroup, Args, Parser, Subcommand};
use std::ffi::OsString;
use std::io::{self, IsTerminal, Write};

/// 从交互式终端读取口令，期间关闭回显；不接受命令行密钥参数。
pub fn prompt_password(is_export: bool) -> Result<String> {
    if cfg!(test) || !io::stdin().is_terminal() {
        bail!("Archive passphrase must be entered interactively from a terminal; passing keys via command-line arguments is not supported.");
    }

    if is_export {
        let pass1 = read_password_no_echo("Enter archive encryption key: ")?;
        let pass2 = read_password_no_echo("Confirm archive encryption key: ")?;
        if pass1 != pass2 {
            bail!("Keys do not match");
        }
        Ok(pass1)
    } else {
        read_password_no_echo("Enter archive decryption key: ")
    }
}

fn read_password_no_echo(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    #[cfg(unix)]
    let guard = termios::EchoGuard::disable()?;
    #[cfg(windows)]
    let guard = win_console::EchoGuard::disable()?;

    let mut value = String::new();
    let read = io::stdin().read_line(&mut value)?;
    drop(guard);
    println!();
    if read == 0 {
        bail!("Failed to read passphrase from terminal");
    }
    let value = value.trim_end_matches(&['\r', '\n'][..]).to_string();
    if value.is_empty() {
        bail!("Archive encryption key cannot be empty");
    }
    Ok(value)
}

#[cfg(unix)]
mod termios {
    use anyhow::{bail, Result};
    use std::io;
    use std::os::unix::io::AsRawFd;

    pub struct EchoGuard {
        fd: i32,
        original: libc::termios,
    }

    impl EchoGuard {
        pub fn disable() -> Result<Self> {
            let fd = io::stdin().as_raw_fd();
            let mut term = std::mem::MaybeUninit::<libc::termios>::uninit();
            if unsafe { libc::tcgetattr(fd, term.as_mut_ptr()) } != 0 {
                bail!(
                    "Failed to read terminal attributes: {}",
                    std::io::Error::last_os_error()
                );
            }
            let original = unsafe { term.assume_init() };
            let mut no_echo = original;
            no_echo.c_lflag &= !libc::ECHO;
            if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &no_echo) } != 0 {
                bail!(
                    "Failed to disable terminal echo: {}",
                    std::io::Error::last_os_error()
                );
            }
            Ok(Self { fd, original })
        }
    }

    impl Drop for EchoGuard {
        fn drop(&mut self) {
            let _ = unsafe { libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.original) };
        }
    }
}

#[cfg(windows)]
mod win_console {
    use anyhow::{bail, Result};
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
    };

    pub struct EchoGuard {
        handle: windows_sys::Win32::Foundation::HANDLE,
        original: u32,
    }

    impl EchoGuard {
        pub fn disable() -> Result<Self> {
            let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            let mut mode: u32 = 0;
            if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
                bail!(
                    "Failed to read Windows console mode: {}",
                    std::io::Error::last_os_error()
                );
            }
            let no_echo = mode & !ENABLE_ECHO_INPUT;
            if unsafe { SetConsoleMode(handle, no_echo) } == 0 {
                bail!(
                    "Failed to disable Windows console echo: {}",
                    std::io::Error::last_os_error()
                );
            }
            Ok(Self {
                handle,
                original: mode,
            })
        }
    }

    impl Drop for EchoGuard {
        fn drop(&mut self) {
            let _ = unsafe { SetConsoleMode(self.handle, self.original) };
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "ags",
    about = "Fast, encrypted CLI switcher for AI agent credentials (Codex & Antigravity)",
    version,
    args_conflicts_with_subcommands = true
)]
pub struct Cli {
    #[command(flatten)]
    pub list: ListOptions,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Args, Debug, Default)]
pub struct ListOptions {
    /// List local accounts without querying quota or launching agent CLIs
    #[arg(long)]
    pub no_usage: bool,
    /// Show complete email addresses in account lists
    #[arg(long)]
    pub show_email: bool,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Manage Codex (ChatGPT) accounts or switch directly by account query
    ///
    /// Examples: `ags codex work`, `ags codex 1`, `ags codex -`
    #[command(args_conflicts_with_subcommands = true)]
    Codex {
        #[command(flatten)]
        list: ListOptions,
        /// Account alias, email, 1-based index, or '-'
        #[arg(value_name = "ACCOUNT", conflicts_with_all = ["no_usage", "show_email"])]
        account: Option<String>,

        #[command(subcommand)]
        subcommand: Option<CodexCommands>,
    },

    /// Manage Antigravity (agy) accounts or switch directly by account query
    ///
    /// Examples: `ags agy work`, `ags agy 1`, `ags agy -`
    #[command(args_conflicts_with_subcommands = true)]
    Agy {
        #[command(flatten)]
        list: ListOptions,
        /// Account alias, email, 1-based index, or '-'
        #[arg(value_name = "ACCOUNT", conflicts_with_all = ["no_usage", "show_email"])]
        account: Option<String>,

        #[command(subcommand)]
        subcommand: Option<AgyCommands>,
    },

    /// List saved accounts with live usage (default for all agents)
    #[command(alias = "ls")]
    List {
        #[command(flatten)]
        list: ListOptions,
        /// Target agent (codex, agy; if omitted, lists all)
        agent: Option<String>,
    },

    /// Display usage for each Codex account and the current Antigravity account
    Usage {
        /// Target agent (codex or agy; defaults to both)
        agent: Option<String>,
        /// Show complete email addresses in account lists
        #[arg(long)]
        show_email: bool,
    },

    /// Print system status, active store engine, and account summaries
    Info,

    /// Export portable encrypted backup archive (standalone key required)
    Export(ExportArgs),

    /// Import credentials from portable encrypted backup archive
    Import(ImportArgs),

    /// Preview or migrate local credential storage
    Crypto {
        #[command(subcommand)]
        subcommand: CryptoCommands,
    },

    /// Migrate credentials to another local storage engine and persist config
    Migrate(MigrateArgs),

    /// Check and self-update to latest release from GitHub Releases
    Update(UpdateArgs),
}

#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct MigrateArgs {
    /// Target storage engine: system (alias: keyring), env, or plain (alias: none)
    #[arg(value_name = "ENGINE")]
    pub target: String,

    /// Show migration scope and target config changes without writing data
    #[arg(long, conflicts_with = "yes")]
    pub preview: bool,

    /// Apply the migration without interactive confirmation
    #[arg(long, alias = "apply", conflicts_with = "preview")]
    pub yes: bool,
}

#[derive(Subcommand, Debug)]
pub enum CodexCommands {
    /// Save the current Codex credentials (~/.codex/auth.json)
    Add {
        /// Optional alias for this account
        name: Option<String>,
    },

    /// Log in through the official Codex CLI in an isolated CODEX_HOME
    ///
    /// Uses the official browser OAuth flow (or --device-auth), then imports
    /// only the resulting ChatGPT credentials into the encrypted AGS store.
    /// Never changes the desktop login or the global active account.
    Login {
        /// Optional alias for this account
        name: Option<String>,

        /// Use Codex's official device authorization flow
        #[arg(long)]
        device_auth: bool,
    },

    /// List saved Codex accounts with live usage (default)
    #[command(alias = "ls")]
    List(ListOptions),

    /// Switch the active Codex account (updates CODEX_HOME/auth.json)
    #[command(alias = "sw")]
    Switch {
        /// Account alias, email, 1-based index, or '-'
        name: String,
    },

    /// Use a saved Codex account for an isolated session
    ///
    /// Starts a private app-server with in-memory credentials and attaches the
    /// normal Codex TUI. This does not switch the desktop or global active account.
    #[command(visible_alias = "use")]
    Run {
        /// Account alias, email, or 1-based index
        name: String,

        /// Codex arguments (use `--` to separate ags options); passed through unchanged
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        codex_args: Vec<OsString>,
    },

    /// Display details of current active Codex account
    Current,

    /// Send isolated Hello World turns to start idle 5h quota windows
    ///
    /// Uses the saved account in a temporary app-server bridge without switching
    /// the global active account or writing the real auth.json. Accounts whose
    /// 5h window is already counting down are skipped. Multiple accounts run
    /// sequentially, and `--all` targets every saved account.
    Warmup {
        /// Warm every saved Codex account sequentially
        #[arg(long, conflicts_with = "accounts")]
        all: bool,

        /// Account aliases, emails, or 1-based indexes; omit to use the
        /// configured active account
        #[arg(value_name = "ACCOUNT", num_args = 0..)]
        accounts: Vec<String>,
    },

    /// Delete a saved Codex account
    #[command(alias = "remove")]
    Rm {
        /// Account alias, email, or index
        name: String,
    },

    /// Query quota and usage from ChatGPT backend
    Usage {
        /// Show complete email addresses in account lists
        #[arg(long)]
        show_email: bool,
    },
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum CryptoCommands {
    /// Preview or apply local credential storage migration
    #[command(group(
        ArgGroup::new("migration_mode")
            .required(true)
            .args(["preview", "yes"])
    ))]
    Migrate {
        /// Show migration scope and risks without writing data
        #[arg(long, conflicts_with = "yes")]
        preview: bool,

        /// Apply the migration and verify the result
        #[arg(long, alias = "apply", conflicts_with = "preview")]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum AgyCommands {
    /// Save current Antigravity credentials
    Add {
        /// Optional alias for this account
        name: Option<String>,
    },

    /// List saved Antigravity accounts with current-login usage (default)
    #[command(alias = "ls")]
    List(ListOptions),

    /// Switch to a saved Antigravity account (supports alias, email, index, or '-' for previous)
    #[command(alias = "sw")]
    Switch {
        /// Account alias, email, 1-based index, or '-'
        name: String,
    },

    /// Display details of current active Antigravity account
    Current,

    /// Delete a saved Antigravity account
    #[command(alias = "remove")]
    Rm {
        /// Account alias, email, or index
        name: String,
    },

    /// Display usage for the current Antigravity account via agy
    Usage {
        /// Show complete email addresses in account lists
        #[arg(long)]
        show_email: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prompt_password_requires_interactive_terminal() {
        let res = prompt_password(false);
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .to_string()
            .contains("interactively from a terminal"));
    }

    #[test]
    fn test_archive_commands_reject_inline_secret_flags() {
        for args in [
            vec!["ags", "export", "-p", "synthetic-secret"],
            vec!["ags", "export", "--password", "synthetic-secret"],
            vec!["ags", "export", "--key", "synthetic-secret"],
            vec!["ags", "import", "synthetic.agx", "-p", "synthetic-secret"],
            vec![
                "ags",
                "import",
                "synthetic.agx",
                "--key",
                "synthetic-secret",
            ],
        ] {
            assert!(
                Cli::try_parse_from(args).is_err(),
                "inline secret must be rejected"
            );
        }
    }

    #[test]
    fn test_codex_run_parses_arguments_after_delimiter() {
        let cli = Cli::try_parse_from([
            "ags", "codex", "run", "work", "--", "-p", "team", "resume", "--last",
        ])
        .unwrap();

        match cli.command.unwrap() {
            Commands::Codex {
                list: _,
                account: None,
                subcommand: Some(CodexCommands::Run { name, codex_args }),
            } => {
                assert_eq!(name, "work");
                assert_eq!(
                    codex_args
                        .iter()
                        .map(|arg| arg.to_str().unwrap())
                        .collect::<Vec<_>>(),
                    ["-p", "team", "resume", "--last"]
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn test_codex_run_accepts_use_alias_and_passthrough_without_delimiter() {
        let cli = Cli::try_parse_from([
            "ags",
            "codex",
            "use",
            "work",
            "--no-usage",
            "--profile",
            "team",
            "--model",
            "gpt-test",
        ])
        .unwrap();

        match cli.command.unwrap() {
            Commands::Codex {
                list: _,
                account: None,
                subcommand: Some(CodexCommands::Run { name, codex_args }),
            } => {
                assert_eq!(name, "work");
                assert_eq!(
                    codex_args
                        .iter()
                        .map(|arg| arg.to_str().unwrap())
                        .collect::<Vec<_>>(),
                    ["--no-usage", "--profile", "team", "--model", "gpt-test"]
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn test_codex_warmup_accepts_single_batch_and_all_accounts() {
        for (args, expected_all, expected_accounts) in [
            (vec!["ags", "codex", "warmup"], false, vec![]),
            (vec!["ags", "codex", "warmup", "work"], false, vec!["work"]),
            (
                vec!["ags", "codex", "warmup", "work", "personal"],
                false,
                vec!["work", "personal"],
            ),
            (vec!["ags", "codex", "warmup", "--all"], true, vec![]),
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert!(matches!(
                cli.command.unwrap(),
                Commands::Codex {
                    list: _,
                    account: None,
                    subcommand: Some(CodexCommands::Warmup { all, accounts })
                } if all == expected_all
                    && accounts == expected_accounts
            ));
        }

        assert!(Cli::try_parse_from(["ags", "codex", "warmup", "--all", "work"]).is_err());
    }

    #[test]
    fn test_codex_switch_keeps_existing_aliases_and_semantics() {
        for command_name in ["switch", "sw"] {
            let cli = Cli::try_parse_from(["ags", "codex", command_name, "work"]).unwrap();
            assert!(matches!(
                cli.command.unwrap(),
                Commands::Codex {
                    list: _,
                    account: None,
                    subcommand: Some(CodexCommands::Switch { name })
                } if name == "work"
            ));
        }
    }

    #[test]
    fn test_agy_switch_keeps_existing_aliases_and_semantics() {
        for command_name in ["switch", "sw"] {
            let cli = Cli::try_parse_from(["ags", "agy", command_name, "work"]).unwrap();
            assert!(matches!(
                cli.command.unwrap(),
                Commands::Agy {
                    list: _,
                    account: None,
                    subcommand: Some(AgyCommands::Switch { name })
                } if name == "work"
            ));
        }
    }

    #[test]
    fn test_direct_account_switch_parses_without_switch_subcommand() {
        for (args, expected_agent, expected_account) in [
            (vec!["ags", "codex", "work"], "codex", "work"),
            (vec!["ags", "codex", "1"], "codex", "1"),
            (vec!["ags", "codex", "-"], "codex", "-"),
            (vec!["ags", "agy", "work"], "agy", "work"),
            (vec!["ags", "agy", "1"], "agy", "1"),
            (vec!["ags", "agy", "-"], "agy", "-"),
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            match cli.command.unwrap() {
                Commands::Codex {
                    list: _,
                    account,
                    subcommand,
                } => {
                    assert_eq!(expected_agent, "codex");
                    assert_eq!(account.as_deref(), Some(expected_account));
                    assert!(subcommand.is_none());
                }
                Commands::Agy {
                    list: _,
                    account,
                    subcommand,
                } => {
                    assert_eq!(expected_agent, "agy");
                    assert_eq!(account.as_deref(), Some(expected_account));
                    assert!(subcommand.is_none());
                }
                other => panic!("unexpected command: {other:?}"),
            }
        }
    }

    #[test]
    fn test_direct_account_switch_preserves_existing_subcommands() {
        let cli = Cli::try_parse_from(["ags", "codex", "switch", "work"]).unwrap();
        assert!(matches!(
            cli.command.unwrap(),
            Commands::Codex {
                list: _,
                account: None,
                subcommand: Some(CodexCommands::Switch { name }),
            } if name == "work"
        ));

        let cli = Cli::try_parse_from(["ags", "agy", "sw", "work"]).unwrap();
        assert!(matches!(
            cli.command.unwrap(),
            Commands::Agy {
                list: _,
                account: None,
                subcommand: Some(AgyCommands::Switch { name }),
            } if name == "work"
        ));
    }

    #[test]
    fn test_default_lists_and_local_options() {
        let cli = Cli::try_parse_from(["ags"]).unwrap();
        assert!(cli.command.is_none());
        assert!(!cli.list.no_usage);
        for agent in ["codex", "agy"] {
            let cli = Cli::try_parse_from(["ags", agent, "--no-usage"]).unwrap();
            match cli.command.unwrap() {
                Commands::Codex {
                    account: None,
                    subcommand: None,
                    list,
                }
                | Commands::Agy {
                    account: None,
                    subcommand: None,
                    list,
                } => assert!(list.no_usage),
                other => panic!("unexpected command: {other:?}"),
            }
        }
        for args in [
            "ags usage --no-usage",
            "ags agy work --no-usage",
            "ags --no-usage usage",
        ] {
            assert!(Cli::try_parse_from(args.split_whitespace()).is_err());
        }
    }

    #[test]
    fn test_explicit_help_remains_available() {
        for args in [
            vec!["ags", "--help"],
            vec!["ags", "-h"],
            vec!["ags", "help"],
        ] {
            let err = Cli::try_parse_from(args).expect_err("explicit help must be rendered");
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
            assert!(err.to_string().contains("Usage: ags"));
        }
    }

    #[test]
    fn test_direct_account_switch_rejects_unknown_options_during_parsing() {
        for agent in ["codex", "agy"] {
            let err = Cli::try_parse_from(["ags", agent, "--bogus"])
                .expect_err("unknown option must be rejected by clap");
            assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
            assert_eq!(err.exit_code(), 2);
            assert!(err.to_string().contains("--bogus"));
        }
    }

    #[test]
    fn test_direct_account_switch_rejects_mixed_account_and_subcommand() {
        for args in [
            vec!["ags", "codex", "work", "switch", "personal"],
            vec!["ags", "codex", "work", "list"],
            vec!["ags", "agy", "work", "sw", "personal"],
            vec!["ags", "agy", "work", "list"],
        ] {
            let err = Cli::try_parse_from(args).expect_err("account and subcommand must conflict");
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
            assert_eq!(err.exit_code(), 2);
        }
    }

    #[test]
    fn test_crypto_migrate_requires_preview_or_yes_modes() {
        let preview = Cli::try_parse_from(["ags", "crypto", "migrate", "--preview"]).unwrap();
        assert!(matches!(
            preview.command.unwrap(),
            Commands::Crypto {
                subcommand: CryptoCommands::Migrate {
                    preview: true,
                    yes: false
                }
            }
        ));

        let apply = Cli::try_parse_from(["ags", "crypto", "migrate", "--yes"]).unwrap();
        assert!(matches!(
            apply.command.unwrap(),
            Commands::Crypto {
                subcommand: CryptoCommands::Migrate {
                    preview: false,
                    yes: true
                }
            }
        ));

        assert!(Cli::try_parse_from(["ags", "crypto", "migrate", "--preview", "--yes"]).is_err());
        assert!(Cli::try_parse_from(["ags", "crypto", "migrate"]).is_err());
    }

    #[test]
    fn test_top_level_migrate_parses_target_aliases_and_modes() {
        for (args, expected_target, expected_preview, expected_yes) in [
            (vec!["ags", "migrate", "system"], "system", false, false),
            (
                vec!["ags", "migrate", "keyring", "--preview"],
                "keyring",
                true,
                false,
            ),
            (vec!["ags", "migrate", "env", "--yes"], "env", false, true),
            (
                vec!["ags", "migrate", "none", "--apply"],
                "none",
                false,
                true,
            ),
            (vec!["ags", "migrate", "plain"], "plain", false, false),
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            match cli.command.unwrap() {
                Commands::Migrate(MigrateArgs {
                    target,
                    preview,
                    yes,
                }) => {
                    assert_eq!(target, expected_target);
                    assert_eq!(preview, expected_preview);
                    assert_eq!(yes, expected_yes);
                }
                other => panic!("unexpected command: {other:?}"),
            }
        }

        assert!(Cli::try_parse_from(["ags", "migrate"]).is_err());
        assert!(Cli::try_parse_from(["ags", "migrate", "plain", "--preview", "--yes"]).is_err());
    }
}
