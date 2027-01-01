use agent_switch::commands::{Cli, Commands};
use agent_switch::crypto::env::EnvCryptoProvider;
use agent_switch::vault::{Account, Registry, Store};
use chrono::Utc;
use clap::Parser;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use tempfile::TempDir;

const SYNTHETIC_AGS_KEY: &str = "synthetic-direct-switch-ags-key";

struct IsolatedHome {
    _root: TempDir,
    ags_home: PathBuf,
    codex_home: PathBuf,
    antigravity_home: PathBuf,
}

impl IsolatedHome {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let ags_home = root.path().join("ags-home");
        let codex_home = root.path().join("codex-home");
        let antigravity_home = root.path().join("antigravity-home");
        fs::create_dir_all(&ags_home).unwrap();
        fs::create_dir_all(&codex_home).unwrap();
        fs::create_dir_all(&antigravity_home).unwrap();
        Self {
            _root: root,
            ags_home,
            codex_home,
            antigravity_home,
        }
    }

    fn command(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ags"))
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("AGS_HOME", &self.ags_home)
            .env("CODEX_HOME", &self.codex_home)
            .env("ANTIGRAVITY_HOME", &self.antigravity_home)
            .env("AGS_CRYPTO_PROVIDER", "env")
            .env("AGS_KEY", SYNTHETIC_AGS_KEY)
            .env_remove("AGY_KEYRING_DATA")
            .output()
            .expect("ags should start")
    }
}

fn write_codex_accounts(home: &IsolatedHome) {
    let store = Store::new(home.ags_home.join("codex"));
    let crypto = EnvCryptoProvider::with_explicit_key(Some(SYNTHETIC_AGS_KEY));
    let accounts = [
        ("codex:work", "work", "work@example.com", "codex-work"),
        (
            "codex:personal",
            "personal",
            "personal@example.com",
            "codex-personal",
        ),
    ];

    let mut registry = Registry::default();
    for (key, alias, email, secret) in accounts {
        store
            .write_account(key, secret.as_bytes(), &crypto)
            .unwrap();
        registry.accounts.push(Account {
            key: key.to_string(),
            alias: Some(alias.to_string()),
            email: email.to_string(),
            plan: None,
            mode: None,
            added_at: Utc::now(),
            updated_at: None,
        });
    }
    registry.active = Some("codex:work".to_string());
    registry.previous = Some("codex:personal".to_string());
    store.save_registry(&registry).unwrap();
    assert_eq!(
        store.load_registry().unwrap().active.as_deref(),
        Some("codex:work")
    );
}

fn assert_success(output: Output, context: &str) {
    assert!(
        output.status.success(),
        "{context}: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn codex_direct_query_reuses_account_switch_flow() {
    let home = IsolatedHome::new();
    write_codex_accounts(&home);

    let output = home.command(&["codex", "2"]);
    assert_success(output, "ags codex 2");
    assert_eq!(
        fs::read(home.codex_home.join("auth.json")).unwrap(),
        b"codex-personal"
    );

    let output = home.command(&["codex", "-"]);
    assert_success(output, "ags codex -");
    assert_eq!(
        fs::read(home.codex_home.join("auth.json")).unwrap(),
        b"codex-work"
    );
}

#[test]
fn codex_direct_query_still_accepts_email() {
    let home = IsolatedHome::new();
    write_codex_accounts(&home);
    assert_success(
        home.command(&["codex", "personal@example.com"]),
        "email switch",
    );
    assert_eq!(
        fs::read(home.codex_home.join("auth.json")).unwrap(),
        b"codex-personal"
    );
}

#[test]
fn agy_direct_query_parses_for_switch_dispatch_without_touching_keychain() {
    let home = IsolatedHome::new();
    let cli = Cli::try_parse_from(["ags", "agy", "personal"]).unwrap();

    assert!(matches!(
        cli.command,
        Some(Commands::Agy {
            account: Some(account),
            subcommand: None,
            ..
        }) if account == "personal"
    ));
    assert!(fs::read_dir(&home.antigravity_home)
        .unwrap()
        .next()
        .is_none());
    assert!(fs::read_dir(&home.ags_home).unwrap().next().is_none());
}

#[test]
fn direct_switch_keeps_existing_switch_subcommands() {
    let home = IsolatedHome::new();
    write_codex_accounts(&home);

    let output = home.command(&["codex", "switch", "personal"]);
    assert_success(output, "ags codex switch personal");
    assert_eq!(
        fs::read(home.codex_home.join("auth.json")).unwrap(),
        b"codex-personal"
    );
}
