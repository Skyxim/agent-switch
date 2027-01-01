use crate::agent::codex_login::login_codex_account;
use crate::agent::codex_run::{warmup_codex_account, CodexWarmupOutcome};
use crate::agent::CodexAgent;
use crate::commands::common::{
    execute_add, execute_current, execute_list, execute_rm, execute_switch, execute_usage,
};
use crate::commands::run::handle_codex_run;
use crate::commands::{CodexCommands, ListOptions};
use crate::config::{resolve_codex_warmup_model, GlobalConfig};
use crate::crypto::CryptoProvider;
use crate::vault::{Account, Registry, Store};
use anyhow::{bail, Result};
use colored::Colorize;
use std::collections::HashSet;
use std::future::Future;

pub async fn handle_codex(
    store: &Store,
    crypto: &dyn CryptoProvider,
    config: &GlobalConfig,
    cmd: CodexCommands,
) -> Result<i32> {
    handle_codex_dispatch(store, crypto, config, cmd).await
}

/// Handle Codex commands, including the `ags codex <account>` shorthand.
pub async fn handle_codex_command(
    store: &Store,
    crypto: &dyn CryptoProvider,
    config: &GlobalConfig,
    account: Option<String>,
    cmd: Option<CodexCommands>,
    list: ListOptions,
) -> Result<i32> {
    let cmd = match (account, cmd) {
        (Some(account), None) => CodexCommands::Switch { name: account },
        (None, Some(cmd)) => cmd,
        (None, None) => CodexCommands::List(list),
        (Some(_), Some(_)) => anyhow::bail!("Codex account and subcommand cannot be used together"),
    };
    handle_codex_dispatch(store, crypto, config, cmd).await
}

async fn handle_codex_dispatch(
    store: &Store,
    crypto: &dyn CryptoProvider,
    config: &GlobalConfig,
    cmd: CodexCommands,
) -> Result<i32> {
    let agent = CodexAgent::new();
    match cmd {
        CodexCommands::Add { name } => {
            execute_add(&agent, store, crypto, name.as_deref())?;
            Ok(0)
        }
        CodexCommands::Login { name, device_auth } => {
            let report = login_codex_account(store, crypto, name.as_deref(), device_auth).await?;
            let display_name = report.account.alias.as_deref().unwrap_or("-");
            if report.updated {
                println!(
                    "✓ Updated existing Codex account '{}' ({})",
                    display_name, report.account.email
                );
            } else {
                println!(
                    "✓ Saved new Codex account '{}' ({})",
                    display_name, report.account.email
                );
            }
            Ok(0)
        }
        CodexCommands::List(options) => {
            execute_list(
                &agent,
                store,
                crypto,
                false,
                options.no_usage,
                options.show_email,
            )
            .await?;
            Ok(0)
        }
        CodexCommands::Switch { name } => {
            execute_switch(&agent, store, crypto, &name)?;
            Ok(0)
        }
        CodexCommands::Run { name, codex_args } => {
            handle_codex_run(store, crypto, &name, codex_args).await
        }
        CodexCommands::Current => {
            execute_current(&agent, store)?;
            Ok(0)
        }
        CodexCommands::Warmup { all, accounts } => {
            handle_codex_warmup(store, crypto, config, all, &accounts).await
        }
        CodexCommands::Rm { name } => {
            execute_rm(&agent, store, &name)?;
            Ok(0)
        }
        CodexCommands::Usage { show_email } => {
            execute_usage(&agent, store, crypto, false, show_email).await?;
            Ok(0)
        }
    }
}

struct WarmupTarget {
    key: String,
    label: String,
}

fn find_warmup_account(registry: &Registry, query: &str) -> Result<usize> {
    match registry.index_of(query) {
        Some(index) => Ok(index),
        None => registry.find(query),
    }
}

fn warmup_target(account: &Account) -> WarmupTarget {
    let label = account
        .alias
        .as_deref()
        .filter(|alias| !alias.trim().is_empty())
        .unwrap_or(&account.email)
        .to_string();
    WarmupTarget {
        key: account.key.clone(),
        label,
    }
}

fn resolve_warmup_targets(
    store: &Store,
    requested: &[String],
    all: bool,
    config: &GlobalConfig,
) -> Result<Vec<WarmupTarget>> {
    let registry = store.load_registry()?;
    if registry.accounts.is_empty() {
        bail!("No saved Codex accounts. Use `ags codex add <name>` first");
    }

    if all {
        return Ok(registry.accounts.iter().map(warmup_target).collect());
    }

    if !requested.is_empty() {
        let mut seen = HashSet::new();
        let mut targets = Vec::with_capacity(requested.len());
        for query in requested {
            let query = query.trim();
            if query.is_empty() {
                bail!("Codex warmup account cannot be empty");
            }
            let index = find_warmup_account(&registry, query)?;
            let account = &registry.accounts[index];
            if seen.insert(account.key.clone()) {
                targets.push(warmup_target(account));
            }
        }
        return Ok(targets);
    }

    let configured = config.active_agents.get("codex").cloned();
    if let Some(query) = configured.as_deref() {
        if let Ok(index) = find_warmup_account(&registry, query) {
            return Ok(vec![warmup_target(&registry.accounts[index])]);
        }
    }
    if let Some(query) = registry.active.as_deref() {
        let index = find_warmup_account(&registry, query)?;
        return Ok(vec![warmup_target(&registry.accounts[index])]);
    }
    let Some(query) = configured else {
        bail!(
            "Select an account explicitly: `ags codex warmup <ACCOUNT>`. No default Codex account is configured."
        );
    };
    bail!(
        "Configured default Codex account '{}' is not saved; select one with `ags codex warmup <ACCOUNT>`",
        query
    );
}

async fn handle_codex_warmup(
    store: &Store,
    crypto: &dyn CryptoProvider,
    config: &GlobalConfig,
    all: bool,
    requested: &[String],
) -> Result<i32> {
    let targets = resolve_warmup_targets(store, requested, all, config)?;
    let model = resolve_codex_warmup_model(config)?;
    let batch_mode = all || requested.len() > 1;
    run_warmup_targets(&targets, batch_mode, |key| {
        let model = &model;
        async move { warmup_codex_account(store, crypto, &key, model).await }
    })
    .await
}

async fn run_warmup_targets<F, Fut>(
    targets: &[WarmupTarget],
    batch_mode: bool,
    mut warmup: F,
) -> Result<i32>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<CodexWarmupOutcome>>,
{
    let mut warmed = 0;
    let mut skipped = 0;
    let mut failed = 0;

    for (index, target) in targets.iter().enumerate() {
        if batch_mode {
            println!(
                "\n[{}/{}] {}",
                index + 1,
                targets.len(),
                target.label.bold()
            );
        }
        match warmup(target.key.clone()).await {
            Ok(outcome) => {
                match &outcome {
                    CodexWarmupOutcome::RequestFailed(_) => failed += 1,
                    CodexWarmupOutcome::WindowAlreadyActive { .. } => skipped += 1,
                    CodexWarmupOutcome::WindowChanged { .. }
                    | CodexWarmupOutcome::WindowUnchanged { .. } => warmed += 1,
                }
                render_warmup_outcome(&target.label, &outcome);
            }
            Err(error) => {
                let error = warmup_error(&target.label, error);
                if !batch_mode {
                    return Err(error);
                }
                failed += 1;
                println!("{} {error:#}", "✗".red().bold());
            }
        }
    }

    if batch_mode {
        println!(
            "\nCodex warmup batch finished: {} warmed, {} skipped, {} failed.",
            warmed, skipped, failed
        );
    }
    Ok(i32::from(failed > 0))
}

fn warmup_error(label: &str, error: anyhow::Error) -> anyhow::Error {
    error.context(format!("Codex warmup could not complete for {label}"))
}

fn warmup_request_failure(label: &str, error: &str) -> String {
    format!("Codex warmup request failed for {label}: {error}")
}

fn render_warmup_outcome(label: &str, outcome: &CodexWarmupOutcome) {
    match outcome {
        CodexWarmupOutcome::RequestFailed(error) => {
            println!(
                "{} {}",
                "✗".red().bold(),
                warmup_request_failure(label, error)
            );
        }
        CodexWarmupOutcome::WindowAlreadyActive { model, quota } => {
            println!(
                "{} Codex warmup skipped for {}; the 5h quota window is already counting down.",
                "↷".cyan().bold(),
                model.bold()
            );
            println!("  Current: {}", quota);
        }
        CodexWarmupOutcome::WindowChanged {
            model,
            before,
            after,
        } => {
            println!(
                "{} Codex warmup request succeeded with {}; the 5h quota window changed.",
                "✓".green().bold(),
                model.bold()
            );
            println!("  Before: {}", before);
            println!("  After:  {}", after);
        }
        CodexWarmupOutcome::WindowUnchanged {
            model,
            before,
            after,
        } => {
            println!(
                "{} Codex warmup request succeeded with {}; no 5h quota window change was observed.",
                "✓".green().bold(),
                model.bold()
            );
            println!("  Before: {}", before);
            println!("  After:  {}", after);
        }
    }
    println!(
        "  {}",
        "Warmup only starts an idle window; it cannot reset quota already consumed.".dimmed()
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::plain::PlaintextCryptoProvider;
    use crate::vault::Registry;
    use chrono::Utc;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_handle_codex_dispatch() {
        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf());
        let crypto = PlaintextCryptoProvider;

        let res = handle_codex(
            &store,
            &crypto,
            &GlobalConfig::default(),
            CodexCommands::List(ListOptions::default()),
        )
        .await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn warmup_batch_continues_after_account_failure() {
        let targets = vec![
            WarmupTarget {
                key: "first".into(),
                label: "first".into(),
            },
            WarmupTarget {
                key: "second".into(),
                label: "second".into(),
            },
        ];
        let mut visited = Vec::new();
        let result = run_warmup_targets(&targets, true, |key| {
            visited.push(key.clone());
            std::future::ready(if key == "first" {
                Err(anyhow::anyhow!("HTTP 401"))
            } else {
                Ok(CodexWarmupOutcome::WindowAlreadyActive {
                    model: "test-model".into(),
                    quota: "test-quota".into(),
                })
            })
        })
        .await
        .unwrap();
        assert_eq!(visited, ["first", "second"]);
        assert_eq!(result, 1);
    }

    #[test]
    fn warmup_failures_include_target_and_cause() {
        for status in [401, 429] {
            let cause = anyhow::anyhow!("HTTP {status}").context("Usage request failed");
            let message = format!("{:#}", warmup_error("example", cause));
            assert!(message.contains("example"));
            assert!(message.contains(&status.to_string()));
        }

        let message = warmup_request_failure("example", "request exited with code 1");
        assert!(message.contains("example"));
        assert!(message.contains("request exited with code 1"));
    }

    #[test]
    fn warmup_targets_support_all_and_deduplicate_explicit_accounts() {
        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf());
        let mut registry = Registry::default();
        for (key, alias, email) in [
            ("codex:one", "one", "one@example.invalid"),
            ("codex:two", "two", "two@example.invalid"),
        ] {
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
        registry.active = Some("codex:one".to_string());
        store.save_registry(&registry).unwrap();
        let mut config = GlobalConfig::default();

        let all = resolve_warmup_targets(&store, &[], true, &config).unwrap();
        assert_eq!(
            all.iter()
                .map(|target| target.label.as_str())
                .collect::<Vec<_>>(),
            ["one", "two"]
        );

        let requested = resolve_warmup_targets(
            &store,
            &["two".into(), "1".into(), "one".into()],
            false,
            &config,
        )
        .unwrap();
        assert_eq!(
            requested
                .iter()
                .map(|target| target.label.as_str())
                .collect::<Vec<_>>(),
            ["two", "one"]
        );

        config
            .active_agents
            .insert("codex".to_string(), "missing".to_string());
        let default = resolve_warmup_targets(&store, &[], false, &config).unwrap();
        assert_eq!(default[0].label, "one");
    }
}
