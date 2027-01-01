use crate::agent::{AccountListModel, AgentApp, CurrentAccountInfo, UsageReport};
use crate::crypto::CryptoProvider;
use crate::model::QuotaGroup;
use crate::ui::AccountTableOptions;
use crate::vault::Store;
use anyhow::Result;
use colored::*;

/// Execute adding an account snapshot via AgentApp.
pub fn execute_add(
    agent: &dyn AgentApp,
    store: &Store,
    crypto: &dyn CryptoProvider,
    alias: Option<&str>,
) -> Result<()> {
    let (acc, is_updated) = agent.add_account(alias, store, crypto)?;
    let display_name = acc.alias.as_deref().unwrap_or("-");
    if is_updated {
        println!(
            "{} Updated existing account '{}' ({})",
            "✓".green().bold(),
            display_name.bold(),
            acc.email.cyan()
        );
    } else {
        println!(
            "{} Saved new account '{}' ({})",
            "✓".green().bold(),
            display_name.bold(),
            acc.email.cyan()
        );
    }
    Ok(())
}

pub async fn execute_list(
    agent: &dyn AgentApp,
    store: &Store,
    crypto: &dyn CryptoProvider,
    show_header: bool,
    no_usage: bool,
    show_email: bool,
) -> Result<()> {
    let list_model = agent.list_accounts(store)?;
    let details = if no_usage || list_model.accounts.is_empty() {
        None
    } else {
        match agent.fetch_usage(store, crypto).await {
            // Codex reports already contain the complete account list, including failed queries.
            Ok(UsageReport::Accounts(report)) => {
                crate::ui::progress::render_usage_report(&report, show_header, show_email);
                return Ok(());
            }
            Ok(UsageReport::Text(text)) => {
                let current = agent.current_account(store).ok();
                let groups = crate::agent::agy::parse_quota_groups(&text);
                println!(
                    "{}",
                    format_agy_usage_details(
                        &list_model,
                        current.as_ref(),
                        Ok((&text, groups.as_deref())),
                        show_header,
                        show_email,
                    )
                );
                return Ok(());
            }
            Err(error) if agent.id() == "agy" => {
                println!(
                    "{}",
                    format_agy_usage_details(
                        &list_model,
                        None,
                        Err(&error.to_string()),
                        show_header,
                        show_email,
                    )
                );
                return Ok(());
            }
            Err(error) => Some(format!(
                "{} Failed to query {} usage: {}",
                "✗".red().bold(),
                agent.display_name(),
                error
            )),
        }
    };
    let items = list_model.to_table_items();
    let default_empty = format!(
        "No saved {} accounts. Use `ags {} add <name>` to add one.",
        agent.display_name(),
        agent.id()
    );
    let options = AccountTableOptions {
        app_display_name: Some(agent.display_name().to_string()),
        show_app_header: show_header,
        show_store_status: false,
        empty_message: Some(default_empty),
        show_email,
    };
    let rendered = crate::ui::render_account_table(&items, &options);
    if !rendered.is_empty() {
        println!("{}", rendered);
    }
    if let Some(details) = details {
        let details = if show_email {
            details
        } else {
            crate::ui::redact_emails(&details)
        };
        println!("{}", details);
    }
    Ok(())
}

fn find_current_account_index(
    model: &AccountListModel,
    current: &CurrentAccountInfo,
) -> Option<usize> {
    let identity = &current.identity;
    if identity.key == "google:unknown_google_user" {
        return None;
    }
    if let Some(account) = model.accounts.iter().find(|a| a.key == identity.key) {
        return Some(account.index);
    }
    // Older snapshots can use an email-based key. Never guess between duplicates.
    if !identity.email.contains('@') {
        return None;
    }
    let mut matches = model
        .accounts
        .iter()
        .filter(|a| a.email.eq_ignore_ascii_case(&identity.email));
    let first = matches.next()?;
    matches.next().is_none().then_some(first.index)
}

fn format_agy_usage_details(
    model: &AccountListModel,
    current: Option<&CurrentAccountInfo>,
    usage: std::result::Result<(&str, Option<&[QuotaGroup]>), &str>,
    show_header: bool,
    show_email: bool,
) -> String {
    let current_index = current.and_then(|info| find_current_account_index(model, info));
    let mut lines = Vec::new();
    if show_header {
        lines.push(model.app_display_name.bold().cyan().to_string());
    }

    for (i, account) in model.accounts.iter().enumerate() {
        if i > 0 {
            lines.push(String::new());
        }
        lines.push(crate::ui::progress::format_account_heading(
            account.index,
            account.alias.as_deref(),
            &account.email,
            account.plan.as_deref(),
            account.is_active,
        ));
        match usage {
            Ok((text, groups)) if Some(account.index) == current_index => {
                lines.push(format!("  {}", "(current login)".green()));
                append_agy_usage(&mut lines, text, groups);
            }
            _ => lines.push(format!("  {}", "Not queried".dimmed())),
        }
    }

    match usage {
        Ok((text, groups)) if current_index.is_none() => {
            lines.push(format!(
                "\n{}",
                "Current login (not matched to a saved account)".yellow()
            ));
            append_agy_usage(&mut lines, text, groups);
        }
        Err(error) => lines.push(format!(
            "\n{} Failed to query Antigravity usage: {}",
            "✗".red().bold(),
            error
        )),
        _ => {}
    }
    let output = lines.join("\n");
    if show_email {
        output
    } else {
        crate::ui::redact_emails(&output)
    }
}

fn append_agy_usage(lines: &mut Vec<String>, text: &str, groups: Option<&[QuotaGroup]>) {
    match groups {
        Some(groups) => lines.extend(crate::ui::progress::format_quota_groups(groups, "  ")),
        None => lines.extend(text.lines().map(|line| format!("  {line}"))),
    }
}

fn format_agy_standalone_usage(
    agent: &dyn AgentApp,
    text: &str,
    groups: Option<&[QuotaGroup]>,
    show_header: bool,
    show_email: bool,
) -> String {
    let mut output = Vec::new();
    if show_header {
        output.push(agent.display_name().bold().cyan().to_string());
    }
    match groups {
        Some(groups) => output.extend(crate::ui::progress::format_quota_groups(groups, "  ")),
        None => output.push(text.trim_end_matches(['\r', '\n']).to_string()),
    }
    let output = output.join("\n");
    if show_email {
        output
    } else {
        crate::ui::redact_emails(&output)
    }
}

/// Execute switching active account via AgentApp.
pub fn execute_switch(
    agent: &dyn AgentApp,
    store: &Store,
    crypto: &dyn CryptoProvider,
    query: &str,
) -> Result<()> {
    let msg = agent.switch_account(query, store, crypto)?;
    println!("{} {}", "✓".green().bold(), msg.green());
    Ok(())
}

/// Execute displaying current active account via AgentApp.
pub fn execute_current(agent: &dyn AgentApp, store: &Store) -> Result<()> {
    let info = agent.current_account(store)?;
    let header_title = if agent.id() == "agy" {
        "Current Antigravity (agy) Account:".bold()
    } else {
        format!("Current {} Account:", agent.display_name()).bold()
    };
    println!("{}", header_title);
    println!("  Email:       {}", info.identity.email.cyan());
    let alias = info
        .store_alias
        .as_deref()
        .or(info.identity.alias.as_deref())
        .unwrap_or("-");
    println!("  Alias:       {}", alias.yellow());
    if let Some(ref mode) = info.identity.mode {
        println!("  Mode:        {}", mode);
    }
    if let Some(ref plan) = info.identity.plan {
        println!("  Plan:        {}", plan);
    }
    println!("  Key:         {}", info.identity.key.dimmed());
    println!(
        "  In Registry: {}",
        if info.in_registry {
            "Yes".green()
        } else {
            "No (untracked)".red()
        }
    );
    println!(
        "  Is Active:   {}",
        if info.is_active {
            "Yes".green()
        } else {
            "No (key mismatch)".yellow()
        }
    );
    Ok(())
}

/// Execute removing an account via AgentApp.
pub fn execute_rm(agent: &dyn AgentApp, store: &Store, query: &str) -> Result<()> {
    let msg = agent.remove_account(query, store)?;
    println!("{} {}", "✓".green().bold(), msg.yellow());
    Ok(())
}

/// Execute querying and rendering quota usage via AgentApp.
pub async fn execute_usage(
    agent: &dyn AgentApp,
    store: &Store,
    crypto: &dyn CryptoProvider,
    show_header: bool,
    show_email: bool,
) -> Result<()> {
    match agent.fetch_usage(store, crypto).await? {
        UsageReport::Accounts(report) => {
            crate::ui::progress::render_usage_report(&report, show_header, show_email);
        }
        UsageReport::Text(text) => {
            let groups = crate::agent::agy::parse_quota_groups(&text);
            println!(
                "{}",
                format_agy_standalone_usage(
                    agent,
                    &text,
                    groups.as_deref(),
                    show_header,
                    show_email,
                )
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::traits::{
        AccountDisplayItem, AccountIdentity, AccountListModel, BoxFuture, CurrentAccountInfo,
    };
    use crate::crypto::plain::PlaintextCryptoProvider;
    use crate::vault::Account;
    use chrono::Utc;
    use tempfile::tempdir;

    struct MockAgent {
        id: String,
        name: String,
        usage_calls: std::sync::atomic::AtomicUsize,
    }

    impl AgentApp for MockAgent {
        fn id(&self) -> &str {
            &self.id
        }

        fn display_name(&self) -> &str {
            &self.name
        }

        fn read_active_raw(&self) -> Result<Vec<u8>> {
            Ok(b"{}".to_vec())
        }

        fn write_active_raw(&self, _data: &[u8]) -> Result<()> {
            Ok(())
        }

        fn parse_identity(&self, _raw: &[u8]) -> Result<AccountIdentity> {
            Ok(AccountIdentity::new("mock:key", "mock@example.com"))
        }

        fn add_account(
            &self,
            alias: Option<&str>,
            _store: &Store,
            _crypto: &dyn CryptoProvider,
        ) -> Result<(Account, bool)> {
            Ok((
                Account {
                    key: "mock:key".to_string(),
                    alias: alias.map(String::from),
                    email: "mock@example.com".to_string(),
                    plan: Some("Pro".to_string()),
                    mode: None,
                    added_at: Utc::now(),
                    updated_at: None,
                },
                false,
            ))
        }

        fn switch_account(
            &self,
            query: &str,
            _store: &Store,
            _crypto: &dyn CryptoProvider,
        ) -> Result<String> {
            Ok(format!("Switched to {}", query))
        }

        fn remove_account(&self, query: &str, _store: &Store) -> Result<String> {
            Ok(format!("Removed account {}", query))
        }

        fn list_accounts(&self, _store: &Store) -> Result<AccountListModel> {
            let mut model = AccountListModel::new(&self.id, &self.name);
            model.accounts.push(AccountDisplayItem {
                index: 1,
                key: "mock:key".to_string(),
                alias: Some("primary".to_string()),
                email: "mock@example.com".to_string(),
                plan: Some("Pro".to_string()),
                mode: None,
                is_active: true,
                added_at: Some(Utc::now()),
                store_status: None,
            });
            Ok(model)
        }

        fn current_account(&self, _store: &Store) -> Result<CurrentAccountInfo> {
            Ok(CurrentAccountInfo {
                identity: AccountIdentity::new("mock:key", "mock@example.com")
                    .with_alias(Some("primary"))
                    .with_plan(Some("Pro")),
                in_registry: true,
                is_active: true,
                store_alias: Some("primary".to_string()),
            })
        }

        fn fetch_usage<'a>(
            &'a self,
            _store: &'a Store,
            _crypto: &'a dyn CryptoProvider,
        ) -> BoxFuture<'a, Result<UsageReport>> {
            self.usage_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Box::pin(async {
                Ok(UsageReport::Accounts(crate::model::AppUsageReport::new(
                    "Mock",
                )))
            })
        }
    }

    #[tokio::test]
    async fn test_common_agent_subcommand_dispatch() {
        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf());
        let crypto = PlaintextCryptoProvider;
        let agent = MockAgent {
            id: "mock".to_string(),
            name: "MockAgent".to_string(),
            usage_calls: Default::default(),
        };

        // Test add
        assert!(execute_add(&agent, &store, &crypto, Some("test_alias")).is_ok());

        // Test list
        assert!(execute_list(&agent, &store, &crypto, true, true, false)
            .await
            .is_ok());
        assert_eq!(
            agent.usage_calls.load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        execute_list(&agent, &store, &crypto, false, false, false)
            .await
            .unwrap();
        assert_eq!(
            agent.usage_calls.load(std::sync::atomic::Ordering::Relaxed),
            1
        );

        // Test switch
        assert!(execute_switch(&agent, &store, &crypto, "test_alias").is_ok());

        // Test current
        assert!(execute_current(&agent, &store).is_ok());

        // Test remove
        assert!(execute_rm(&agent, &store, "test_alias").is_ok());

        // Test usage
        assert!(execute_usage(&agent, &store, &crypto, false, false)
            .await
            .is_ok());
    }
}
