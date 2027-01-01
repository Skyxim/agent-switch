use crate::agent::AgyAgent;
use crate::commands::common::{
    execute_add, execute_current, execute_list, execute_rm, execute_switch, execute_usage,
};
use crate::commands::{AgyCommands, ListOptions};
use crate::crypto::CryptoProvider;
use crate::vault::Store;
use anyhow::Result;

pub async fn handle_agy(
    store: &Store,
    crypto: &dyn CryptoProvider,
    cmd: AgyCommands,
) -> Result<()> {
    handle_agy_dispatch(store, crypto, cmd).await
}

/// Handle Antigravity commands, including the `ags agy <account>` shorthand.
pub async fn handle_agy_command(
    store: &Store,
    crypto: &dyn CryptoProvider,
    account: Option<String>,
    cmd: Option<AgyCommands>,
    list: ListOptions,
) -> Result<()> {
    let cmd = match resolve_agy_command(account, cmd)? {
        Some(cmd) => cmd,
        None => AgyCommands::List(list),
    };
    handle_agy_dispatch(store, crypto, cmd).await
}

fn resolve_agy_command(
    account: Option<String>,
    cmd: Option<AgyCommands>,
) -> Result<Option<AgyCommands>> {
    match (account, cmd) {
        (Some(account), None) => Ok(Some(AgyCommands::Switch { name: account })),
        (None, Some(cmd)) => Ok(Some(cmd)),
        (None, None) => Ok(None),
        (Some(_), Some(_)) => {
            anyhow::bail!("Antigravity account and subcommand cannot be used together")
        }
    }
}

async fn handle_agy_dispatch(
    store: &Store,
    crypto: &dyn CryptoProvider,
    cmd: AgyCommands,
) -> Result<()> {
    let agent = AgyAgent::new();
    match cmd {
        AgyCommands::Add { name } => execute_add(&agent, store, crypto, name.as_deref()),
        AgyCommands::List(options) => {
            execute_list(
                &agent,
                store,
                crypto,
                false,
                options.no_usage,
                options.show_email,
            )
            .await
        }
        AgyCommands::Switch { name } => execute_switch(&agent, store, crypto, &name),
        AgyCommands::Current => execute_current(&agent, store),
        AgyCommands::Rm { name } => execute_rm(&agent, store, &name),
        AgyCommands::Usage { show_email } => {
            execute_usage(&agent, store, crypto, false, show_email).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::plain::PlaintextCryptoProvider;
    use tempfile::tempdir;

    #[test]
    fn test_agy_direct_account_resolves_to_switch_without_credentials() {
        assert!(matches!(
            resolve_agy_command(Some("personal".to_string()), None).unwrap(),
            Some(AgyCommands::Switch { name }) if name == "personal"
        ));
        assert!(matches!(
            resolve_agy_command(
                None,
                Some(AgyCommands::Switch {
                    name: "work".to_string()
                })
            )
            .unwrap(),
            Some(AgyCommands::Switch { name }) if name == "work"
        ));
        assert!(matches!(
            resolve_agy_command(None, Some(AgyCommands::List(ListOptions::default()))).unwrap(),
            Some(AgyCommands::List(_))
        ));
        assert!(resolve_agy_command(
            Some("personal".to_string()),
            Some(AgyCommands::List(ListOptions::default()))
        )
        .is_err());
    }

    #[tokio::test]
    async fn test_handle_agy_dispatch() {
        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf());
        let crypto = PlaintextCryptoProvider;

        let res = handle_agy(&store, &crypto, AgyCommands::List(ListOptions::default())).await;
        assert!(res.is_ok());
    }
}
