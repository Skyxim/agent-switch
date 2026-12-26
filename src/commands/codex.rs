use crate::agent::codex_login::login_codex_account;
use crate::agent::CodexAgent;
use crate::commands::common::{
    execute_add, execute_current, execute_list, execute_rm, execute_switch, execute_usage,
};
use crate::commands::run::handle_codex_run;
use crate::commands::CodexCommands;
use crate::crypto::CryptoProvider;
use crate::vault::Store;
use anyhow::Result;

pub async fn handle_codex(
    store: &Store,
    crypto: &dyn CryptoProvider,
    cmd: CodexCommands,
) -> Result<i32> {
    let agent = CodexAgent::new();
    match cmd {
        CodexCommands::Add { name } => {
            execute_add(&agent, store, crypto, name.as_deref())?;
            Ok(0)
        }
        CodexCommands::Login {
            name,
            device_auth,
            force,
        } => {
            let report =
                login_codex_account(store, crypto, name.as_deref(), device_auth, force).await?;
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
        CodexCommands::List => {
            execute_list(&agent, store, false)?;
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
        CodexCommands::Rm { name } => {
            execute_rm(&agent, store, &name)?;
            Ok(0)
        }
        CodexCommands::Usage => {
            execute_usage(&agent, store, crypto, false).await?;
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::plain::PlaintextCryptoProvider;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_handle_codex_dispatch() {
        let dir = tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf());
        let crypto = PlaintextCryptoProvider;

        let res = handle_codex(&store, &crypto, CodexCommands::List).await;
        assert!(res.is_ok());
    }
}
