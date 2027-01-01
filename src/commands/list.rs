use crate::agent::{all_agents, get_agent};
use crate::commands::common::execute_list;
use crate::crypto::CryptoProvider;
use anyhow::{bail, Result};
use std::path::Path;

/// Handle the `ags list` (or `ags ls`) command across all agents or a filtered agent.
pub async fn handle_list(
    base_dir: &Path,
    crypto: &dyn CryptoProvider,
    agent_filter: Option<&str>,
    no_usage: bool,
    show_email: bool,
) -> Result<()> {
    let agents = match agent_filter {
        Some(target) => match get_agent(target) {
            Some(agent) => vec![agent],
            None => bail!("Unknown agent '{}'. Supported: codex, agy", target),
        },
        None => all_agents(),
    };
    for (idx, agent) in agents.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        let store = agent.default_store(base_dir);
        execute_list(agent.as_ref(), &store, crypto, true, no_usage, show_email).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::plain::PlaintextCryptoProvider;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_handle_list_all_agents() {
        let dir = tempdir().unwrap();
        let res = handle_list(dir.path(), &PlaintextCryptoProvider, None, false, false).await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn test_handle_list_single_agent() {
        let dir = tempdir().unwrap();
        let res_codex = handle_list(
            dir.path(),
            &PlaintextCryptoProvider,
            Some("codex"),
            false,
            false,
        )
        .await;
        assert!(res_codex.is_ok());

        let res_agy = handle_list(
            dir.path(),
            &PlaintextCryptoProvider,
            Some("agy"),
            false,
            false,
        )
        .await;
        assert!(res_agy.is_ok());
    }

    #[tokio::test]
    async fn test_handle_list_unknown_agent() {
        let dir = tempdir().unwrap();
        let res = handle_list(
            dir.path(),
            &PlaintextCryptoProvider,
            Some("nonexistent_agent"),
            false,
            false,
        )
        .await;
        assert!(res.is_err());
    }
}
