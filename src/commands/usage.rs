use crate::agent::{all_agents, get_agent};
use crate::commands::common::execute_usage;
use crate::crypto::CryptoProvider;
use anyhow::{bail, Result};
use colored::*;
use std::path::Path;

/// Handle the `ags usage` command across all agents or a filtered agent.
pub async fn handle_usage(
    base_dir: &Path,
    crypto: &dyn CryptoProvider,
    agent_filter: Option<&str>,
    show_email: bool,
) -> Result<()> {
    let agents = match agent_filter {
        Some(target) => match get_agent(target) {
            Some(agent) => vec![agent],
            None => bail!("Unknown agent '{}'. Supported: codex, agy", target),
        },
        None => all_agents(),
    };
    for (idx, agent) in agents.into_iter().enumerate() {
        if idx > 0 {
            println!();
        }
        let store = agent.default_store(base_dir);
        if let Err(e) = execute_usage(&*agent, &store, crypto, true, show_email).await {
            eprintln!(
                "{}: {}",
                format!("{} usage error", agent.display_name()).red(),
                e
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::plain::PlaintextCryptoProvider;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_handle_usage_single_agent() {
        let dir = tempdir().unwrap();
        let crypto = PlaintextCryptoProvider;
        let res_codex = handle_usage(dir.path(), &crypto, Some("codex"), false).await;
        assert!(res_codex.is_ok());
    }

    #[tokio::test]
    async fn test_handle_usage_unknown_agent() {
        let dir = tempdir().unwrap();
        let crypto = PlaintextCryptoProvider;
        let res = handle_usage(dir.path(), &crypto, Some("unknown_agent"), false).await;
        assert!(res.is_err());
    }
}
