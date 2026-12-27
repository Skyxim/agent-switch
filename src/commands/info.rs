use crate::agent::all_agents;
use crate::crypto::{env::ENV_VAR_NAME, CryptoProvider};
use anyhow::{Context, Result};
use colored::*;
use std::env;
use std::path::Path;

/// Handle the `ags info` command to display environment, store engine, and agent account summaries.
pub fn handle_info(base_dir: &Path, crypto: &dyn CryptoProvider) -> Result<()> {
    println!("{}", "=== Agent Switch (ags) Info ===".bold().cyan());
    println!("Version:          {}", env!("CARGO_PKG_VERSION"));
    println!(
        "Base Directory:   {}",
        base_dir.display().to_string().yellow()
    );

    let env_key_set = env::var(ENV_VAR_NAME)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);

    let engine_desc = if crypto.name() == "env" {
        if env_key_set {
            format!("env (key configured via {})", ENV_VAR_NAME).green()
        } else {
            format!("env ({} empty -> new writes refused)", ENV_VAR_NAME).yellow()
        }
    } else {
        crypto.name().cyan()
    };

    println!("Store Engine:     {}", engine_desc);
    println!("Supported:        system (default secure), env, plain");
    println!("Encryption State: {}", crypto.description().green());
    println!(
        "{:<18}{}",
        format!("{}:", ENV_VAR_NAME),
        if env_key_set {
            "Set (AES-256-GCM)".green().bold()
        } else {
            "Not set (requires explicit env mode; no silent fallback)".yellow()
        }
    );
    if crypto.name() == "env" && !env_key_set {
        println!(
            "Security Warning: env 模式未设置 {}，拒绝新写入；请配置密钥、改用 system，或显式选择 plain。",
            ENV_VAR_NAME
        );
    }
    if crypto.name() == "plain" {
        println!(
            "Security Warning: plain 模式以未加密的 AGSPLAIN 格式保存凭据；仅适用于明确接受明文存储的场景。"
        );
    }

    for agent in all_agents() {
        let store = agent.default_store(base_dir);
        let reg = store
            .load_registry()
            .with_context(|| format!("无法读取 {} 账号注册表", agent.display_name()))?;
        let active = reg.active.as_deref().unwrap_or("-");
        let label = format!("{} Accounts:", agent.display_name());
        println!(
            "{:<18}{} total, active: {}",
            label,
            reg.accounts.len(),
            active.cyan()
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::plain::PlaintextCryptoProvider;
    use tempfile::tempdir;

    #[test]
    fn test_handle_info_output() {
        let dir = tempdir().unwrap();
        let crypto = PlaintextCryptoProvider;
        assert!(handle_info(dir.path(), &crypto).is_ok());
    }
}
