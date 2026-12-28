use crate::commands::MigrateArgs;
use crate::config::{load_persisted_config, save_global_config, GlobalConfig};
use crate::crypto::env::EnvCryptoProvider;
use crate::crypto::system::SystemCryptoProvider;
use crate::crypto::{CryptoManager, CryptoProvider, StoreEngine};
use crate::vault::migration::{
    apply_migration_with_sources_and_commit, preview_cli_migration_with_sources,
    CliMigrationPreview, MigrationPlan, MigrationReport,
};
use anyhow::{bail, Result};
use colored::Colorize;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::Arc;

/// 迁移使用的源/目标 provider 集合。生产入口从真实环境构建，测试可完全注入。
pub struct MigrateProviders {
    pub target: Arc<dyn CryptoProvider>,
    pub source_system: Arc<dyn CryptoProvider>,
    pub legacy_env: Option<Arc<dyn CryptoProvider>>,
}

/// 处理顶层 `ags migrate <system|env|plain>` 命令。
pub fn handle_migrate(base_dir: &Path, args: MigrateArgs) -> Result<()> {
    let target_engine = StoreEngine::parse(&args.target)?;
    let target: Arc<dyn CryptoProvider> = Arc::from(CryptoManager::create_provider(
        Some(target_engine.as_str()),
        None,
    ));
    let source_system: Arc<dyn CryptoProvider> = if target_engine == StoreEngine::System {
        target.clone()
    } else {
        Arc::new(SystemCryptoProvider::new())
    };
    let legacy_env_provider = EnvCryptoProvider::new();
    let legacy_env = if legacy_env_provider.has_key() {
        Some(Arc::new(legacy_env_provider) as Arc<dyn CryptoProvider>)
    } else {
        None
    };
    handle_migrate_with_providers(
        base_dir,
        args,
        MigrateProviders {
            target,
            source_system,
            legacy_env,
        },
    )
}

/// 可注入 provider 的迁移入口，便于测试在不访问真实钥匙串或真实 `AGS_KEY` 的情况下验证。
pub fn handle_migrate_with_providers(
    base_dir: &Path,
    args: MigrateArgs,
    providers: MigrateProviders,
) -> Result<()> {
    let target_engine = StoreEngine::parse(&args.target)?;
    let target_name = target_engine.as_str().to_string();
    if providers.target.name() != target_engine.as_str() {
        bail!(
            "Target provider mismatch: requested '{}' but provider is '{}'",
            target_name,
            providers.target.name()
        );
    }
    if !args.preview {
        validate_config_file_readable(base_dir)?;
    }
    let preview = preview_cli_migration_with_sources(
        base_dir,
        &*providers.target,
        &*providers.source_system,
        providers.legacy_env.as_deref(),
    )?;

    render_cli_migration_preview(&preview, &target_name);

    if args.preview {
        print_preview_only_notice(&target_name);
        return Ok(());
    }

    if !args.yes && (cfg!(test) || !io::stdin().is_terminal()) {
        bail!("Interactive confirmation is required; pass --yes explicitly to apply the migration");
    }

    if preview.plan.has_issues() {
        bail!(
            "Pre-migration validation failed; no data or configuration was written: {}",
            summarize_preview_issues(&preview.plan)
        );
    }

    if args.yes {
        apply_migrate(base_dir, &args, &providers, preview.config_needs_update)
    } else {
        confirm_interactive(&target_name)?;
        apply_migrate(base_dir, &args, &providers, preview.config_needs_update)
    }
}

fn apply_migrate(
    base_dir: &Path,
    args: &MigrateArgs,
    providers: &MigrateProviders,
    config_needs_update: bool,
) -> Result<()> {
    let target_name = providers.target.name().to_string();
    let preview_command = format!("ags migrate {}", args.target);
    let original_config_bytes = if config_needs_update {
        read_config_bytes(base_dir)?
    } else {
        None
    };
    let report = apply_migration_with_sources_and_commit(
        base_dir,
        &*providers.target,
        &*providers.source_system,
        providers.legacy_env.as_deref(),
        &preview_command,
        || {
            if config_needs_update {
                persist_target_config(base_dir, &target_name, original_config_bytes.as_deref())
            } else {
                Ok(())
            }
        },
    )?;

    render_applied_report(&report, &target_name, config_needs_update);
    Ok(())
}

fn validate_config_file_readable(base_dir: &Path) -> Result<()> {
    load_persisted_config(base_dir)
        .map(|_| ())
        .map_err(|error| {
            anyhow::anyhow!(
                "Cannot update config.json before migration; no data was written: {error:#}"
            )
        })
}

fn config_path(base_dir: &Path) -> std::path::PathBuf {
    base_dir.join("config.json")
}

fn read_config_bytes(base_dir: &Path) -> Result<Option<Vec<u8>>> {
    let path = config_path(base_dir);
    if !path.exists() {
        return Ok(None);
    }
    std::fs::read(&path)
        .map(Some)
        .map_err(|error| anyhow::anyhow!("Failed to read {}: {}", path.display(), error))
}

fn restore_config_bytes(base_dir: &Path, previous: Option<&[u8]>) -> Result<()> {
    let path = config_path(base_dir);
    match previous {
        Some(bytes) => crate::util::atomic_write(&path, bytes),
        None => {
            if path.exists() {
                std::fs::remove_file(&path).map_err(|error| {
                    anyhow::anyhow!("Failed to remove {}: {}", path.display(), error)
                })?;
            }
            Ok(())
        }
    }
}

fn persist_target_config(
    base_dir: &Path,
    target_name: &str,
    previous: Option<&[u8]>,
) -> Result<()> {
    persist_target_config_with(base_dir, target_name, previous, save_global_config)
}

fn persist_target_config_with<F>(
    base_dir: &Path,
    target_name: &str,
    previous: Option<&[u8]>,
    save: F,
) -> Result<()>
where
    F: FnOnce(&Path, &GlobalConfig) -> Result<()>,
{
    let mut config = match load_persisted_config(base_dir) {
        Ok(config) => config.unwrap_or_default(),
        Err(error) => {
            return match restore_config_bytes(base_dir, previous) {
                Ok(()) => Err(error),
                Err(restore_error) => Err(error.context(format!(
                    "Failed to restore previous config.json after config read failure: {restore_error:#}"
                ))),
            };
        }
    };
    config.crypto_provider = Some(target_name.to_string());
    if let Err(error) = save(base_dir, &config) {
        return match restore_config_bytes(base_dir, previous) {
            Ok(()) => Err(error),
            Err(restore_error) => Err(error.context(format!(
                "Failed to restore previous config.json after config update failure: {restore_error:#}"
            ))),
        };
    }
    Ok(())
}

fn confirm_interactive(target_name: &str) -> Result<()> {
    print!(
        "? Migrate credentials to '{}' and update config.json? (y/N): ",
        target_name
    );
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    let trimmed = answer.trim().to_lowercase();
    if trimmed == "y" || trimmed == "yes" {
        Ok(())
    } else {
        bail!("Operation cancelled. No data or configuration was written.");
    }
}

fn render_cli_migration_preview(preview: &CliMigrationPreview, target_name: &str) {
    println!("{}", "Credential storage migration".bold().cyan());
    println!(
        "  Current storage:   {} — {}",
        preview.source_provider.cyan(),
        preview.source_description
    );
    println!(
        "  Config provider:   {} (persisted: {})",
        preview.effective_provider.cyan(),
        preview.persisted_provider.as_deref().unwrap_or("<unset>")
    );
    println!(
        "  Target storage:    {} — {}",
        preview.plan.target_provider.cyan(),
        preview.plan.target_description
    );
    println!(
        "  Config update:     {} (config.json will set crypto_provider = \"{}\")",
        if preview.config_needs_update {
            "required".yellow()
        } else {
            "not needed".green()
        },
        target_name
    );
    if preview.same_engine {
        println!("  Same engine:       yes (no credential snapshots need rewriting)");
    }
    println!(
        "  Accounts:          {} total, {} already matching, {} need migration, {} blocked",
        preview.plan.total_accounts,
        preview.plan.total_already_secure,
        preview.plan.total_needs_migration,
        preview.plan.total_blocked
    );
    println!(
        "  Other files:       {} orphan snapshots, {} missing snapshots, {} plaintext backups, {} legacy AES backups",
        preview.plan.total_orphan_snapshots,
        preview.plan.total_missing_snapshots,
        preview.plan.total_plaintext_backups,
        preview.plan.total_legacy_encrypted_backups
    );

    for agent in &preview.plan.agents {
        println!(
            "  {}: {} accounts, {} migrate, {} plaintext, {} unframed, {} legacy AES, {} blocked",
            agent.agent.bold(),
            agent.accounts,
            agent.needs_migration,
            agent.plaintext,
            agent.unframed,
            agent.legacy_encrypted,
            agent.blocked
        );
        for issue in &agent.issues {
            println!("    - {}", issue);
        }
    }

    if !preview.plan.issues.is_empty() {
        println!("  {}", "Blocking issues:".red().bold());
        for issue in &preview.plan.issues {
            println!("    - {}", issue);
        }
    }
}

fn print_preview_only_notice(target_name: &str) {
    println!();
    println!(
        "{} No data or configuration was written. Run `ags migrate {} --yes` after confirming.",
        "Preview only:".yellow().bold(),
        target_name
    );
}

fn render_applied_report(report: &MigrationReport, target_name: &str, config_updated: bool) {
    println!();
    if config_updated {
        println!(
            "{} Migrated and verified {} accounts, {} orphan snapshots, {} legacy backups to '{}'. Config updated.",
            "Migration complete:".green().bold(),
            report.migrated_accounts,
            report.migrated_orphans,
            report.migrated_backups,
            target_name
        );
    } else {
        println!(
            "{} Migrated and verified {} accounts, {} orphan snapshots, {} legacy backups to '{}'. Config already matched.",
            "Migration complete:".green().bold(),
            report.migrated_accounts,
            report.migrated_orphans,
            report.migrated_backups,
            target_name
        );
    }
}

fn summarize_preview_issues(plan: &MigrationPlan) -> String {
    let mut parts = plan.issues.clone();
    for agent in &plan.agents {
        for issue in &agent.issues {
            parts.push(format!("{}: {}", agent.agent, issue));
        }
    }
    parts.sort();
    parts.dedup();
    if parts.is_empty() {
        "unresolved migration issues remain".to_string()
    } else {
        parts.join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn config_save_failure_restores_previous_bytes_or_removes_new_file() {
        let dir = tempdir().unwrap();
        let base_dir = dir.path();
        let previous = br#"{"crypto_provider":"plain"}"#;
        std::fs::write(base_dir.join("config.json"), previous).unwrap();

        let error = persist_target_config_with(base_dir, "env", Some(previous), |dir, _config| {
            std::fs::write(dir.join("config.json"), b"{partial").unwrap();
            anyhow::bail!("synthetic config save failure")
        })
        .unwrap_err();
        assert!(error.to_string().contains("synthetic config save failure"));
        assert_eq!(
            std::fs::read(base_dir.join("config.json")).unwrap(),
            previous
        );

        std::fs::remove_file(base_dir.join("config.json")).unwrap();
        let error = persist_target_config_with(base_dir, "env", None, |dir, _config| {
            std::fs::write(dir.join("config.json"), b"{partial").unwrap();
            anyhow::bail!("synthetic config create failure")
        })
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("synthetic config create failure"));
        assert!(!base_dir.join("config.json").exists());
    }
}
