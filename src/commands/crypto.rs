use crate::commands::CryptoCommands;
use crate::vault::migration::{run_migration, AgentMigrationPlan, MigrationMode, MigrationPlan};
use anyhow::Result;
use colored::Colorize;
use std::path::Path;

/// 处理 `ags crypto` 子命令。
pub fn handle_crypto(base_dir: &Path, cmd: CryptoCommands) -> Result<()> {
    match cmd {
        CryptoCommands::Migrate { preview, yes } => {
            if preview == yes {
                anyhow::bail!("Exactly one of --preview or --yes must be specified");
            }

            let mode = if preview {
                MigrationMode::Preview
            } else {
                MigrationMode::Apply
            };
            let report = run_migration(base_dir, mode)?;
            render_migration_plan(&report.plan);

            if !report.applied {
                println!();
                println!(
                    "{} No data was written. Run `ags crypto migrate --yes` after confirming.",
                    "Preview only:".yellow().bold()
                );
                return Ok(());
            }

            println!();
            println!(
                "{} Migrated and verified {} accounts, {} orphan snapshots, {} legacy backups.",
                "Migration complete:".green().bold(),
                report.migrated_accounts,
                report.migrated_orphans,
                report.migrated_backups
            );
            Ok(())
        }
    }
}

fn render_migration_plan(plan: &MigrationPlan) {
    println!("{}", "Credential storage migration".bold().cyan());
    println!(
        "  Target:            {} — {}",
        plan.target_provider.cyan(),
        plan.target_description
    );
    println!(
        "  Accounts:          {} total, {} secure, {} need migration, {} blocked",
        plan.total_accounts,
        plan.total_already_secure,
        plan.total_needs_migration,
        plan.total_blocked
    );
    println!(
        "  Other files:       {} orphan snapshots, {} missing snapshots, {} plaintext backups, {} legacy AES backups",
        plan.total_orphan_snapshots,
        plan.total_missing_snapshots,
        plan.total_plaintext_backups,
        plan.total_legacy_encrypted_backups
    );

    for agent in &plan.agents {
        render_agent_plan(agent);
    }

    if !plan.issues.is_empty() {
        println!("  {}", "Blocking issues:".red().bold());
        for issue in &plan.issues {
            println!("    - {}", issue);
        }
    }
}

fn render_agent_plan(agent: &AgentMigrationPlan) {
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
    if agent.orphan_snapshots > 0
        || agent.missing_snapshots > 0
        || agent.plaintext_backups > 0
        || agent.legacy_encrypted_backups > 0
    {
        println!(
            "    {} orphan snapshots, {} missing snapshots, {} plaintext backups, {} legacy AES backups",
            agent.orphan_snapshots,
            agent.missing_snapshots,
            agent.plaintext_backups,
            agent.legacy_encrypted_backups
        );
    }
    for issue in &agent.issues {
        println!("    - {}", issue);
    }
}
