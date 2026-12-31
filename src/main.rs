use agent_switch::commands::{
    handle_agy_command, handle_codex_command, handle_crypto, handle_export, handle_import,
    handle_info, handle_list, handle_migrate, handle_update, handle_usage, Cli, Commands,
};
use agent_switch::config::{get_base_dir, load_global_config};
use agent_switch::crypto::CryptoManager;
use agent_switch::vault::Store;
use anyhow::Result;
use clap::Parser;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(error) => {
            eprintln!("ags: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<i32> {
    let cli = Cli::parse();
    let base_dir = get_base_dir();
    let global_config = load_global_config(&base_dir)?;
    let crypto = CryptoManager::get_provider(global_config.crypto_provider.as_deref());

    match cli.command {
        Commands::Codex {
            account,
            subcommand,
        } => {
            let store = Store::new(base_dir.join("codex"));
            handle_codex_command(&store, &*crypto, &global_config, account, subcommand).await
        }
        Commands::Agy {
            account,
            subcommand,
        } => {
            let store = Store::new(base_dir.join("agy"));
            handle_agy_command(&store, &*crypto, account, subcommand).await?;
            Ok(0)
        }
        Commands::List { agent } => {
            handle_list(&base_dir, agent.as_deref())?;
            Ok(0)
        }
        Commands::Usage { agent } => {
            handle_usage(&base_dir, &*crypto, agent.as_deref()).await?;
            Ok(0)
        }
        Commands::Info => {
            handle_info(&base_dir, &*crypto)?;
            Ok(0)
        }
        Commands::Export(args) => {
            handle_export(&base_dir, args)?;
            Ok(0)
        }
        Commands::Import(args) => {
            handle_import(&base_dir, args)?;
            Ok(0)
        }
        Commands::Crypto { subcommand } => {
            handle_crypto(&base_dir, subcommand)?;
            Ok(0)
        }
        Commands::Migrate(args) => {
            handle_migrate(&base_dir, args)?;
            Ok(0)
        }
        Commands::Update(args) => {
            handle_update(args).await?;
            Ok(0)
        }
    }
}
