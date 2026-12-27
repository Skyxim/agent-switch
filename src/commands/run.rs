use crate::agent::codex_run::run_codex_isolated;
use crate::crypto::CryptoProvider;
use crate::vault::Store;
use anyhow::{Context, Result};
use std::ffi::OsString;

/// 使用指定已保存账号运行独立 Codex 会话。
///
/// 该入口不切换全局 active，也不改写桌面默认 `auth.json`。参数仅转换为 Codex
/// 进程可直接接收的文本参数；非 UTF-8 参数会明确报错，不做有损替换。
pub async fn handle_codex_run(
    store: &Store,
    crypto: &dyn CryptoProvider,
    account: &str,
    codex_args: Vec<OsString>,
) -> Result<i32> {
    let codex_args = codex_args
        .into_iter()
        .map(|arg| {
            arg.into_string().map_err(|_| {
                anyhow::anyhow!(
                    "Codex arguments are not valid UTF-8; refusing to start to avoid mangling them"
                )
            })
        })
        .collect::<Result<Vec<_>>>()
        .context("Failed to parse Codex launch arguments")?;

    run_codex_isolated(store, crypto, account, &codex_args).await
}
