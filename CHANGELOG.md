# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.7] - 2027-01-01

### Changed

- 统一 Antigravity 的 `agy list`、`agy usage` 与全局用量展示：识别 `agy` TSV 配额后使用与 Codex 相同的进度条、`5h` / `Weekly` 标签和本地时区重置时间，未知格式回退原始文本。
- Antigravity 独立用量命令默认隐藏邮箱，并支持 `--show-email`。

## [1.1.6] - 2027-01-01

### Changed

- 账号列表和 Codex 用量列表默认隐藏邮箱，使用 `--show-email` 可查看完整邮箱。
- 统一 Antigravity 与 Codex 的账号列表标题样式；当前登录账号展示实际额度文本，其余账号标为 Not queried，不推测百分比。

### Fixed

- 更新邮箱脱敏的回归测试断言。

## [1.1.5] - 2027-01-01

### Changed

- `ags`、`ags codex`、`ags agy` 默认列出账号及实时额度，`--no-usage` 可跳过额度查询；保留原有 list、usage 与显式 help 命令。
- 额度重置倒计时附带本地时区的实际重置时间，无法可靠计算时省略该时间。

### Fixed

- 预热复用 usage 的凭据选择、额度与重置时间查询逻辑，避免当前账号使用过期快照；单个账号失败不影响批量后续账号。

## [1.1.4] - 2027-01-01

### Added

- 新增 `ags codex warmup [ACCOUNT]...`，可顺序预热一个、多个或全部保存账号；复用隔离 Codex 调用发送最低推理档的 `Hello World` 请求，跳过已有倒计时窗口，并在请求前后回读 5h 额度窗口。支持通过 `codex_warmup_model` 配置模型。

## [1.1.2] - 2026-12-27

### Fixed

- 修复 Release 工作流使用的 Proton Pass Action 缺少构建产物导致的发布失败。

## [1.1.1] - 2026-12-27

### Fixed

- 收敛 Codex 独立会话为认证包装，交由原版 Codex 处理配置、provider、profile、历史与恢复行为。
- 更新系统凭据库默认存储与交互式归档口令的文档说明。

## [1.1.0] - 2026-12-26

### Added

- 新增系统凭据库加密存储、受控凭据迁移及加密导入导出兼容能力。
- 新增 `ags codex run` 独立账号会话，隔离认证并通过 app-server bridge 接入 Codex TUI。
- 新增 `ags codex login`，在隔离 `CODEX_HOME` 中调用官方 Codex 登录后加密保存；重复登录同一账号默认原子替换。

### Fixed

- 修复 Codex 隔离会话初始化、配置兼容与 app-server 帧解析问题。

## [1.0.2] - 2026-12-02

### Fixed

- Antigravity 用量通过官方 `agy -p /usage` 查询当前登录账号，移除 Google API 直连和 OAuth Token 刷新路径。
- 修复发布流程中 Homebrew formula 的凭证加载与条件判断。

## [1.0.1] - 2026-10-27

### Fixed
- **Antigravity (AGY) 配额展示与窗口解析优化**：
  - 在 API 请求中注入官方标准 `User-Agent`（包含 `aidev_client` 签名），确保 Google 后端全量下发 `Gemini Models` 组；
  - 彻底移除基于重置时间倒计时的窗口猜测逻辑，基于 `window`、`bucket_id`、`token_type` 与 `display_name` 元数据确定性解析；
  - 准确识别 `tokenType: "WTUS"` 为周配额，修复周限额在临近重置日前夕被误判为 Daily 的问题；
  - 完整呈现 Gemini 组的 5 小时限额（`5h`）与周限额（`Weekly`）。

## [1.0.0] - 2026-10-27

### Added
- **AI Agent 多账号统一管理**：
  - OpenAI Codex 支持：管理 `~/.codex/auth.json` 凭据，支持账号导入、命名别名、状态查看与快速切换（支持 `-` 切回上一活跃账号）。
  - Google Antigravity (`agy`) 支持：集成 OS Keyring (`gemini:antigravity`)、`AGY_KEYRING_DATA` 与 `~/.gemini/oauth_creds.json`，实现凭据无缝切换。
  - 配额与用量实时监测：集成 Codex 5 小时与每周用量窗口限额查询，以及 Antigravity 模型配额比率实时进度条展示。
  - 多态抽象架构：通过 `AgentApp` Trait 与强类型 Serde DTO 模型实现统一调度（`ags list`、`ags usage`）。
- **凭据存储安全与 AGS_KEY 支持**：
  - 核心环境变量规范：`AGS_KEY` 作为凭据主密钥，`AGS_HOME` 自定义全局配置与数据存储根目录。
  - 存储加密机制：基于 AES-256-GCM 高强度加密，附带 `AGSV1` 帧头与随机 Nonce 保证凭证机密性与完整性；未设密钥时安全回退至 Plaintext 明文模式。
  - 原子落盘与权限保护：凭证与注册表写入统一采用原子写入机制，Unix 系统限制权限为 `0600`。
  - 凭据迁移能力：支持 `ags migrate` 在不同存储引擎与密钥之间平滑迁移，迁移前自动生成时间戳快照备份。
- **便携式跨设备加密归档（Export & Import）**：
  - 存储无关加密归档：`ags export` 采用独立口令结合 PBKDF2 与 AES-256-GCM（`AGSEXP1` 格式）打包加密凭据，完全解耦底层存储引擎。
  - 自适应重加密导入：`ags import` 自动适配目标设备存储引擎，导入前自动生成预备份快照，支持冲突清理与重置。
- **多平台 musl 静态打包与分发**：
  - Linux 平台默认采用 musl 目标（`x86_64-unknown-linux-musl` 与 `aarch64-unknown-linux-musl`）进行零依赖静态构建。
  - 支持 macOS（Apple Silicon 与 Intel）以及 Windows x64。
  - 打包产物收敛为压缩包归档（Linux/macOS `.tar.gz`，Windows `.zip`）以及对应的 `.sha256` 校验和。
- **自我更新与一键安装脚本**：
  - 官方一键安装与卸载脚本（`install.sh` / `install.ps1`），支持指定版本安装与 PATH 自动配置。
  - 官方 Homebrew Formula 支持（`Formula/agent-switch.rb`）。
  - 内置 `ags update` 自我检查更新命令，支持检查、强制更新与自动解压替换。
