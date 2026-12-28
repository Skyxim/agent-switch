# agent-switch (`ags`)

AI Agent (Codex & Antigravity) 多账号凭证切换与配额管理工具。

## 功能特性

- **多账号切换**：统一管理 OpenAI Codex 与 Google Antigravity 账号凭证，支持查看账号列表并快速切换当前活跃账号。
- **凭据存储方式**：默认使用 AES-256-GCM 加密，主密钥保存在系统凭据库（macOS Keychain、Linux Secret Service、Windows Credential Manager）；也可显式选择 `env` 或 `plain`，并在 `system`、`env`、`plain` 之间迁移。
- **导出与导入**：支持将账号凭据导出为加密备份归档，方便在不同设备间迁移与恢复。
- **配额与用量**：查询各 Codex 账号的 5 小时与每周限额，以及 Antigravity CLI 当前登录账号的用量。

## 环境变量与安全性

`ags` 支持以下两个环境变量：

- `AGS_HOME`：配置与数据存储根目录（默认 `~/.config/agent-switch`）。
- `AGS_KEY`：显式选择 `env` 引擎时使用的存储加密密钥；未设置 `AGS_CRYPTO_PROVIDER` 时默认使用系统凭据库，不会静默降级为明文。

### 安全建议

默认主密钥由系统凭据库管理，无需在 Shell 配置文件中保存。若显式使用 `env` 引擎并在 Shell 配置文件（如 `~/.bashrc`、`~/.zshrc`）中静态写入 `export AGS_KEY="..."`，存在以下风险：

- 密钥可能被记录到 Shell 历史命令中；
- 暴露在系统进程环境中（如通过进程查看工具可能对其他同权限进程可见）；
- 容易在系统日志或崩溃转储中被意外捕获。

推荐配合密码管理器 CLI 工具使用，在执行命令时动态注入密钥，避免静态明文写入配置文件：

- **1Password CLI (`op run`)**：
  ```bash
  op run -- ags <command>
  ```
- **Proton Pass CLI (`pass-cli run`)**：
  ```bash
  pass-cli run -- ags <command>
  ```

## 安装与卸载

### 安装

**Linux & macOS**：
```bash
curl -fsSL https://raw.githubusercontent.com/Skyxim/agent-switch/main/install.sh | bash
```

**Windows**（PowerShell）：
```powershell
irm https://raw.githubusercontent.com/Skyxim/agent-switch/main/install.ps1 | iex
```

**Homebrew (macOS / Linux)**：
```bash
brew install skyxim/tap/agent-switch
```

### 卸载

- **Linux / macOS**：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/Skyxim/agent-switch/main/install.sh | bash -s -- --uninstall
  # 若需彻底清除配置与数据 (~/.config/agent-switch)：
  curl -fsSL https://raw.githubusercontent.com/Skyxim/agent-switch/main/install.sh | bash -s -- --uninstall --clean-data
  ```

- **Windows**：
  ```powershell
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/Skyxim/agent-switch/main/install.ps1))) -Uninstall
  # 若需彻底清除配置与数据：
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/Skyxim/agent-switch/main/install.ps1))) -Uninstall -CleanData
  ```

## 常用命令

```bash
# 查看当前环境与账号状态
ags info

# ==================== Codex ====================
ags codex add [alias]    # 保存当前 ~/.codex/auth.json 凭证
ags codex login [alias] [--device-auth]
                         # 在隔离 CODEX_HOME 中调用官方 codex login 并导入加密保存
ags codex ls             # 列出已保存的 Codex 账号
ags codex <name>         # 快捷切换账号（省略 switch；支持别名、邮箱、序号，'-' 切回上一账号）
ags codex sw <name>      # 切换账号（支持别名、邮箱、序号，'-' 切回上一账号）
ags codex run <name>     # 以指定账号运行独立 Codex 会话（不切换全局 active）
ags codex current        # 查看当前活跃账号详情
ags codex rm <name>      # 删除账号
ags codex usage          # 查看 ChatGPT 配额与用量

# ================= Antigravity =================
ags agy add [alias]      # 保存当前 Antigravity 凭证
ags agy ls               # 列出已保存的 Antigravity 账号
ags agy <name>           # 快捷切换账号（省略 switch；支持别名、邮箱、序号，'-' 切回上一账号）
ags agy sw <name>        # 切换账号（支持别名、邮箱、序号，'-' 切回上一账号）
ags agy current          # 查看当前活跃账号详情
ags agy rm <name>        # 删除账号
ags agy usage            # 通过 agy -p /usage 查看当前登录账号的用量

# ================= 导出与导入 =================
# 导出加密备份归档（交互输入口令，不在命令行中传递密钥）
ags export

# 导出指定 Agent 并自定义输出文件路径
ags export --agent codex -o ./codex-backup.agx

# 导入加密备份归档
ags import ./ags-backup.agx

# 导入时如遇旧不兼容数据直接清理重置
ags import ./ags-backup.agx --clean

# ================= 存储方式迁移 =================
# 预览从当前实际存储方式迁移到目标引擎（不写入凭据和配置）
ags migrate system --preview   # 目标也支持 env / plain 及别名 keyring / none

# 交互确认后迁移并持久化 config.json
ags migrate env

# 非交互环境中显式确认执行（默认不会自动写入）
ags migrate plain --yes
```

`ags codex login` 只创建隔离的临时 `CODEX_HOME`，由原版 `codex login` 完成浏览器 OAuth（或 `--device-auth`），成功后将认证材料经既有账号识别与加密存储流程保存，并清理临时环境。它不会读取或修改默认 `~/.codex/auth.json`，也不会切换桌面端或全局 active。再次登录同一 ChatGPT 身份时会原子替换已有快照；失败或取消不会改动已有快照。

Antigravity 用量查询需要将官方 `agy` 加入 `PATH` 并先在 CLI 中登录。`ags agy usage`、`ags usage agy` 和 `ags usage` 都通过 `agy -p /usage` 获取当前登录账号的报告。 [Antigravity CLI 无交互模式](https://antigravity.google/docs/cli/headless/)

## 工程指令

```bash
just check   # 语法与编译检查
just test    # 运行全量单元测试
just build   # 编译 Release 二进制产物
```

## 鸣谢

本项目在设计与实现过程中参考了以下开源项目，特此鸣谢：

- [WellWells/agentswap](https://github.com/WellWells/agentswap)
- [g1mn/agyswap](https://github.com/g1mn/agyswap)
