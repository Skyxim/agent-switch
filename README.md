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

# 列出全部账号及实时额度（list 和 ls 等价）
ags
ags list
ags ls --no-usage        # 只读取本地账号，跳过额度查询
ags --help               # 查看帮助（也支持 ags help、ags -h）

# ==================== Codex ====================
ags codex add [alias]    # 保存当前 ~/.codex/auth.json 凭证
ags codex login [alias] [--device-auth]
                         # 在隔离 CODEX_HOME 中调用官方 codex login 并导入加密保存
ags codex                # 列出已保存的 Codex 账号及实时额度
ags codex ls             # 同 ags codex，也支持 list 和 --no-usage
ags codex <name>         # 快捷切换账号（省略 switch；支持别名、邮箱、序号，'-' 切回上一账号）
ags codex sw <name>      # 切换账号（支持别名、邮箱、序号，'-' 切回上一账号）
ags codex run <name>     # 以指定账号运行独立 Codex 会话（不切换全局 active）
ags codex warmup [name]... [--all]
                         # 预热一个、多个或全部账号；已有倒计时窗口会跳过
ags codex current        # 查看当前活跃账号详情
ags codex rm <name>      # 删除账号
ags codex usage          # 查看 ChatGPT 配额与用量

# ================= Antigravity =================
ags agy add [alias]      # 保存当前 Antigravity 凭证
ags agy                  # 列出已保存的 Antigravity 账号及当前账号的实时额度
ags agy ls               # 同 ags agy，也支持 list 和 --no-usage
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

默认入口 `ags`、`ags codex`、`ags agy` 及其 `list` / `ls` 命令会在账号列表中显示实时额度：Codex 账号并发查询，Antigravity 仅查询当前登录账号。查询失败时仍会保留账号列表。账号列表和 Codex 额度列表默认隐藏邮箱；加 `--show-email` 可显示完整邮箱。上述列表入口可加 `--no-usage`，只读取本地账号，跳过额度查询和 `agy` 进程，且可与 `--show-email` 同时使用。使用 `help`、`-h` 或 `--help` 查看帮助。

Antigravity 账号使用与 Codex 相同的列表标题样式；当前登录账号展示实时额度，其他账号显示 `Not queried`。识别到 `agy` 返回的 TSV 配额后，使用与 Codex 相同的进度条、`5h` / `Weekly` 标签和本地时区重置时间；未知或无法完整解析的格式回退为原始文本，不推测百分比含义。

`ags codex warmup [ACCOUNT]...` 复用 `ags codex run` 的隔离认证桥接，以 `exec` 发送一次 `Hello World`，不保留持续会话，也不切换全局 active。未指定账号时仅使用已配置或注册表中保存的当前 Codex 账号；指定多个账号或使用 `--all` 时按顺序逐个执行，单个账号失败不会阻断其余账号。请求前会通过现有 Codex 额度查询检查 5h 窗口：窗口已有消耗，或正的重置倒计时已经短于完整 5h，就说明倒计时已经开始，直接跳过该账号；100% 可用且仍显示完整 5h 的全新窗口会执行预热。其余账号在请求前后分别回读额度，报告请求失败、窗口变化或窗口未变；预热不能重置已经消耗的额度。请求固定使用最低推理档；默认模型为 `gpt-6-luna`，可在 `${AGS_HOME:-~/.config/agent-switch}/config.json` 中设置 `codex_warmup_model` 覆盖。

Antigravity 用量查询需要将官方 `agy` 加入 `PATH` 并先在 CLI 中登录。`ags agy usage`、`ags usage agy` 和 `ags usage` 都通过 `agy -p /usage` 获取当前登录账号的报告，并使用与账号列表一致的额度渲染；未知格式回退为原始文本。独立用量命令默认隐藏邮箱，加 `--show-email` 可显示完整邮箱。 [Antigravity CLI 无交互模式](https://antigravity.google/docs/cli/headless/)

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
