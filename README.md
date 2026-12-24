# ChatGPT 2FA & Email Rebind Manager

> 基于 [tswawa/chatgpt-2fa-session-manager](https://github.com/tswawa/chatgpt-2fa-session-manager)（MIT License）二次开发；纯协议引擎复用自 [maile456/gpt2fa](https://github.com/maile456/gpt2fa)（MIT License，随仓保留 `protocol/gpt2fa/LICENSE`）；邮箱换绑接口流程与 Outlook / Hotmail 自动接码逻辑参考自 [sky20161212/chatgpt-account-console](https://github.com/sky20161212/chatgpt-account-console)（MIT License）。完整版权与致谢见文末 [致谢与开源协议](#致谢与开源协议)。

Windows 本地工具。给一个 ChatGPT 账号的邮箱、密码和当前 2FA 密钥，支持 **无痕 Chrome / 纯协议（`curl_cffi`）双引擎**，覆盖 **单账号与批量换绑邮箱（手动填码或 Outlook / Hotmail OAuth2 自动接码）**、**单账号与批量更换 TOTP 验证器**、**逐个退出其他会话**、**Codex 回传** 和 **sub2api 导出**。使用无痕 Chrome 模式遇到 Cloudflare 人机验证时，可直接在右侧内嵌画面中手动点击通过。

[![GitHub Stars](https://img.shields.io/github/stars/1111asas/chatgpt-2fa-rebind-manager?style=flat&logo=github)](https://github.com/1111asas/chatgpt-2fa-rebind-manager/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/1111asas/chatgpt-2fa-rebind-manager?style=flat&logo=github)](https://github.com/1111asas/chatgpt-2fa-rebind-manager/forks)
[![GitHub Issues](https://img.shields.io/github/issues/1111asas/chatgpt-2fa-rebind-manager?style=flat&logo=github)](https://github.com/1111asas/chatgpt-2fa-rebind-manager/issues)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D6)](#运行要求)

[本版新增与修复](#本版新增与修复) · [双引擎对比](#双引擎对比纯协议-vs-无痕-chrome) · [功能介绍](#功能介绍) · [运行要求](#运行要求) · [安装](#安装) · [使用](#使用) · [工作原理](#工作原理) · [数据目录](#数据目录) · [文件结构](#文件结构) · [致谢与开源协议](#致谢与开源协议)

![单账号改 2FA](docs/screenshots/overview.png)

<sub>截图来自上游项目，账号、密钥和会员信息均为占位演示数据。</sub>

## 本版新增与修复

### v1.6.0（登录邮箱验证码自动接码 + 自动检测更新弹窗）

- **登录触发邮箱验证码自动兜底接码（Chrome + 纯协议双引擎）**：
  - 新增本地隔离文件 `data/mail-creds.json`（已被 `.gitignore`，**绝不下发前端**），单账号/批量换绑成功后自动保存新邮箱收件凭证；
  - 账号仓库右上角新增 **「导入邮箱凭证」** 批量匹配回填弹窗，统计栏新增 **「已存收件」**，账号行显示 **「邮箱接码」** 徽章，单号「备注/分类」弹窗可单独补填或清除凭证；
  - 登录遇到强制邮箱验证码页（无「使用密码继续」按钮，例如密码 + 2FA 后的二次邮箱验证）且本机有对应凭证时，自动拉取 6 位验证码并填入提交（支持自动重发去重与 `refreshToken` 轮换回写）；有「使用密码继续」或未触发邮箱验证时，完全按原流程运行；
  - 纯协议模式同步接入 `/api/accounts/email-otp/validate` 与重发逻辑，并补齐 `oauth_codex.codex_oauth_login` 别名。
- **启动自动检测 GitHub 更新**：
  - 网页启动时自动检测 `origin/main` 是否有新版本，有更新时弹窗询问用户：**「立即更新并重启」**（仅执行 `git pull --ff-only`，完整保留 `data/` 数据，有本地未提交修改时自动拦截）、**「暂不更新」**（顶栏保留新版本角标）或 **「跳过此版本」**；
  - 「设置」页新增 **「版本与自动更新」** 区域，可随时手动检查更新或开关自动检测；
  - 补充内联 SVG Favicon，消除控制台 `/favicon.ico` 404 报错。

### v1.5.0（导出复用缓存与单号浏览器 + Cockpit JSON + 纯协议 OAuth + 修复 login_with 白屏）

- **三级导出复用（免重复登录）**：导出优先级为 **① 复用本地缓存 Token / 静默续期 `refresh_token`**（0 登录）→ **② 复用已打开的单账号浏览器（`ready` / `rebind_done`）或队列槽位浏览器** → **③ 独立授权**。
- **Cockpit JSON 与纯协议 OAuth 导出**：导出页新增 **格式选择**（`sub2api JSON` / `Cockpit JSON` 扁平 `codex` 格式，含 `id_token`）、**引擎选择**（`无痕 Chrome` / `纯协议 oauth_codex`），并新增 **「停止导出」** 按钮；同时修复单文件拆分参数 `split` 之前传布尔值导致始终合并的问题。
- **根治 `/auth/login_with` 白屏卡死**：`captureCodexOAuth()` 改为直接打开 `auth.openai.com/oauth/authorize` 完成登录授权，绕开首页跳转 `/auth/login_with`；`driveLogin()` 遇到 `/auth/login_with` 白屏时改为回首页重进，不再原地死刷。

### v1.4.1（仓库挑选弹窗 + 一键复制整行 + 批量易用性优化）

- **「从仓库挑选账号」弹窗**：批量换绑邮箱和批量修改 2FA 均支持按 **搜索 / 分类 / 未换绑 / 未改 2FA / 有密钥 / 存活** 筛选勾选导入（支持覆盖或追加）；账号仓库勾选多条后也支持一键「去批量改 2FA / 去批量换绑」。
- **一键复制 `邮箱----密码----2FA`**：仓库每行新增 **「复制」** 按钮，勾选操作栏新增 **「复制选中」**，单账号改 2FA 完成卡片新增 **「复制整行」**。
- **批量添加到仓库弹窗**：仓库右上角「添加账号」改为直接弹窗批量粘贴导入并支持统一指定分类。
- **批量文本框防误看 & 单号防串凭证**：批量换绑与批量改 2FA 输入框取消自动软换行（横向滚动，一行严格一条记录），实时显示行数并提示左右 1:1 不一致；单账号改 2FA 新增与换绑页对称的「从仓库一键填充」下拉框；单账号换绑页切换新邮箱时自动清空残留的旧接码凭证。

### v1.4.0（仓库分类与备注 + 免登录优先一键测活 + Codex 秒级取消 + 界面美化）

- **账号仓库分类与自定义备注**：支持单账号编辑分类与备注（点击 `+ 分类` / 备注行内编辑弹窗，提供已有分类快捷标签），勾选后支持 **批量设分类**；筛选栏新增「全部分类」与「未分类」，搜索支持同时匹配邮箱、曾用邮箱、分类与备注。
- **免登录优先的一键测活**：
  - 改 2FA（Chrome）、换绑邮箱、Codex 回传及 sub2api 导出登录后自动静默缓存 `accessToken` / `session-token`（及 OAuth `refresh_token`）到本机 `data/tokens.json`（仅本机使用，**不下发前端**）；
  - 测活按三级优先级执行：`未过期 accessToken` → `session-token Cookie 静默刷新` → `OAuth refresh_token 静默续期`，**默认绝不主动走密码+2FA重登**，大幅降低登录风控；可按需勾选「无缓存/过期时重登」；
  - 精准区分 `存活`、`已封号 (account_deactivated)`、`凭证过期`、`无缓存`、`密码错`、`2FA错`、`需验证/风控`，存活时顺手刷新会员等级与到期时间。
- **Codex 回传秒级取消**：修复 `handleCancel` 未清理 `S.codexBusy` 以及 `driveLogin`/`runCodexLink` 吞掉关闭异常导致后台死等 5 分钟的问题；点取消 1–2 秒内立刻解锁使用其他功能。
- **界面视觉升级**：新增毛玻璃顶栏、仓库 KPI 状态统计条、彩色存活与缓存徽章、测活实时进度条、分类快捷 Chip 弹窗及更紧凑的仓库表格布局。

### v1.3.0（换绑记录与仓库曾用邮箱追踪 + Codex 登录白屏恢复）

- **换绑邮箱记录全局可见**：将「换绑邮箱记录」面板移出单账号子页，在 **单账号 / 批量换绑** 模式下均实时显示（记录上限提升至 500 条），支持按旧/新邮箱搜索、引擎标签（`纯协议` / `Chrome`）与一键复制记录，并新增 `GET /api/rebind/history` 接口。
- **账号仓库记录曾用邮箱 / 完整换绑链**：`data/accounts.json` 持久化保存每个账号的 `emailHistory`（兼容旧 `previousEmail` 并自动沿 `rebind-history.json` 回溯多跳记录）；仓库列表直接显示「曾用」邮箱、支持按旧邮箱搜索与「已换绑 / 未换绑」筛选，点击详情弹窗可查看完整换绑记录链。
- **Codex 回传诊断与白屏自恢复**：`snapshot()` 补全独立 Codex 登录期间的 `S.ctl.page.url()`（右侧地址栏不再为空）；`driveLogin()` 连续白屏约 25 秒自动刷新（最多 3 次）并打印当前 URL，遇到 Cloudflare 人机验证页时不自动刷新以免打断手动点击。

### v1.2.0（纯协议双引擎 + 界面并列重构）

- **纯协议引擎（`curl_cffi`）全模块接入**
  - **修改 2FA（单账号 / 批量）** 与 **换绑邮箱（单账号 / 批量自动接码）** 均支持在 **「无痕 Chrome」** 与 **「纯协议」** 之间一键切换，无需启动浏览器即可高速执行（纯协议模式要求账号带当前 2FA 密钥；换绑成功后同样支持同会话顺带更换 2FA）；
  - **代理与环境自适应**：`protocolProxy` 支持 `auto`（自动读取 `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` 或 Windows 系统代理，**不写死任何端口**）、`direct`、自定义单代理，以及多行代理池按轮询分配；并发上限支持 **1–20**；
  - 自动探测本地 `.venv`、相邻 `chatgpt-account-console\.venv` 或全局 `python`（亦可在「设置」页手动指定），顶部徽章实时显示 `curl_cffi` 就绪状态。
- **界面并列导航重构**
  - 顶部主导航整合为 7 个对称并列模块：`修改 2FA`、`换绑邮箱`、`账号仓库`、`Codex 回传`、`sub2api 导出`、`运行日志`、`设置`；
  - `修改 2FA` 与 `换绑邮箱` 内部统一采用 `单账号 / 批量队列` + `无痕 Chrome / 纯协议` 对称工具栏。
- **纯协议通用增强**
  - 跨平台通用 IANA 时区解析（Windows 读取注册表 `TimeZoneKeyName` 映射 CLDR，POSIX 读取 `TZ`/`/etc/localtime`，兜底按 UTC 偏移表映射），消除中文 Windows 下时区乱码；
  - 逐跳消费 NextAuth 回调（`allow_redirects=False`）：拿到 `session-token` Cookie 后立即跳过首页 HTML 重定向，直接读取 `/api/auth/session` JSON；
  - 403 / WAF HTML 错误页剥离 `<style>`/`<script>` 提取可读正文，并结合 `cf-mitigated: challenge` 响应头给出明确拦截原因。

### v1.1.0（无痕 Chrome 换绑邮箱 + OAuth 导出修复）

相比上游 `tswawa/chatgpt-2fa-session-manager` v1.0.1，本仓库新增/修复：

- **单账号无痕 Chrome 换绑邮箱**（顶部「换绑邮箱」页签）
  - 复用真实 Chrome 无痕窗口登录（遇到 Cloudflare 可在右侧画面直接手动点击通过），在已登录页面内依次调用 `change_email/eligibility` → `begin` → `verify`；
  - 同时支持 **手动填码** 和 **自动接码**：直接将 `新邮箱----密码----clientId----refreshToken`（4 段）或 `新邮箱----clientId----refreshToken`（3 段）粘贴进新邮箱框，自动拆分并轮询 `mail.leadbee.cn`（`/api/imap` 失败回退 `/api/graph`）；
  - 可选勾选 **「换绑成功后紧接着更换 2FA 并退出其他会话」**（复用同一浏览器会话）；自动取码超时或校验失败时保留浏览器，可点「自动拉取验证码」或手动填码重试；
  - 换绑成功后自动迁移 `data/accounts.json`、`data/2fa-<新邮箱>.txt`、`data/exports.json` 并写入 `data/rebind-history.json`（不存明文密码）。
- **批量换绑邮箱队列（自动接码）**
  - 「换绑邮箱」页签内切换 **「批量换绑队列（自动接码）」**（原「批量队列」标题栏右侧亦提供快捷跳转）；
  - 支持从仓库一键导入旧账号，与右侧新邮箱接码池按行 **1:1 严格配对**（数量不一致或格式错误会直接拦截，防止错位）；
  - 支持 **1–5 路无痕 Chrome 并发**，可选顺带更换 2FA（即使后续改 2FA 失败，已换绑的新邮箱仍会保留）；
  - 右侧浏览器画面下拉框支持切换任意 `换绑 rb1..rb5` 槽位实时查看或手动过验证；
  - 支持一键复制成功新账号（`新邮箱----密码----2FA`）和失败旧账号；密码与接码 Token 仅存内存，`/api/state` 不回传敏感字段。
- **修复 Codex OAuth 导出失败与启动脚本问题**
  - `lib/oauth.js`：换取 token 优先在当前已打开的 Chrome 页面内同源请求 `https://auth.openai.com/oauth/token`，自动复用系统代理 / PAC / TUN（**不写死任何代理端口**），瞬时网络错误自动重试 3 次，HTTP 4xx 不重试；
  - `server.js`：补齐 `sleep` 引入，修复导出重试时报错 `sleep is not defined`；
  - `start.bat`：改为纯 ASCII + CRLF 换行（避免 `cmd.exe` 在 `chcp 65001` 下解析中文行截断报错），并启用 `node --use-env-proxy server.js` 让 Node 兜底请求自动跟随环境变量代理。

## 双引擎对比：纯协议 vs 无痕 Chrome

「修改 2FA」和「换绑邮箱」（单账号 / 批量均支持）都提供 **纯协议（`curl_cffi`）** 与 **无痕 Chrome** 两种执行引擎，各自优势不同，可随时一键切换，账号仓库数据互通：

| 对比项 | 纯协议（`curl_cffi`） | 无痕 Chrome |
| --- | --- | --- |
| **执行速度与资源** | 不启动浏览器，单号通常几秒完成，内存占用极低 | 需拉起真实 Chrome 实例，单号约十余秒到几十秒，内存占用较高 |
| **并发能力** | 支持 **1–20** 并发（配合代理池轮询效果最佳） | 建议 **1–5** 并发 |
| **节点 / IP 干净度要求** | 较高；若代理 IP 被风控，触发 Cloudflare 人机验证或 403 拦截时无法手动点击通过 | 容忍度更高；遇到 Cloudflare 验证或异常页面可直接在右侧内嵌画面手动点击通过 |
| **2FA 取码来源** | 必须填写当前 2FA 密钥（Base32 / `otpauth://`） | 除直接用密钥外，还支持从已配置的第三方「2FA 网站」取码 |
| **后续会话复用** | 执行完即结束并写入仓库，不保留浏览器 | 改完 2FA 后可按倒计时保留浏览器，直接复用会话做 Codex 回传或 sub2api 导出 |

**推荐用法（怎么选）：**

- **节点干净 / 有代理池 / 追求高并发与速度** → 优先用 **纯协议**；
- **节点不够干净、频繁遇到 Cloudflare 或 403、需要从 2FA 网站取码，或改完后紧接着要复用浏览器做 Codex 回传 / sub2api 导出** → 切到 **无痕 Chrome**。

## 功能介绍

### 单账号改 2FA

填好邮箱、密码、当前 2FA 密钥（Base32 或 `otpauth://` 链接），点「开始修改 2FA」。程序打开系统 Chrome 的无痕上下文，用旧 TOTP 登录，然后生成并激活一个新的 TOTP 验证器，接着退出其他会话。

走完后页面会显示新的 2FA 密钥和 otpauth 链接，同时写进 `data/accounts.json` 和 `data/2fa-<邮箱>.txt`。浏览器会保留 30 分钟（可在设置里改），这期间可以接着做回传或导出。

也可以把 `邮箱----密码----密钥` 整行粘到「快捷粘贴」里自动填表；4 个以上连字符、Tab 或 `|` 都能分隔。

### 批量队列

每行一个账号，批量添加后点「开始执行」。默认同时处理 5 个账号（槽位 1–10 可改）：

| 选项 | 说明 |
| --- | --- |
| 批量队列并发槽位 | 同时改 2FA 的账号数，默认 5 |
| 浏览器保留倒计时 | 改完 2FA 后浏览器保留多久，默认 30 分钟 |
| 停止补位 | 不再抽新号，已经开始的继续做完 |
| 取消并关闭浏览器 | 关掉当前所有槽位的浏览器 |

每个账号改完后，浏览器保留并进入「待回传」状态。倒计时内可以直接在「Codex 回传」或「sub2api 导出」里复用这个已登录的浏览器；倒计时到点或者回传/导出完成后，浏览器关闭，槽位自动抽下一个账号。

改 2FA 失败时浏览器保留、槽位继续占用，可以手动接手，也可以点「取消并关闭浏览器」。队列存在 `data/queue.json`，刷新页面还在。

![批量队列](docs/screenshots/queue.png)

### 账号仓库

仓库里是改过 2FA 的账号：邮箱、会员等级与到期时间、密码、2FA 密钥、修改记录、导出状态。支持搜索、筛选、勾选批量导出或删除。

- 密码默认遮住，点「显示」查看，30 秒后自动隐藏
- 「填入表单」把这一行填回单账号页面
- 「导出」把账号带到 sub2api 导出页
- 会员信息在每次登录后自动更新（`/backend-api/subscriptions`），不一定要做导出

![账号仓库](docs/screenshots/vault.png)

### Codex 回传

在「Codex 回传」选好账号，粘贴 Codex 客户端给出的登录链接，程序会打开授权页、点授权，拿到 `http://localhost:1455/auth/callback?...` 回调地址显示在页面上。把它复制回 Codex 客户端就行。

如果账号正好在「待回传」的槽位里，直接用那个已登录的浏览器，做完后关闭槽位、补下一个号。

### sub2api 导出

勾选仓库里的账号，选择导出方式和文件拆分，后台并发执行（上限默认 5，可改）：

- **Codex OAuth**：带 `refresh_token`，sub2api 可以自动续期
- **Web session**：只拿到 ChatGPT Web 的 accessToken，没有 refresh_token，大约 10 天后过期
- 文件可以「合并为一个 JSON」，也可以「每个账号单独一个 JSON」

导出文件在「本机导出文件」里，可以搜索、下载、删除，位置是 `data/exports/`。导出走的是 OAuth 授权，不改 2FA，也不退出会话。

![sub2api 导出](docs/screenshots/export.png)

### 内嵌浏览器画面

右侧的「浏览器画面」就是自动化 Chrome 正在显示的页面。Chrome 有头运行，但窗口移到屏幕外并从任务栏隐藏。

- 默认 100% 原始比例，容器可滚动；缩放可选 50%–150% 或「适合宽度」
- 顶栏带后退、前进、刷新和当前地址
- 点击画面就是把点击发给网页；放大后滚轮、文字和按键也会转发过去
- 想看到真实的 Chrome 窗口，启动前设置环境变量 `CHROME_SHOW_WINDOW=1`

设置页：

![设置](docs/screenshots/settings.png)

## 运行要求

- 基础（无痕 Chrome 模式）：Windows 10/11 · Node.js 18+ · 本机已安装 Google Chrome。网络需要能访问 `chatgpt.com` 和 `auth.openai.com`。
- 可选（纯协议模式）：Python 3.10+ · 安装 `pip install -r requirements.txt`（`curl_cffi>=0.15.0`）。若仅使用无痕 Chrome 模式，无需安装 Python。

## 安装

> [!WARNING]
> **使用 v1.0.0 的用户请升级到 v1.0.1 或更新版本。** 旧版可能让其他软件在最小化时从任务栏消失，或在屏幕底部留下小色条。先关闭旧版服务，再更新项目文件。保留原来的 `data/` 目录。如果图标仍未恢复，请先保存工作，再注销并重新登录 Windows。

从 [本仓库](https://github.com/1111asas/chatgpt-2fa-rebind-manager) clone 或下载 zip 解压，然后双击 `start.bat`。第一次运行会自动执行 `npm install`，接着打开 <http://127.0.0.1:8787>。

也可以手动运行：

```sh
git clone https://github.com/1111asas/chatgpt-2fa-rebind-manager.git
cd chatgpt-2fa-rebind-manager
npm install
node --use-env-proxy server.js
```

服务只监听 `127.0.0.1:8787`。`data/` 目录在第一次保存数据时自动创建。

## 使用

1. 在「单账号」填写一个账号，或者去「账号仓库」/「批量队列」添加更多账号
2. 点「开始修改 2FA」。右侧浏览器画面会显示登录、改 2FA、退出会话的过程
3. 完成后在仓库里能看到新密钥和会员信息；「Codex 回传」「sub2api 导出」用同一个仓库

几个限制：

- 登录遇到邮箱验证码页时无法自动完成（需要先在浏览器里登录过、账号已经设了密码）
- Codex 授权如果要求先绑定手机号（停在 `auth.openai.com/add-phone`），这个账号导不出来
- 退出其他会话是逐个点「退出登录」，当前会话保留；退出在其他设备上的生效时间由 OpenAI 决定，官方说法是最多 30 分钟

## 工作原理

- 改 2FA 用接口：登录成功后，同一页面里的 accessToken 依次调用 `mfa_info` → `mfa/enroll` → `mfa/user/activate_enrollment`。`mfa/enroll` 返回新密钥和 session_id，用新密钥生成验证码激活；新验证器生效后旧的自动被替换，所以不需要先移除旧验证器
- 退出会话走设置页的「活动会话」，逐个点击其他会话的「退出登录」并确认，不点「全部登出」
- 浏览器是 Playwright 驱动的系统 Chrome（`channel: 'chrome'`），每次用内存里的无痕 context，不写 cookie；启动参数去掉了 `--enable-automation`，并隐藏 `navigator.webdriver`
- Windows 会把普通最小化窗口移到屏幕外。自 v1.0.1 起，窗口守护不再根据屏幕坐标隐藏窗口，只允许处理当前服务直接启动且符合指定启动参数的 Chrome 进程。
- `lib/windows-guard.js`：Chrome 在全新 profile 上会拿空密码调用一次 `LogonUser`，Windows 会记一条失败登录，累计 10 次会锁账户。程序在 Playwright 建出临时 profile 后写入 `password_manager.os_password_blank=false`，让 Chrome 跳过这次探测；启动前后还会各读一次 `BadPasswordAttempts` 确认计数没涨
- 2FA 支持直接用密钥，也可以配置「2FA 网站」：程序会打开网站、填密钥，从页面读出 6 位码

## 数据目录

所有数据只在本机 `data/` 下：

```
data/
  accounts.json       账号：邮箱、密码、2FA 密钥、会员信息
  queue.json          批量队列
  settings.json       设置
  exports.json        导出记录
  exports/            sub2api 导出文件
  2fa-<邮箱>.txt       每个账号的 2FA 文本备份
  rebind-history.json 邮箱换绑记录（不保存明文密码）
  pending-enroll.json 激活前临时保存的新密钥，完成后删除
```

`data/` 已写进 `.gitignore`，不会被提交。

## 文件结构

```
start.bat                   一键启动（npm install + node --use-env-proxy server.js）
requirements.txt            纯协议引擎可选 Python 依赖（curl_cffi）
server.js                   本地 HTTP 服务和任务状态（Chrome / 纯协议双引擎接口）
public/index.html           界面（7 个并列模块，2FA / 换绑邮箱对称双引擎切换）
lib/protocol.js             纯协议 worker 调用、Python 自动探测与动态代理/代理池解析
protocol/worker.py          纯协议子进程入口（stdin JSON 传参，2FA / 换绑）
protocol/gpt2fa/            复用的纯协议引擎（MIT License，含通用时区/回调/报错增强）
lib/automation.js           登录、换绑邮箱、改 2FA、退出会话、Codex 回传、OAuth 导出
lib/mail-otp.js             Outlook / Hotmail OAuth2 凭证解析与自动接码轮询
lib/browser.js              无痕 Chrome 启动、窗口隐藏
lib/hide-chrome-window.ps1  隐藏自动化 Chrome 窗口的 PowerShell 守护
lib/windows-guard.js        Windows 登录失败计数防护
lib/totp.js                 TOTP 生成
lib/store.js                账号仓库、邮箱迁移、换绑历史、设置、队列
lib/parse.js                账号行解析
lib/sub2api.js              sub2api 导入 JSON 转换、会员信息提取
lib/oauth.js                Codex OAuth（PKCE）和浏览器同源 token 交换
docs/screenshots/           README 截图
```

## 问题反馈

有 bug 或者建议可以提 [GitHub Issues](https://github.com/1111asas/chatgpt-2fa-rebind-manager/issues)。

## 致谢与开源协议

本项目采用 [MIT License](LICENSE) 开源，保留原项目完整提交历史与版权声明：

- **上游基础项目**：[tswawa/chatgpt-2fa-session-manager](https://github.com/tswawa/chatgpt-2fa-session-manager) — MIT License, Copyright © 2026 tswawa。提供无痕 Chrome 登录、Windows 账户锁定防护、内嵌浏览器画面、TOTP 2FA 轮换、退出其他会话、账号仓库、Codex 回传与 sub2api 导出框架。
- **纯协议引擎**：[maile456/gpt2fa](https://github.com/maile456/gpt2fa) — MIT License, Copyright © 2026 maile456（原始许可文件保留在 [protocol/gpt2fa/LICENSE](protocol/gpt2fa/LICENSE)）。提供 `curl_cffi` 纯协议登录、Sentinel 挑战、2FA 轮换与 `change_email` 换绑核心能力；本仓库在此基础上补充了通用跨平台时区解析、逐跳消费 OAuth 回调与 HTML 错误正文提取。
- **邮箱换绑参考项目**：[sky20161212/chatgpt-account-console](https://github.com/sky20161212/chatgpt-account-console) — MIT License, Copyright © 2026 sky20161212。本项目 `change_email` 接口流程（`eligibility` → `begin` → `verify`）、错误码映射及 Outlook / Hotmail 自动取码逻辑（`mail.leadbee.cn` `imap`/`graph` 轮询）参考自该项目。
- **本项目修改与新增**：MIT License, Copyright © 2026 1111asas。
