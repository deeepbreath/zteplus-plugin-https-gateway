# HTTPS 证书网关（ZTEPlus 插件）

为 ZTEPlus 面板开启 HTTPS 访问：自动向 Let's Encrypt 申请证书（DNS-01 验证，支持 Cloudflare / 阿里云 DNS / 腾讯云 DNSPod）、支持手动导入证书、到期自动续期，并在本地提供 HTTPS 反向代理与 HTTP→HTTPS 跳转。

> **下载**：在 ZTEPlus 面板「插件 → 探索市场」搜索「HTTPS 证书网关」即可一键安装；也可从 [Releases](https://github.com/deeepbreath/zteplus-plugin-https-gateway/releases/latest) 下载已签名的 `https-gateway-arm64.rpkg`，或直接使用仓库中的 [`dist/https-gateway-1.0.0-arm64.rpkg`](dist/https-gateway-1.0.0-arm64.rpkg)。

- 插件 ID：`https-gateway`
- 管理界面端口：`127.0.0.1:9113`（仅回环监听，通过面板「插件」菜单内嵌访问）
- 适用架构：`arm64`（ZTE 路由器）
- 运行时依赖：无（纯 Go 标准库，单个静态二进制，xz 压缩后内嵌在 rpkg 中）
- 发布签名：`rpkg-v1-public 3b9e3db7693c3e22d31ff413feeef96bcf383a17ed61b28ebbe30191f66b78cd`（发布者 `f04aea9a44e90f30ab1f2a1073a7cf95ea3534582d70e81ed6b804baf804f03a`，公钥文件 `https-gateway.pub`）

---

## 功能特性

| 功能 | 说明 |
| --- | --- |
| ACME 自动签发 | Let's Encrypt 生产 / 测试环境，或自定义 ACME 目录（ZeroSSL、自建 step-ca 等） |
| DNS-01 验证 | 无需对外开放 80 / 443；支持单域名与泛域名（`*.example.com`） |
| 三家 DNS 服务商 | Cloudflare API Token、阿里云 DNS（RAM AccessKey）、腾讯云 DNSPod（TC3 签名） |
| 自动续期 | 证书剩余天数 ≤ 续期阈值（默认 30 天）时自动续期；失败 30 分钟后重试 |
| 多域名 | 一张证书最多 20 个域名 / 泛域名 |
| 手动证书导入 | 粘贴 PEM 证书链与私钥即可启用，自动校验匹配性、有效期与密钥强度 |
| HTTPS 反向代理 | 默认 `:443` → `http://127.0.0.1:9099`（ZTEPlus 面板），保留原始 `Host` 以兼容面板同源校验 |
| HTTP 自动跳转 | 可选监听 80 等端口，308 跳转到 HTTPS 对应端口 |
| 访问控制 | 允许访问的 IP / CIDR 白名单、可选 Basic Auth、HSTS、Cookie 自动追加 `Secure` |
| 状态上报 | 向宿主上报摘要（`summary:write`）与关键事件通知（`notify`） |
| 管理界面 | 证书概览、在线申请、DNS 凭据测试、日志查看、配置持久化（密钥仅显示掩码） |

## 工作原理

```
浏览器 ──HTTPS(:443)──▶ https-gateway（TLS 终结 + 反向代理）
                          │  · 校验来源 IP 白名单 / Basic Auth
                          │  · 注入 HSTS、为 Set-Cookie 追加 Secure
                          │  · 保留 Host，附加 X-Forwarded-*，透传 WebSocket / SSE
                          ▼
                    ZTEPlus 面板 http://127.0.0.1:9099
```

- 面板自身的同源校验会比较 `Origin` 与 `Host`。插件在反向代理时**保留浏览器请求的 `Host`**，因此通过 `https://域名[:端口]` 登录、操作面板时不会触发「请求来源不匹配」。
- 面板通过明文 HTTP 访问时下发的会话 Cookie 没有 `Secure` 标志，插件会在 HTTPS 响应中自动追加 `Secure`，浏览器之后只会经 HTTPS 发送该 Cookie。
- 签发证书使用 DNS-01：在 `_acme-challenge.<域名>` 创建临时 TXT 记录 → 通过多个公共 DNS 确认生效 → 通知 CA 验证 → 验证通过后立即清理 TXT 记录。
- 证书与 ACME 账户密钥保存在 `RPKG_DATA_DIR`（通常为宿主数据卷下本插件目录），文件权限 `0600`，重启插件后自动恢复。

## 安装

### 方式一：社区插件市场一键安装（推荐）

本仓库已按 ZTEPlus 社区市场规范发布（Topics：`zteplus-plugin`、`zteplus-cat-security`；正式 Release 附带签名包、公钥 `https-gateway.pub` 与 `SHA256SUMS.txt`）。

在 ZTEPlus 面板进入「插件 → 探索市场」，搜索「HTTPS 证书网关」或 `https-gateway`，点击安装并启用即可；已签名包支持市场内自动更新。

### 方式二：手动安装 rpkg

将 `dist/https-gateway-1.0.0-arm64.rpkg`（或 Release 中下载的 `https-gateway-arm64.rpkg`）上传到 ZTEPlus 面板的插件管理页面安装并启用即可。

启用后在面板左侧「插件」菜单中出现「HTTPS 证书」入口。

### 方式三：自行构建

需要 Go 1.23+、Python 3（用于 xz 压缩）以及 `rpkg` 打包工具（来自 zteplus 仓库 `src/zteplus/cmd/rpkg`）：

```bash
# 在插件源码目录执行
ZTEPLUS_ROOT=/path/to/zteplus ./pack.sh
# 产物：dist/https-gateway-<version>-arm64.rpkg

# 签名发布（可选）：私钥不要提交到仓库
RPKG_KEY=/path/to/https-gateway.key RPKG_PUB=/path/to/https-gateway.pub ./pack.sh
```

`pack.sh` 会交叉编译 `linux/arm64` 静态二进制、xz 压缩、调用 `rpkg pack` 生成 rpkg，并用 `rpkg verify` 校验归档完整性。

## 使用步骤

### 1. 准备域名

1. 域名已通过 ZTEPlus 的 DDNS 插件解析到路由器（例如 `router.example.com`）。
2. 在 DNS 服务商处为域名准备好 API 凭据（见下表）。

| 服务商 | 需要填写 | 权限建议 |
| --- | --- | --- |
| Cloudflare | API Token（可选根域名、Zone ID） | 目标 Zone 的 `Zone · DNS · Edit`；在「我的个人资料 → API 令牌」创建 |
| 阿里云 DNS | AccessKey ID / AccessKey Secret（可选根域名） | 仅授予 `AliyunDNSFullAccess` 的 RAM 子账号 |
| 腾讯云 DNSPod | SecretId / SecretKey（可选根域名） | 仅授予 `QcloudDNSPodFullAccess` 的 CAM 子账号 |

> 根域名（如 `example.com`）留空时插件会按公共后缀自动推断（内置常见 `com.cn`、`co.uk` 等多级后缀）；如果域名使用了特殊后缀或托管在子域 Zone 下，建议手动填写根域名。

### 2. 配置并申请证书

1. 打开面板 → 插件 → **HTTPS 证书**。
2. 切换到「申请与续期」：
   - 证书来源选择 **ACME 自动申请**；
   - 填写域名（每行一个，第一个作为主域名；支持 `*.example.com`）；
   - 选择 ACME 环境（首次调试建议先用「测试环境」，确认流程无误后再切回生产环境）；
   - 填写联系邮箱（可选，用于证书到期提醒，建议使用真实可收信邮箱）；
   - 选择 DNS 服务商并填写凭据；
   - 可先点击 **保存并测试 DNS 凭据**，插件会创建并立即清理一条测试 TXT 记录来验证凭据权限。
3. 点击 **保存申请配置**。若开启了「自动续期」且尚无证书，保存后会自动开始申请；也可以随时点击 **立即申请 / 续期证书**。
4. 申请过程通常需要 10–60 秒（取决于 DNS 生效速度），页面会自动刷新进度并显示日志。
5. 签发成功后，「证书」页显示证书详情，HTTPS 反向代理自动在配置的端口上启动。

### 3. 访问面板

- 直接访问 `https://router.example.com`（HTTPS 端口为 443 时）或 `https://router.example.com:8443`（自定义端口）。
- 原来的 `http://192.168.x.1:9099` 仍可继续使用；如启用了「HTTP 自动跳转」，访问跳转端口会被重定向到 HTTPS。

#### 端口说明

- **HTTPS 端口**默认 `443`。如果路由器的原厂管理页面已占用 443，保存时会提示「端口已被占用」，此时改用 `8443` 等高位端口即可，插件会把监听错误直接显示在页面上。
- **HTTP 自动跳转端口**默认关闭（`0`），常用值为 `80`；也可填 `8080` 等非特权端口。
- 若需要从公网访问：在路由器上做端口映射（外网 `443` → 路由器 `8443`，或直接 `443` → `443`）。注意 ZTEPlus 的原厂端口转发/安全工具会阻止转发 `80 / 443 / 9099` 等管理端口，若被拦截请改用高位端口映射，或仅在局域网内通过 DDNS 域名 + HTTPS 访问。
- 插件禁止将 HTTPS / 跳转端口设为面板端口 `9099` 或本插件管理端口。

### 4. 自动续期

- Let's Encrypt 证书有效期 90 天；当剩余天数 ≤ 「提前续期天数」（默认 30，可设 7–60）时，调度器会自动发起续期。
- 若域名列表发生变化导致当前证书未覆盖某些域名，也会自动重新签发。
- 自动申请失败后至少间隔 30 分钟才会再次尝试，避免触发 CA 的频率限制；手动点击「立即申请」不受此限制。
- 续期成功后新证书立即生效，无需重启插件或面板。

### 5. 手动导入证书

适用于已有商业证书或自签证书：

1. 在「证书」页粘贴完整证书链（PEM）和私钥（PEM），点击 **导入并启用**。
2. 插件会校验：证书与私钥是否匹配、证书是否已过期 / 尚未生效、RSA 是否 ≥ 2048 位 / ECDSA 是否 ≥ 256 位。
3. 导入成功后证书来源自动切换为「手动证书」，不再自动续期。

### 6. 清除证书

在「证书」页点击 **清除当前证书**（需 5 秒内二次确认）。清除后证书文件被删除，HTTPS 反向代理立即停止；此时请使用 `http://局域网IP:9099` 访问面板重新配置。

## 安全建议

- **仅通过 HTTPS 域名访问面板**：HSTS 与 Cookie Secure 默认开启，可避免会话 Cookie 经明文泄漏。
- **不要将 9099 端口直接暴露到公网**；需要公网访问时优先使用 HTTPS 端口 + 强口令面板账号，并可叠加 **Basic Auth** 与 **允许访问的网段**。
- Basic Auth 密码至少 8 位；用户名留空即关闭该功能，已保存的密码会同时清除。
- 插件只会把密钥以掩码形式返回给前端；日志与错误信息会自动脱敏（Bearer Token、API 密钥、Basic Auth 密码）。
- 建议为 DNS 服务商创建**最小权限**的 API 凭据，而不是使用主账号密钥。
- 测试环境（staging）签发的证书不受浏览器信任，仅用于调试；正式使用请切换为生产环境后重新申请。

## 管理 API

所有接口仅监听 `127.0.0.1:9113`，由面板在登录态下通过 `/api/v1/rpkg-ui/https-gateway/` 反向代理暴露。

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/status` | 健康检查 + 完整状态（配置掩码视图、证书信息、监听状态、最近错误、ACME 缺失项） |
| `GET /api/config` | 当前配置（密钥掩码） |
| `PUT /api/config` | 保存配置并立即生效；密钥字段留空表示保持不变，传 `__clear__` 表示清除 |
| `POST /api/cert/issue` | 异步开始申请 / 续期，返回 `202`；配置不完整时返回 `400` 与原因 |
| `POST /api/cert/import` | 导入手动证书，body：`{"cert_pem":"...","key_pem":"..."}` |
| `DELETE /api/cert` | 清除证书并停止 HTTPS 监听 |
| `POST /api/dns/test` | 创建并清理一条测试 TXT 记录以验证 DNS 凭据 |
| `GET /api/logs` | 最近 80 条运行日志（最新在前） |

插件动作「立即申请/续期证书」（`scripts/renew.sh`）等价于调用 `POST /api/cert/issue`，可在面板的插件动作入口或自动化中触发。

## 数据文件

位于 `RPKG_DATA_DIR`：

```
state.json            # 配置（含密钥，0600）
certs/fullchain.pem   # 当前证书链
certs/privkey.pem     # 当前私钥（0600）
certs/meta.json       # 证书来源、签发目录、更新时间
acme/account.key      # ACME 账户私钥（ECDSA P-256，0600）
acme/accounts.json    # ACME 目录 → 账户 URL 映射
```

## 故障排查

| 现象 | 可能原因与处理 |
| --- | --- |
| `HTTPS 端口 443 监听失败：端口已被占用` | 443 被原厂管理页面或其他程序占用，改用 8443 等端口后保存 |
| `DNS 验证失败` / `域名验证未通过` | 凭据权限不足、根域名填写错误、域名不在该服务商托管；先在「申请与续期」点「保存并测试 DNS 凭据」 |
| `等待 DNS 记录 … 生效超时` | 本地网络无法访问公共 DNS（223.5.5.5 / 119.29.29.29 / 8.8.8.8 / 1.1.1.1），或 DNS 服务商 TTL 过长；稍后重试 |
| `CA 频率限制` | Let's Encrypt 对同一域名每周 50 张、失败验证每小时 5 次；先用测试环境调试，正式环境间隔重试 |
| `域名的 CAA 记录禁止该 CA 签发` | 检查域名 CAA 记录，允许 `letsencrypt.org` 或移除限制 |
| 浏览器提示证书不受信任 | 当前为测试环境证书，或手动导入了自签证书；切换生产环境重新申请或导入受信任证书 |
| 访问 HTTPS 返回 `502` | 上游面板未运行或地址不对；确认 `http://127.0.0.1:9099` 可访问 |
| 访问 HTTPS 返回 `403` | 来源 IP 不在「允许访问的网段」内 |
| 面板提示「请求来源不匹配」 | 请确认是通过插件的 HTTPS 端口访问，而不是其他反向代理改写了 `Host` |

## 开发与测试

```bash
go test ./...          # 单元测试 + 集成测试（含模拟 ACME 服务器、HTTPS 代理、访问控制）
go vet ./...
```

测试覆盖：ACME 完整订单流程（JWS 签名校验、badNonce 重试、泛域名授权、DNS 记录清理、验证失败与生效超时）、配置校验与密钥合并、手动证书导入校验、HTTPS 反向代理（Host 保留、Origin 透传、HSTS、Cookie Secure、Basic Auth、CIDR 白名单）、HTTP 跳转与 Host 注入防护、管理 API 密钥脱敏、证书持久化与清除。

## 许可与致谢

MIT License。出站网络拨号回退（冷启动本地 DNS 兜底、内置 CA 回退）与 DNS 服务商签名辅助逻辑参考了 ZTEPlus 官方 `ddns` 插件（MIT）的实现思路。
