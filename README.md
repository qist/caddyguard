# CaddyGuard

Caddy v2 WAF (Web Application Firewall) 插件 — 用 Go 原生编写，为 Caddy 提供 enterprise 级 Web 安全防护。

## 特性

- **全局自动生效**：全局配置一次 `rule_dir`，所有站点自动启用 WAF，无需每个站点单独写 `caddyguard` 指令（通过 `caddyguardfile` 适配器实现）
- **13 项检测链**：白名单 IP/URL/UA、黑名单 IP、CC 攻击防护、URL 路径/参数检测（含 256+ 参数截断兜底）、User-Agent/请求头/Cookie/Referer 检测、POST body 检测（含大 body 超限拦截 + 实体拆分兜底）、文件上传扩展名检测
- **三层组合规则**：`combo.jsonl` 支持 L1 检测器组合、内联请求条件、BLOCK/LOG/ALERT/SCORE/CHALLENGE 动作，2 秒节流热加载；与 nginxguard `engine.lua` 语义对齐
- **IPv4/IPv6 双栈**：IP 黑白名单同时支持 IPv4 和 IPv6，支持 CIDR 表示法（`192.168.1.0/24`、`2001:db8::/32`）、glob 通配符（`192.168.*.*`、`2001:db8::*`）和精确匹配
- **高性能**：正则预编译（含 `(?i)` 大小写不敏感版本）+ POST body 关键词自动提取预过滤 + 64 分片 CC 存储 + Config 预合并缓存，WAF 全规则开启仅 ~1.7% 性能开销
- **热加载**：规则和配置文件修改后 2 秒内自动生效，无需重启 Caddy
- **域名级配置**：支持全局配置 + 按域名覆盖（精确匹配 + 通配符）+ 域名级独立规则目录 + 域名级扫描阈值覆盖
- **路径级配置**：支持基于 Caddy 原生 `path` matcher 的 WAF 开关，可对特定 URL 路径关闭 WAF（如 webhook、上传接口等）
- **Body 扫描控制**：`post_body_scan_limit` 超限直接拦截防部分扫描误放行；`multipart_streaming_check` 开关控制 multipart body 是否走流式扫描；`upload_filename_scan_limit` 控制文件名扫描范围
- **bodyless 方法控制**：`bodyless` 配置项控制 GET/HEAD/OPTIONS 是否跳过 body 检测，支持域名级覆盖（如对特定域名强制全方法扫描）
- **同步日志**：与 Lua 版一致，攻击日志同步落盘，不丢失。`sync.Mutex` 保护并发写入。日志字段自动截断到 4096 字节，防止单条日志过大
- **cc_rate 配置校验**：无效的 `cc_rate` 配置自动记录错误日志，避免 CC 防护静默失效
- **零 reflect/unsafe**：使用 Caddy 标准中间件链，不依赖私有字段反射
- **ReDoS 安全**：基于 Go RE2 正则引擎，无回溯爆炸风险

## 编译

### 前置要求

- Go 1.23+（go.mod 最低依赖 go 1.25.1，建议使用 Go 1.23+）
- [xcaddy](https://github.com/caddyserver/xcaddy) 构建工具
- Caddy v2.10.1+（go.mod 最低依赖 v2.10.1，兼容 v2.10.1 ~ v2.11.4）

```bash
# 安装 xcaddy
go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest

# 方式 1：直接从 GitHub 仓库编译（推荐）
xcaddy build --with github.com/qist/caddyguard --output ./caddy

# 方式 2：本地开发编译
cd /opt/caddyguard
xcaddy build --with github.com/qist/caddyguard=. --output ./caddy

# 验证
./caddy version
./caddy list-modules | grep caddyguard
# 输出:
#   caddy.adapters.caddyguardfile   # 适配器（全局自动注入）
#   caddyguard                       # App 模块（全局配置存储）
#   http.handlers.caddyguard         # WAF handler
```

### 交叉编译

```bash
# Linux AMD64
CGO_ENABLED=0 xcaddy build --with github.com/qist/caddyguard --output ./caddy-linux-amd64
```

## 配置

CaddyGuard 提供三种配置方式：

### 方式 1：全局配置 + `caddyguardfile` 适配器（推荐）

全局配置一次 `rule_dir`，所有站点自动启用 WAF，**站点块不需要写 `caddyguard`**。
`caddyguardfile` 适配器在解析 Caddyfile 后自动向每个 HTTP server 注入 Guard handler。

```caddyfile
{
    auto_https off

    # 全局 WAF 配置 — 只写一次
    caddyguard {
        rule_dir /etc/caddyguard/rule-config
    }
}

# 站点不需要写 caddyguard，自动生效
example.com {
    reverse_proxy 127.0.0.1:8080
}

another.com {
    reverse_proxy 127.0.0.1:9090
}
```

启动时使用 `--adapter caddyguardfile`：

```bash
caddy run --config /etc/caddy/Caddyfile --adapter caddyguardfile
```

### 方式 2：站点级配置 + 标准 `caddyfile` 适配器

每个站点单独写 `caddyguard` 指令，适合需要精细控制的场景。

```caddyfile
{
    auto_https off
}

example.com {
    caddyguard {
        rule_dir /etc/caddyguard/rule-config
    }
    reverse_proxy 127.0.0.1:8080
}
```

启动时使用标准 `caddyfile` 适配器（默认）：

```bash
caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
```

### 方式 3：JSON 配置（适合自动化部署 / Docker / K8s）

直接使用 Caddy 原生 JSON 配置，无需 adapter。WAF handler 需手动写在每个 route 的 `handle` 列表最前面。

```json
{
    "apps": {
        "caddyguard": {
            "rule_dir": "/etc/caddyguard/rule-config"
        },
        "http": {
            "servers": {
                "srv0": {
                    "automatic_https": { "disable": true },
                    "listen": [":80"],
                    "routes": [
                        {
                            "handle": [
                                {
                                    "handler": "caddyguard"
                                },
                                {
                                    "handler": "reverse_proxy",
                                    "upstreams": [{ "dial": "127.0.0.1:8080" }]
                                }
                            ]
                        }
                    ]
                }
            }
        }
    }
}
```

启动时**不需要** `--adapter` 参数（默认即为 JSON）：

```bash
caddy run --config /etc/caddy/caddy.json
```

**关键点**：
- `apps.caddyguard.rule_dir` 指定规则目录，与 Caddyfile 方式等效
- 每个 route 的 `handle` 列表中，`{"handler": "caddyguard"}` 必须写在其他 handler（如 `reverse_proxy`）**前面**，确保 WAF 检测在反代之前执行
- 路径级 WAF 开关：在特定 route 的 `handle` 中写 `{"handler": "caddyguard", "waf_enable": "off"}` 即可跳过该路径的 WAF
- WAF 检测开关（`url_check`、`post_check` 等）仍由 `rule_dir/config.json` 控制，与 Caddyfile 方式完全一致

### 三种方式对比

| | 方式 1：caddyguardfile | 方式 2：caddyfile | 方式 3：JSON |
|---|---|---|---|
| 全局配置 | ✅ 一次配置，所有站点自动生效 | ❌ 每个站点需单独写 | ❌ 每个 route 需手动写 |
| 站点块 | 只写业务指令 | 需写 `caddyguard` 指令 | 需写 `caddyguard` handler |
| 启动参数 | `--adapter caddyguardfile` | `--adapter caddyfile`（默认） | 不需要 adapter |
| 站点级覆盖 | 支持（站点写 `caddyguard { rule_dir ... }`） | 支持 | 支持（route 级 `waf_enable`） |
| 路径级开关 | ✅ Caddy 原生 path matcher | ✅ Caddy 原生 path matcher | ✅ route 级 `waf_enable: off` |
| 自动注入 | ✅ adapter 自动注入 handler | ❌ 需手动写 `caddyguard` 指令 | ❌ 需手动写 handler |
| 推荐场景 | 多站点统一 WAF | 单站点或精细控制 | 自动化部署 / Docker / K8s |

### 规则目录结构

```
/etc/caddyguard/rule-config/
├── config.json              # 全局 WAF 配置
├── domain.json              # 域名级配置覆盖
├── combo.jsonl              # 三层组合规则（JSONL，一行一条，10s 热加载）
├── url.rule                 # URL 路径黑名单
├── args.rule                # URL 参数黑名单（SQL注入/XSS/SSTI/RCE等）
├── post.rule                # POST body 黑名单
├── cookie.rule              # Cookie 黑名单
├── useragent.rule           # 恶意 User-Agent 黑名单（扫描器/爬虫）
├── header.rule              # 请求头黑名单（绕过类头/SSRF 元数据头/Log4Shell）
├── referer.rule             # 恶意 Referer 黑名单（支付接口保护）
├── whiteip.rule             # IP 白名单
├── whiteua.rule             # User-Agent 白名单（搜索引擎蜘蛛）
├── whiteurl.rule            # URL 白名单
├── blackip.rule             # IP 黑名单
├── cdnip.rule              # CDN/可信代理 IP 列表（控制 XFF 信任，支持 CIDR）
├── fileext.rule             # 文件上传扩展名黑名单
└── domains/                 # 域名级独立规则目录
    └── www.example.com/     # 该域名专用规则（12 个 .rule 文件，未提供的文件回退全局）
        ├── url.rule
        ├── args.rule
        ├── post.rule
        ├── cookie.rule
        ├── useragent.rule
        ├── header.rule
        ├── whiteua.rule
        ├── referer.rule
        ├── fileext.rule
        ├── whiteip.rule
        ├── whiteurl.rule
        └── blackip.rule
```

### config.json 参数说明

| 参数 | 类型 | 默认值 | 说明 |
|------|------|--------|------|
| `waf_enable` | string | `"on"` | WAF 总开关，`"off"` 完全关闭 |
| `trust_proxy_headers` | string | `"on"` | 是否信任代理转发的 IP 头（X-Forwarded-For 等）。`"on"`=CaddyGuard 在 CDN/反代后，根据 `cdnip.rule` 判断是否信任转发头：`remote_addr` 在 `cdnip.rule` 中才信任 XFF，不在则用 `remote_addr` 防伪造；`cdnip.rule` 不存在或为空则信任所有 XFF（原始方案，存在伪造风险）。`"off"`=CaddyGuard 直接暴露公网，只用 `remote_addr` 防伪造 |
| `log_dir` | string | `/var/log/caddyguard` | WAF 日志目录 |
| `url_check` | string | `"on"` | URL 路径检测开关 |
| `url_args_check` | string | `"on"` | URL 参数检测开关 |
| `post_check` | string | `"on"` | POST body 检测开关 |
| `user_agent_check` | string | `"on"` | User-Agent 检测开关 |
| `header_check` | string | `"on"` | 请求头检测开关（`header.rule`：绕过类头 / SSRF 元数据头 / Log4Shell） |
| `cookie_check` | string | `"on"` | Cookie 检测开关 |
| `cc_check` | string | `"on"` | CC 攻击防护开关 |
| `cc_rate` | string | `"60/60"` | CC 速率限制，格式 `请求数/时间窗口秒` |
| `cc_mode` | string | `"ip"` | CC 计数粒度：`ip`（默认，整 IP 跨 URI/域名共享额度）/ `ip_uri`（按 IP+URI，仅防单路径刷）/ `ip_host`（按域名+IP，各域名独立额度，自动拉黑也只作用于该域名），详见下方「CC 封禁隔离设计说明」 |
| `cc_block_ttl` | int | `600` | CC 触发后封禁时长（秒）。设为 `0` 时该域名不自动拉黑，也**不检查任何 CC 封禁**（逃生门，见下方设计说明） |
| `white_ip_check` | string | `"on"` | IP 白名单检测开关 |
| `white_ua_check` | string | `"on"` | UA 白名单检测开关 |
| `white_url_check` | string | `"on"` | URL 白名单检测开关。命中后**不再全局放行**，仅跳过指定检测项（默认跳过 URL 路径检测） |
| `black_ip_check` | string | `"on"` | IP 黑名单检测开关 |
| `referer_check` | string | `"off"` | Referer 检测开关 |
| `file_upload_check` | string | `"on"` | 文件上传扩展名检测开关 |
| `bodyless` | string | `"on"` | bodyless 方法跳过开关。`"on"`（默认）= GET/HEAD/OPTIONS 跳过 body/post/file_upload 检测（更低延迟）；`"off"` = 所有方法都扫描 body（更严格，延迟更高） |
| `multipart_streaming_check` | string | `"on"` | multipart body 流式内容扫描开关（`post.rule`）。默认 `on`，关闭时仍保留文件名扩展名检查 |
| `upload_filename_scan_limit` | int | `0` | multipart 文件名扫描上限（字节）。`0`=扫描整个文件；正整数=只扫描前 N 字节 |
| `post_body_scan_limit` | int | `8388608` | body 扫描上限（字节）：post 超限拒绝与 combo body 读取上限共用此值。超过此值直接拦截，避免部分扫描后误放行 |
| `match_cache` | string | `"on"` | 有界分段匹配缓存开关（热点区 3072 + 暂存区 1024）。`"on"`（默认）= 缓存小输入（≤512B）匹配结果加速重复检测，缓存只优化检测速度、绝不改变检测结果；`"off"` = 每次完整规则检测（A/B 一致性测试用）。**注意**：缓存为进程级共享（key 不含域名），此开关仅由 `config.json` 全局配置生效，不支持 `domain.json` 域名级覆盖 |
| `score_block_threshold` | int | `30` | 组合规则 `SCORE` 累计拦截阈值：默认分 10，同一请求约 3 个独立弱信号聚合才拦；`0`=只记分不拦截；`1`=任意 SCORE 命中即拦（等价开关）；`>1`=同一请求累计达到该分值才拦。支持域名级覆盖 |
| `waf_output` | string | `"html"` | 拦截响应模式：`"html"` 返回拦截页面，`"redirect"` 302 跳转 |
| `waf_redirect_url` | string | - | `waf_output` 为 redirect 时的跳转 URL |

> **完整配置参数参考**：上表中的所有参数均可作为 `config.json`（全局配置）和 `domain.json`（域名级覆盖）的键名。`config.json` 中配置全局默认值，`domain.json` 中按域名只列出需要覆盖的项，未列出的项自动回退到全局配置。`rule_dir` 仅在 `domain.json` 中使用（指定域名专用规则目录），`log_dir` 仅在 `config.json` 中使用（全局日志目录），`match_cache` 仅在 `config.json` 中使用（进程级缓存开关，不支持域名级覆盖）。

### domain.json 域名级覆盖

```json
{
    "www.example.com": {
        "url_check": "off",
        "cc_rate": "100/60",
        "cc_mode": "ip_host",
        "rule_dir": "domains/www.example.com"
    },
    "api.example.com": {
        "waf_enable": "off"
    },
    "limit.example.com": {
        "_comment": "示例：域名级 body/file 扫描阈值覆盖",
        "multipart_streaming_check": "on",
        "post_body_scan_limit": 1048576,
        "upload_filename_scan_limit": 1024
    },
    "strict.example.com": {
        "_comment": "示例：对该域名强制扫描所有方法的 body（包括 GET/HEAD/OPTIONS）",
        "bodyless": "off"
    },
    "*.test.com": {
        "post_check": "off",
        "cookie_check": "off"
    }
}
```

- **精确域名**：`www.example.com` → O(1) map 查找
- **通配符域名**：`*.example.com` → 加载时预解析为列表，按后缀匹配
- **域名级规则目录**：`rule_dir` 指定域名专用规则目录，该域名请求使用独立规则文件覆盖全局规则

#### 与 NginxGuard 的站点级键名完全一致

`domain.json` 是 NginxGuard 与 CaddyGuard 共用的站点配置表，键名以 NginxGuard 为准（即 `config.lua` 的 `config_*` 去掉前缀），同一份文件可直接给两套引擎使用：

- 支持站点级覆盖：`waf_enable`、`trust_proxy_headers`、`rule_dir`、`white_url_check`、`white_ua_check`、`white_ip_check`、`black_ip_check`、`url_check`、`url_args_check`、`user_agent_check`、`header_check`、`cookie_check`、`cc_check`、`cc_rate`、`cc_mode`、`cc_block_ttl`、`post_check`、`referer_check`、`file_upload_check`、`bodyless`、`multipart_streaming_check`、`upload_filename_scan_limit`、`post_body_scan_limit`、`score_block_threshold`、`waf_output`、`waf_redirect_url`
- 数值型键（`cc_block_ttl`、`upload_filename_scan_limit`、`post_body_scan_limit`、`score_block_threshold`）与 NginxGuard 的 `tonumber()` 口径一致，**数字和数字字符串都接受**（如 `"600"`、`"1048576"`）
- `cc_block_ttl: 0` 表示该站点只限速、不自动拉黑
- `log_dir` 与 `match_cache` 在两边都只按全局配置生效，站点级写了也不会改变行为；NginxGuard 独有的 `output_html` 仅全局生效，CaddyGuard 使用内置拦截页

### 多域名共享配置

多个域名（如同一站点的多个域名别名）需要相同配置时，支持 nginx `server_name` 风格的逗号分隔 key：

```json
{
    "www.a.com, www.b.com, www.c.com": {
        "cc_mode": "ip_host",
        "cc_rate": "150/60",
        "rule_dir": "domains/my-site"
    }
}
```

加载时自动展开为独立的域名条目，全部指向同一份配置对象（`rule_dir` 也随之共享，规则文件只需维护一份）。说明：

- 逗号后的空格可选，域名会自动 trim 并转小写
- 若展开后的域名与某个显式单域名 key 重复，**显式单域名 key 优先**
- 显式单域名 key 同样自动转小写（`www.A.com` 与 `www.a.com` 等价）

### path 级别 WAF 开关

推荐使用 Caddy 原生 `path` matcher 明确路径，再在对应的 `route` 中写
`caddyguard waf_enable off`。这样路径只维护一份，由 Caddy route 直接管理。

```caddyfile
sub.example.com {
    @webhook path /api/webhook/*
    route @webhook {
        caddyguard waf_enable off
        reverse_proxy 127.0.0.1:8080
    }
}
```

- **路径由 Caddy 管理**：支持 Caddy 原生 `path` matcher 的路径语义和通配符
- **route 局部生效**：只有命中该 path route 的请求会关闭 WAF
- **站点级开关**：在站点级 `caddyguard` 块中写 `waf_enable off` 可关闭整个站点的 WAF
- **自动注入逻辑**：使用 `caddyguardfile` 适配器时，含有站点或 route 级 `caddyguard` 的 route 不会重复注入全局 handler
- **典型场景**：webhook 回调接口、文件上传接口、健康检查接口等需要关闭 WAF 的路径

### 规则文件格式

所有 `.rule` 文件每行一条正则表达式（Go RE2 语法），`#` 开头为注释，空行忽略：

```
# url.rule — URL 路径黑名单（示例）
\/wp-login\.php
\/phpinfo\.php
\/\.env
\/\.git\/
(phpmyadmin|jmx-console|admin-console)

# args.rule — URL 参数黑名单（示例）
select.+(from|limit)
(?:(union(.*?)select))
sleep\((\s*)(\d*)(\s*)\)
\<(iframe|script|body|img|layer|div|meta|style|base|object|input)

# useragent.rule — 攻击扫描器 / 渗透工具 UA（命中 403）
# 短词必须加边界，避免误杀正常业务 UA（详见文件头维护说明）
(HTTrack|harvest|pangolin|nmap|sqlmap|w3af|fimap|havij|PycURL|netsparker|httperf|ApacheBench|wrk/|hey/|k6/)
(Acunetix|WebVulnScan|Paros|WebInspect|\bBurp\b|BurpSuite|AppScan|Arachni|Skipfish|Wapiti|WhatWeb|Wfuzz|DirBuster|GoBuster|ffuf|dirmap|feroxbuster|Naabu|Nuclei|subfinder|masscan|ZGrab|Shodan|Censys|wpscan|nikto|dirb|pwntools)
((?:^|[^-\w])httpx/|httpx-cli\b)         # 不匹配 python-httpx/、httpx-client
(?:^|[^-\w])amass(?:$|[^-\w])            # 不匹配 amass-client（'-' 是非单词字符，\b 无法排除）
(OWASP ZAP|ZAP/)                         # 不匹配 OWASP-Dependency-Check
(xray/|afrog|fscan|TscanPlus|Yakit|W13Scan|vulmap|PocSuite|BBOT|katana/|\bGoby\b)
# 正常搜索引擎/归档爬虫（Amazonbot/Applebot-Extended/ia_archiver）与调试工具
# （Postman/Charles/Fiddler）不在攻击规则内，不拦截；如需限制爬虫应使用独立 bot 规则 + 限速

# fileext.rule — 文件上传扩展名黑名单
\.php\..*\.(htaccess|bash_history)
\.(htaccess|bash_history|htpasswd|gitignore|gitattributes|env|config|sql|bak|backup|old|tmp|log|swp|sql\.gz)

# referer.rule — 恶意 Referer 黑名单（支付接口保护）
\.pay\.
\.alipay\.
\.tenpay\.
\.paypal\.
\.stripe\.

# whiteua.rule — User-Agent 白名单（搜索引擎蜘蛛，仅跳过 UA 黑名单检测）
Googlebot
Baiduspider
bingbot
360Spider
YandexBot

# whiteurl.rule — URL 白名单（支持两种格式）
# 1. 纯路径格式（默认只跳过 url_attack URL路径检测，其他检测照常执行）：
/123/
/static/

# 2. 扩展格式（指定跳过的检测项，逗号分隔）：
/legacy/ user_agent,referer,url_attack,url_args
/api/old/ post,cookie
/ipinfo$ user_agent              # 正则路径 + 指定跳过项

# 可用检测项：
#   user_agent   - User-Agent 检测
#   header       - 请求头检测（header.rule）
#   referer      - Referer 检测
#   url_attack   - URL 路径检测
#   url_args     - URL 参数检测
#   cookie       - Cookie 检测
#   post         - POST body 检测
#   file_upload  - 文件上传扩展名检测
#   cc           - CC 攻击限速检测
#
# 路径匹配方式（纯路径和扩展格式均支持）：
#   - 纯路径规则（不含正则元字符）：前缀匹配，如 /static/ 匹配 /static/css/app.css
#   - 正则规则（含正则元字符如 ^ $）：正则匹配，如 /ipinfo$ 精确匹配 /ipinfo
#   - 两种格式都可使用正则路径，如 /ipinfo$ user_agent 同时支持正则匹配和跳过指定检测项
#
# 安全建议：
#   - 精确匹配路径用 $ 锚定结尾，如 /ipinfo$ 只匹配 /ipinfo，不匹配 /ipinfoadmin
#   - 匹配子路径用末尾 /，如 /static/ 只匹配 /static/xxx，不匹配 /staticxxx
#   - 避免使用不含 / 结尾的纯路径规则，如 /ipinfo 会误匹配 /ipinfoadmin
```

### IP 规则文件格式

`whiteip.rule`、`blackip.rule` 和 `cdnip.rule` 每行一条 IP 规则，支持三种格式：

```
# 1. CIDR 表示法（推荐，IPv4/IPv6 均支持）
192.168.1.0/24          # IPv4 CIDR
2001:db8::/32           # IPv6 CIDR
10.0.0.0/8              # IPv4 大范围
::1/128                 # IPv6 loopback

# 2. glob 通配符
192.168.1.*             # IPv4 通配符
2001:db8::*             # IPv6 通配符
192.168.*.*             # 多段通配符

# 3. 精确匹配
8.8.8.8                 # IPv4 精确
2001:db8::5             # IPv6 精确
::1                     # IPv6 loopback
```

### CDN 代理 IP 信任（cdnip.rule）

当 CaddyGuard 部署在 CDN/反向代理后面时，需要从 `X-Forwarded-For` 获取真实客户端 IP。但直接信任 XFF 会让攻击者伪造该头绕过 IP 黑白名单。

解决方案：在 `config.json` 中设置 `trust_proxy_headers = "on"`，并在 `cdnip.rule` 中配置你实际使用的 CDN/代理 IP 段：

```json
// config.json
{
    "trust_proxy_headers": "on"
}
```

```bash
# cdnip.rule
# 填入你实际使用的 CDN/代理 IP 段，以下为示例（请按需替换）
# 各家 CDN IP 列表查询地址：
#   Cloudflare:    https://www.cloudflare.com/ips/
#   AWS CloudFront: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/LocationsOfEdgeServers.html
#   Akamai:        https://developer.akamai.com/cli/apps/akamai-cli-list-ip
#   阿里云 CDN:    https://help.aliyun.com/document_detail/27134.html
#   腾讯云 CDN:    https://cloud.tencent.com/document/product/228/52935

# Cloudflare IPv4（示例）
173.245.48.0/20
104.16.0.0/13
# Cloudflare IPv6（示例）
2400:cb00::/32
2606:4700::/32
# 内部代理/负载均衡器
10.0.0.0/8
192.168.0.0/16
```

此时 CaddyGuard 的行为：

| 条件 | XFF 处理 | 说明 |
|------|---------|------|
| `remote_addr` 在 cdnip.rule 中 | 信任 XFF | 提取真实客户端 IP |
| `remote_addr` 不在 cdnip.rule 中 | 不信任 XFF | 使用 `remote_addr`（防直连伪造） |
| `cdnip.rule` 文件不存在 | 信任所有 XFF | 原始行为，向后兼容 |
| `cdnip.rule` 文件为空（或全注释） | 信任所有 XFF | 等同于文件不存在，回落原始行为 |

支持域名级覆盖：

```json
{
    "www.example.com": {
        "trust_proxy_headers": "on"
    },
    "direct.example.com": {
        "trust_proxy_headers": "off"
    }
}
```

### 三种白名单的区别

| 白名单 | 文件 | 行为 | 说明 |
|--------|------|------|------|
| **白名单 IP** | `whiteip.rule` | **全局放行**，跳过全部 13 项检测 | 信任 IP，完全不做任何安全检测 |
| **白名单 URL** | `whiteurl.rule` | **仅跳过指定检测项**（默认只跳过 URL 路径检测），其他检测照常 | 可配置跳过哪些检测项，避免全局放行的安全风险 |
| **白名单 UA** | `whiteua.rule` | **仅跳过 UA 黑名单检测**，其他检测照常 | 搜索引擎蜘蛛免被 UA 黑名单误杀，但仍受 URL/参数/请求头/POST 等检测约束 |

### 请求头检测（header.rule）

`header.rule` 检测**请求头**中的攻击/绕过特征，覆盖 URL/参数/body 规则触达不到的场景（如 Next.js CVE-2025-29927 中间件绕过）。

- **匹配对象**：所有请求头拼接成的 `Name: value` 多行文本（含 Host）
- **匹配模式**：大小写不敏感 + 多行（`(?m)`），规则用 `^` 可锚定任意头名开头
- **写规则建议**：务必用 `^` 锚定头名；否则会误伤头值中的普通文本

```
# header.rule（内置规则节选）
(?i:^x-middleware-subrequest:)          # Next.js 中间件绕过 CVE-2025-29927
(?i:^x-original-url:)
(?i:^x-rewrite-url:)                    # 代理层 URL/路径改写绕过头
(?i:^(?:x-forwarded-for|x-real-ip):.*(?:169\.254\.169\.254|metadata\.google\.))
(?i:\$\{jndi:)                          # 请求头中的 Log4Shell / JNDI 注入
```

- 关闭开关：`config.json` 中 `"header_check": "off"`，支持域名级覆盖
- 单路径放行：`whiteurl.rule` 扩展格式加 `header` 跳过项，如 `/callback/ header,url_attack`
- 日志类型：`Deny_Header`（`attack_method` 字段）

## 三层组合规则（combo.jsonl）

由 `engine.go` 实现，语义与 nginxguard `engine.lua` 对齐；完整语法、检测器和边界见 [`docs/三层规则引擎.md`](docs/三层规则引擎.md)。

| 层 | 说明 |
|---|---|
| L1 检测器 | `url` / `url_args` / `post` / `header` / `cookie` / `user_agent` / `referer` / `file_upload` / `cc` / `black_ip` / `dynamic_black_ip`；复用现有检测器，每请求最多执行一次并缓存结果 |
| L2 表达式 | `AND` / `OR` / `NOT` / `AT_LEAST` + 内联请求条件（uri/args/method/protocol/header/cookie/body/ip/header_count 等） |
| L3 动作 | `BLOCK`（默认）/ `LOG` / `ALERT` / `SCORE` / `CHALLENGE` |

规则一行一条 JSON，`#` 开头为注释，修改后自动热加载（与其它规则文件同一节流窗口）：

```json
{"id":"scanner-on-api","if":["AND","user_agent",{"cond":"uri","op":"prefix","value":"/api/"}],"action":"BLOCK"}
{"id":"sqli-plus-rce","if":["AND","url_args","post"],"action":"SCORE","score":30}
```

- `SCORE` 累计到 `score_block_threshold`：默认 `30`（默认分 10，同一请求约 3 个独立弱信号聚合才拦）；`0` = 只记分；`1` = 任意 SCORE 命中即拦（等价开关）；`>1` = 累计达到才拦。支持 `domain.json` 域名级覆盖。
- 阻断规则遇到无法判定的条件（检测器异常、请求体超过 `post_body_scan_limit` 等）采取 **fail-closed**：记录 `Combo_INDETERMINATE` 并拦截。因此 **大于 `post_body_scan_limit`（默认 8MB）的 POST/上传会被组合规则拦截**，与 nginxguard 一致；组合引擎 body 上限随 `post_body_scan_limit` 变化，与 post 扫描上限一致。
- 内联 `re` 在加载期用 Go RE2 预编译，非法正则/`flags` 的整条规则会被记录错误并丢弃；注意 RE2 不支持 PCRE 的回溯引用/lookaround。
- 内联条件默认忽略大小写：`re` 默认 `(?i)`，`contains`/`prefix` 默认忽略，`eq` 除 `method`/`protocol` 外默认忽略；`re` 用 `flags`（不含 `i`）或 `case_sensitive:true` 关闭，其余用 `icase:false` 关闭。
- `NOT` 子树不允许包含 L1 检测器，避免“检查关闭/跳过”被取反成命中。
- 域名级 `rule_dir` 存在 `combo.jsonl` 时优先使用，文件不存在回退全局；存在但为空表示该域名关闭组合规则。
- 部署/升级时需同时携带 `combo.jsonl`；文件不存在时组合规则关闭，传统检测链不受影响。
- 域名级覆盖：`domain.json` 与 `config.json` 使用相同键名，`score_block_threshold`、各检测开关、body 阈值、`rule_dir` 等均可按域名覆盖；`log_dir`/`match_cache` 是进程级配置，不支持域名级覆盖。
- 向后兼容：`score_block_threshold` 与 `combo.jsonl` 对旧版 CaddyGuard 是未知字段/未读取文件，会被忽略且不影响传统检测；可先下发规则和域名配置，再按需升级二进制（已用 2026-09-17 旧二进制验证：新 config/combo/domain 可正常启动和检测）。

## 检测链

按检测成本从低到高排序，命中即返回：

> 白名单 IP 通过后、传统检测之前先执行组合规则；组合规则引用过的 L1 检测器结果会被缓存，后续传统检测直接复用、不重复扫描。

| 顺序 | 检测项 | 来源 | 说明 |
|------|--------|------|------|
| 1 | 白名单 IP | `whiteip.rule` | 命中则**放行**，跳过所有后续检测 |
| 2 | 动态黑名单 IP | CC 自动拉黑 | CC 触发后自动封禁的 IP |
| 3 | 静态黑名单 IP | `blackip.rule` | 手动配置的 IP 黑名单 |
| 4 | 白名单 URL | `whiteurl.rule` | 返回跳过的检测项集合，**不再全局放行**；纯路径默认只跳过 URL 路径检测，扩展格式可指定跳过哪些检测项 |
| 5 | User-Agent | `useragent.rule` | 恶意扫描器/工具 UA（白名单 UA 仅跳过此项；白名单 URL 可指定跳过） |
| 6 | 请求头 | `header.rule` | 绕过类头、SSRF 元数据头、Log4Shell（白名单 URL 可指定跳过） |
| 7 | Referer | `referer.rule` | 恶意来源、支付接口保护（白名单 URL 可指定跳过） |
| 8 | CC 攻击 | 实时计数 | 64 分片滑动窗口计数（白名单 URL 可指定跳过） |
| 9 | [非 bodyless] 文件上传 | `fileext.rule` | 需解析 multipart，最昂贵；Content-Type 大小写不敏感匹配（白名单 URL 可指定跳过） |
| 10 | URL 路径 | `url.rule` | 路径遍历、敏感文件、管理后台等（纯路径白名单默认跳过此项） |
| 11 | URL 参数 | `args.rule` | SQL 注入、XSS、SSTI、RCE 等（白名单 URL 可指定跳过） |
| 12 | Cookie | `cookie.rule` | Cookie 注入（白名单 URL 可指定跳过） |
| 13 | [非 bodyless] POST body | `post.rule` | 需读取 body；关键词自动提取预过滤跳过正常请求；form-urlencoded 遇 `&#` / `\u` / `\x` 标记时回扫 raw body 防实体拆分绕过；multipart 默认跳过（由 `multipart_streaming_check` 控制）；空规则不读取 body（白名单 URL 可指定跳过） |

## 热加载

CaddyGuard 支持规则和配置的热加载：

- **触发方式**：修改 `rule-config/` 目录下的任何 `.rule` 或 `.json` 文件
- **生效时间**：2 秒内（基于 mtime 检查 + 节流）
- **零停机**：加载期间请求不受影响（使用 RWMutex + double-check）
- **无需 reload Caddy**：完全在进程内完成

## CC 防护机制

- **64 分片**：基于 FNV-1a hash 对计数 key 分片，消除全局锁竞争
- **8 桶滑动窗口**：真正的滑动窗口语义（非 TTL 重置）
- **内存上限**：CC 计数器最大 100 万 key，超过后过期淘汰
- **计数粒度可调**：`cc_mode` 决定计数 key 与拉黑 key 的粒度（见下方设计说明）
- **自动封禁**：超过 `cc_rate` 阈值后按 `cc_mode` 粒度自动拉黑，持续 `cc_block_ttl` 秒
- **自动清理**：后台每 60 秒清理过期计数器和过期封禁

### CC 封禁隔离设计说明（cc_mode）

CC 计数 key 与自动拉黑 key 的粒度跟随 `cc_mode`（与 nginxguard Lua 版对齐）：

| 模式 | 计数 key | 拉黑 key |
|------|---------|---------|
| `ip`（默认） | `cc:<IP>` | `<IP>`（全局，全站生效） |
| `ip_uri` | `cc:<IP>\|<URI>` | `<IP>`（全局） |
| `ip_host` | `cc:h\|<域名>\|<IP>` | `h\|<域名>\|<IP>`（仅该域名） |

`cc_mode` 支持在 `domain.json` 中按域名覆盖，封禁范围跟随**该域名生效的 cc_mode**，与配置层级无关。

**隔离是单向的，这是有意的设计决策**：

- `ip_host` 域名自身触发 CC → 只拉黑 `域名+IP`，不影响其他域名
- 其他域名（`ip`/`ip_uri` 模式）触发 CC → 写入全局 IP 封禁 → **`ip_host` 域名同样会被 403**（全局封禁对所有域名无条件生效）

理由：全局封意味着该 IP 已在别的域名上触发过 CC（明确攻击特征），此时放行其访问 `ip_host` 域名没有收益，安全优先作为全局兜底；而误伤代价很小（`cc_block_ttl` 到期自动解封）。如果确有域名需要完全无视全局封禁，可给该域名单独配置 `"cc_block_ttl": 0`——语义为「此域名只限速 403，不进封禁体系」的逃生门。若未来需要「无视全局封、但保留自身域名级拉黑」的语义，应新增独立显式配置项（如 `ignore_global_ban`），而不是隐式绑定 `cc_mode`。

## 日志

- **同步写入**：与 Lua 版一致，攻击日志在返回 403 前已落盘，不丢失
- **并发安全**：`sync.Mutex` 保护多 goroutine 并发写入（Go 与 Lua 的唯一差异：Lua 靠 OpenResty 单 worker 天然串行）
- **JSON 格式**：每行一条 JSON，包含时间戳、客户端 IP、攻击类型、命中规则、请求 URL 等
- **日志文件**：`{log_dir}/{YYYY-MM-DD}_waf.log`
- **自动轮转**：单文件超过 100MB 时重命名为 `.old`，按天分文件，轮转检查每 60 秒一次

### 日志字段

```json
{
    "@timestamp": "2026-08-13T04:30:00Z",
    "client_ip": "192.168.2.50",
    "local_time": "2026-08-13 12:30:00",
    "server_name": "www.example.com",
    "user_agent": "sqlmap/1.0",
    "attack_method": "Deny_USER_AGENT",
    "req_url": "/?id=1+union+select",
    "req_data": "",
    "rule_tag": "(sqlmap|nmap|...)"
}
```

| 字段 | 说明 |
|------|------|
| `@timestamp` | UTC 时间戳 |
| `client_ip` | 客户端 IP |
| `local_time` | 本地时间 |
| `server_name` | 域名 |
| `user_agent` | 请求 UA |
| `attack_method` | 命中的检测项，与 NginxGuard 一致：`Deny_USER_AGENT` / `Deny_Header` / `Deny_URL` / `Deny_URL_Args` / `Deny_Cookie` / `Deny_Referer` / `Deny_URL_POST` / `Deny_URL_POST_Oversize` / `Deny_File_Upload` / `BlackList_IP` / `Dynamic_Block_IP` / `CC_Attack` / `CCAutoBan`，以及组合规则的 `Combo_*` |
| `req_url` | 请求 URL |
| `req_data` | POST body 数据（仅 POST 检测时） |
| `rule_tag` | 命中的具体规则内容 |

## 性能测试结果

### 环境信息

- **测试机**：物理机（4 核 CPU），192.168.2.180
- **发包机**：Apache Bench (ab)，本机回环
- **参数**：50000 请求，200 并发，Keep-Alive
- **日期**：2026-09-17（同步 nginxguard 最新规则 + 新增请求头检测后复测；2026-08-19 数据见 git 记录）

### 压测对比

| 场景 | req/s | P99 | 开销 | 说明 |
|------|-------|-----|------|------|
| Caddy + reverse_proxy（无 WAF） | 6,341 | 73ms | 基准 | 无 WAF 的 Caddy 反向代理 |
| CaddyGuard 规则全关 | 6,340 | 70ms | ~0% | WAF 开启但所有规则关闭 |
| CaddyGuard 规则全开（不含 CC） | 6,121 | 72ms | ~3.5% | 13 项检测全开 + 关键词预过滤 + 匹配缓存 |
| CaddyGuard 攻击 UA 拦截 | 10,447 | 26ms | — | UA 命中直接 403，不走后端 |
| CaddyGuard + POST body | 5,237 | 90ms | ~17.4% | POST body 读取 + Content-Type 分流 + 关键词预过滤 |
| 路径级 WAF off（webhook） | 10,592 | 23ms | — | waf_enable off 路径直返 |
| 路径级 WAF on（同配置） | 10,470 | 24ms | — | 同配置 WAF on 路径对比 |

> 2026-09-17 复测（同步 nginxguard 最新规则 + 新增第 13 项请求头检测后，同一测试机 2.180）：WAF 全开吞吐下降 ~3.5%（6,121 vs 6,341），相比优化前（11.4%）仍大幅缩减；新增请求头检测与规则集扩充带来的额外开销约 1.8 个百分点。

> 2026-11-23 三层规则引擎复测（同一测试机 2.180，50k 请求 / c=200）：无 WAF 5,724.75 rps、WAF 关 5,667.06 rps、WAF 全开（不含 CC）5,358.36 rps，开销约 6.4%；攻击 UA 9,480.15 rps；POST body 场景 1,667 rps；并发梯度 c500 4,597.86 rps，全场景除 CC 预期拦截的 D2 外 Fail=0。

### 单项检测性能对比

| 检测项 | req/s | P99 | vs 基准 | 说明 |
|--------|-------|-----|---------|------|
| 无 WAF 基准 | 6,341 | 73ms | — | Caddy + reverse_proxy |
| 仅 URL 检测 | 6,308 | 69ms | -0.5% | URL 路径 regex |
| URL + 参数检测 | 6,284 | 72ms | -0.9% | URL + 参数 regex |
| 仅 UA 检测 | 6,202 | 72ms | -2.2% | 白名单短路 + 空规则短路 |
| 仅 Cookie 检测 | 6,350 | 70ms | +0.2% | Header 读取 + 空规则短路 |
| 仅 IP 黑白名单 | 6,129 | 73ms | -3.3% | CIDR/glob/精确匹配 |
| 仅 POST body | 5,391 | 88ms | -15.0% | body I/O + Content-Type 分流 + 关键词预过滤 |
| 仅白名单 | 6,129 | 73ms | -3.3% | IP/URL/UA 白名单 |

> POST body 检测使用自动关键词预过滤：加载阶段从每条正则规则中自动提取字面量关键词，请求阶段先做 bytes.Contains 检查（SIMD 优化），不包含任何关键词的 body 直接跳过全部正则。form-urlencoded 请求通过 ParseQuery 解析 key/value 后跳过 raw body 二次扫描。剩余开销来自 Caddy 框架的 body I/O（读取 + 恢复 + reverse_proxy 二次读取），非 WAF 逻辑本身。

### 并发梯度测试（WAF 全开，不含 CC）

| 并发 | req/s | P99 | 说明 |
|-------|-------|-----|------|
| c=10 | 6,006 | 5ms | 低并发延迟极低 |
| c=50 | 6,355 | 19ms | |
| c=100 | 6,293 | 37ms | |
| c=200 | 6,049 | 72ms | 标准压测并发 |
| c=500 | 5,691 | 193ms | 高并发开始排队 |

### CC 防护测试

| 场景 | req/s | Fail | 说明 |
|------|-------|------|------|
| 100 请求 / c=10 | 6,053 | 0 | 不触发 CC，全部放行 |
| 50000 请求 / c=200 | 10,454 | 49,951 | 触发 cc_rate 阈值封禁，后续全部 403 |

### 性能优化措施

| 优化项 | 说明 |
|--------|------|
| 规则双引擎 | 纯字符串规则用 strings.Contains（快 10x），正则规则用预编译 *regexp.Regexp |
| 关键词预过滤 | 加载阶段从正则提取字面量关键词，请求阶段 bytes.Contains 预检跳过不匹配的正则 |
| worker 级匹配缓存 | 小输入（≤512字节）按规则集+input 做全局缓存，重复请求直接复用结果（上限 4096 条） |
| POST Content-Type 分流 | form-urlencoded 走 ParseQuery 解析 key/value 后跳过 raw body 二次扫描；JSON/XML 直接走 raw body |
| 空规则提前返回 | 各检测函数获取规则后立即判断空规则，避免无意义的 header/body 读取 |
| UA bloom-filter 预检 | 7 个 bot 标记词预过滤，99% 正常流量跳过白名单遍历 |
| URL 参数短路 | 无查询参数时直接返回，跳过 pairs 循环和正则匹配 |
| 最小输入长度检查 | 输入 < 2 字符直接跳过规则匹配 |
| 白名单 URL 路径优先 | 先匹配 URI path（常见场景），再匹配完整 request_uri（兼容含 query 的白名单） |
| 请求类型短路 | `bodyless="on"`（默认）时 GET/HEAD/OPTIONS 跳过 POST 和文件上传检测；`bodyless="off"` 时所有方法都扫描 body；POST/PUT/PATCH/DELETE 始终走 body 检测 |
| Cookie 检测后移 | Cookie 检测移到 URL/Args 之后，攻击请求在 URL 阶段即短路返回 |
| IP 预编译缓存 | CIDR 排序 + 二分搜索 + 精确 IP hash 查找 |
| 配置预合并 | 域名级配置在加载阶段预合并，请求阶段 O(1) 查找 |
| 请求上下文缓存 | clientIP 和 URI 在 context 中缓存，同请求内不重复计算 |

### 优化前后对比

| 场景 | 优化前 req/s | 优化后 req/s | 提升 |
|------|------------|------------|------|
| WAF 全开（不含 CC） | 5,713 | 6,223 | **+8.9%** |
| WAF + POST body | 4,991 | 5,363 | **+7.4%** |
| 仅 UA 检测 | 5,881 | 6,408 | **+9.0%** |
| WAF 全开 vs 无 WAF 开销 | ~11% | ~1.7% | **降低 85%** |

> 2026-09-17 复测：WAF 全开 vs 无 WAF 开销为 ~3.5%（新增请求头检测 + 规则集扩充所致）；上表为 2026-08-19 优化时的对比数据。

### Go Benchmark 微基准

| 组件 | 性能 | 说明 |
|------|------|------|
| CC Incr (64 分片并行) | 67 ns/op | 无锁竞争 |
| CC IsBanned (并行) | 25 ns/op | 分片读锁 |
| matchRules (大小写不敏感) | 2.2 ns/op | ToLower 只做一次 + worker 缓存 |
| GetEffectiveConfig | 1,474 ns/op | 预合并缓存 O(1) |
| runChecks (正常请求) | 6,872 ns/op | 13 项检测全通过（2026-09-17 复测，i5-11400，新增请求头检测后 +441 ns/op） |

## 稳定性测试结果

| 测试项 | 结果 | 说明 |
|--------|------|------|
| 持续压测 10 分钟 | ✅ | 内存 +16MB 预热后持平不再增长（59.8MB → 76.6MB 稳定），进程存活 |
| 100 万随机 URL CC 攻击 | ✅ | 内存仅增长 5.3MB，cleanup 后回收 |
| 1MB POST body | ✅ | 正常处理 (HTTP 200) |
| 10MB POST body | ✅ | 未崩溃 |
| 32MB+ multipart 文件 | ✅ | 未崩溃 |
| .txt 文件上传 | ✅ | 正常放行 |
| .sql 文件上传 | ✅ | 正确拦截 (403) |
| .htaccess 文件上传 | ✅ | 正确拦截 (403) |
| 热加载规则一致性 | ✅ | 配置变更 5s 内生效，服务不中断 |
| Caddy restart | ✅ | 重启后规则正确加载 |
| ReDoS 恶意正则 | ✅ | Go RE2 无回溯，未崩溃 |
| 超长 URL (100KB) | ✅ | 未崩溃 |
| 超长 Header (50KB) | ✅ | 未崩溃 |
| 畸形 HTTP 请求 | ✅ | 未崩溃 |
| 二进制垃圾数据 | ✅ | 未崩溃 |
| 1000 个 Cookie | ✅ | 未崩溃 |
| 44 种攻击拦截 | ✅ | 全部正确拦截 (403)，含 URL/Args/UA/Cookie/POST 各类攻击 |
| IPv4 黑名单 CIDR 拦截 | ✅ | 192.168.1.0/24 正确拦截 (403) |
| IPv6 黑名单 CIDR 拦截 | ✅ | 2001:db8::/32 正确拦截 (403) |
| IPv4 白名单放行 | ✅ | 8.8.8.8 跳过所有检测 (200) |
| IPv6 白名单放行 | ✅ | ::1 / 2001:db8::5 跳过所有检测 (200) |
| bodyless=on/off 切换 | ✅ | on: GET/HEAD/OPTIONS 跳过 body 检测；off: 全方法扫描 |
| bodyless 域名级覆盖 | ✅ | strict.example.com 覆盖为 off，强制扫描所有方法 |
| 日志字段截断保护 | ✅ | 10000 字节攻击 URL 截断到 4110 字节 (4096+...[truncated]) |
| cc_rate 无效配置 | ✅ | CC 检测自动禁用 + 错误日志记录，避免静默 fail-open |
| 请求头检测（header.rule） | ✅ | 绕过类头 / SSRF 元数据头 / Log4Shell 拦截 (403)，头值中的同名文本不误拦 (200) |
| header.rule 热加载 | ✅ | 新增/修改规则 4s 内生效，无需重启 |
| 回归测试 180 项 | ✅ | test_full.sh（2.180）180/180 全部通过，0 失败（含请求头检测 9 项、实体拆分兜底 1 项、UA 边界/误杀 12 项） |
| 规则全量测试 | ✅ | test_rules.sh（2.180）45/45 通过 |
| 三层组合规则专项 | ✅ | test_combo.sh（2.180）22/22 通过：CVE 虚拟补丁、大小写默认、LOG/SCORE、坏正则丢弃、L1 缓存复用、2MiB 边界 |
| HTTP/2 规则（真实 TLS） | ✅ | test_h2.sh（2.180，corefusion tycng.com 证书，:19443）7/7 通过：H2+90 头+Content-Type 且无 CL/TE → 403；HTTP/1.1、带 CL、无 Content-Type、头数不足均放行 |
| cc_mode 计数粒度回归 | ✅ | test_cc_mode.sh（2.180）11/11 通过：ip 跨 URI 共享 / ip_uri 单 URI 独立 / ip_host 域名独立 + 封禁隔离 / 全局封禁跨域名兜底 / domain.json 域名级 cc_mode 覆盖 |
| 稳定性套件 S1~S8 | ✅ | stability_test.sh（2.180）25 PASS / 0 FAIL（2026-11-23 复测仍为 25/0）：10 分钟压测内存稳定（+16MB 预热后持平）、100 万随机 URL 仅 +5MB 且过期回收、热加载/重启/ReDoS/畸形请求不崩溃、攻击拦截 16/16 |
| JSON 配置模式 | ✅ | caddy_waf.json（方式 3）8/8 通过，含请求头检测与 subroute `waf_enable off` |
| 全场景压测 v4 | ✅ | run_bench_v4.sh（2.180）17 个场景 Fail=0 |

### 攻击拦截测试详情

| 攻击类型 | 期望 | 实际 | 说明 |
|----------|------|------|------|
| SQL 注入 union select | 403 | ✅ 403 | URL 参数检测 |
| SQL 注入 or 1=1 | 403 | ✅ 403 | URL 参数检测 |
| XSS `<script>alert(1)` | 403 | ✅ 403 | URL 参数检测 |
| XSS `<img onerror=alert(1)>` | 403 | ✅ 403 | URL 参数检测 |
| 路径遍历 `../etc/passwd` | 403 | ✅ 403 | URL 路径检测 |
| wp-login.php | 403 | ✅ 403 | URL 路径检测 |
| phpinfo.php | 403 | ✅ 403 | URL 路径检测 |
| actuator/env | 403 | ✅ 403 | URL 路径检测 |
| sqlmap UA | 403 | ✅ 403 | UA 黑名单检测 |
| nmap UA | 403 | ✅ 403 | UA 黑名单检测 |
| dirb UA | 403 | ✅ 403 | UA 黑名单检测 |
| Burp Suite Professional UA | 403 | ✅ 403 | `\bBurp\b` 边界匹配（原裸 `Burp` 会误杀 BurpMobile） |
| httpx/1.3.0 / httpx-cli UA | 403 | ✅ 403 | `(?:^|[^-\w])httpx/` 前缀匹配 |
| BurpMobile / httpx-client / python-httpx / amass-client UA | 200 | ✅ 200 | 短词边界不误杀 |
| OWASP-Dependency-Check UA | 200 | ✅ 200 | `owasp` 改为 `OWASP ZAP\|ZAP/` |
| Amazonbot / Applebot-Extended / ia_archiver UA | 200 | ✅ 200 | 正常爬虫已移出攻击规则 |
| Cookie 注入 | 403 | ✅ 403 | Cookie 检测 |
| POST SQL 注入 | 403 | ✅ 403 | POST body 检测 |
| POST XSS | 403 | ✅ 403 | POST body 检测 |
| POST 路径遍历 | 403 | ✅ 403 | POST body 检测 |
| POST base64_decode | 403 | ✅ 403 | POST body 检测 |
| POST `$_GET` 注入 | 403 | ✅ 403 | POST body 检测 |
| POST SSTI `{{__class__}}` | 403 | ✅ 403 | POST body 检测 |
| POST `CONCAT()` | 403 | ✅ 403 | POST body 检测（大小写不敏感） |
| POST `concat()` 小写 | 403 | ✅ 403 | POST body 检测（大小写不敏感） |
| POST NoSQL `$eq()` | 403 | ✅ 403 | POST body 检测 |
| 正常 POST（不命中） | 200 | ✅ 200 | 关键词预过滤跳过正则 |
| .txt 文件上传 | 非403 | ✅ 200 | 正常文件放行 |
| .sql 文件上传 | 403 | ✅ 403 | 文件扩展名检测 |
| .htaccess 文件上传 | 403 | ✅ 403 | 文件扩展名检测 |
| bodyless=on GET 跳过 body | 200 | ✅ 200 | GET 无 body 检测开销 |
| bodyless=off 全方法扫描 | 403 | ✅ 403 | POST 攻击仍被拦截 |
| 请求头 X-Original-URL 绕过 | 403 | ✅ 403 | header.rule 请求头检测 |
| 请求头 X-Middleware-Subrequest | 403 | ✅ 403 | Next.js CVE-2025-29927 中间件绕过 |
| 请求头 `X-Backend` / 方法覆盖头 | 403 | ✅ 403 | header.rule 权限绕过头检测 |
| 请求头含 `${jndi:` 注入 | 403 | ✅ 403 | header.rule Log4Shell 检测 |
| 请求头代理头含 169.254.169.254 | 403 | ✅ 403 | header.rule 云元数据 SSRF 检测 |
| 正常头值含 `x-backend:` 文本 | 200 | ✅ 200 | `^` 锚定头名，不误伤头值 |
| POST 实体拆分 XSS（`&#x3c;`） | 403 | ✅ 403 | form-urlencoded raw body 兜底扫描 |
| 日志截断 10KB URL | 403 | ✅ 403 | req_url 截断到 4110 字节 |
| cc_rate 无效配置 | 200 | ✅ 200 | CC 禁用 + 错误日志记录 |

## 部署

### 系统服务

```bash
# 复制二进制
cp caddy /usr/local/bin/

# 创建配置目录
mkdir -p /etc/caddyguard/rule-config
cp -r rule-config/* /etc/caddyguard/rule-config/

# systemd 服务（使用 caddyguardfile 适配器，全局自动生效）
cat > /etc/systemd/system/caddy.service << 'EOF'
[Unit]
Description=Caddy with CaddyGuard WAF
After=network.target

[Service]
ExecStart=/usr/local/bin/caddy run --config /etc/caddy/Caddyfile --adapter caddyguardfile
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl enable --now caddy
```

### Docker

```dockerfile
FROM caddy:2-builder AS builder
RUN xcaddy build --with github.com/qist/caddyguard

FROM caddy:2
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
COPY rule-config /etc/caddyguard/rule-config
COPY Caddyfile /etc/caddy/Caddyfile
```

## 开发

### 运行测试

```bash
# 单元测试
go test -v ./...

# 基准测试
go test -bench=. -benchmem -count=1

# 稳定性测试
bash test-config/stability_test.sh

# cc_mode 计数粒度回归测试（在 180 上本地执行, 可用 CADDY=... 指定测试二进制）
CADDY=/tmp/caddy-ccmode bash test-config/test_cc_mode.sh

# 压测+监控
bash test-config/bench_monitor.sh
```

### 项目结构

```
caddyguard/
├── module.go              # Caddy 模块注册 + Caddyfile 解析 + ServeHTTP
├── handler.go             # 检测链编排 + WAF 响应输出
├── config.go              # Config 结构体定义
├── domain.go              # 域名级配置查找（预合并缓存）
├── rules.go               # 规则缓存 + 热加载 + 配置预合并 + 关键词自动提取
├── adapter.go             # caddyguardfile 适配器（全局自动注入 Guard handler）
├── matcher.go             # 正则匹配引擎（预编译 + (?i) 大小写不敏感 + []byte 直接匹配 + 关键词预过滤）
├── storage.go             # CC 存储（64 分片 + 滑动窗口 + 内存上限）
├── logger.go              # 同步日志（sync.Mutex + 文件句柄复用 + 100MB 轮转）
├── request_context.go     # 请求上下文缓存（clientIP, URI）
├── utils.go               # 辅助工具函数
├── detector_ip.go         # IP 黑白名单检测（IPv4/IPv6 CIDR + glob + 精确匹配）
├── detector_url.go        # URL 路径 + URL 参数检测
├── detector_ua.go         # User-Agent 检测（黑名单 + 白名单）
├── detector_header.go     # 请求头检测（header.rule：绕过类头/SSRF 元数据头/Log4Shell）
├── detector_cookie.go     # Cookie 注入检测
├── detector_post.go       # POST body 检测（Content-Type 分流 + 大 body 超限拦截 + multipart_streaming_check 开关 + 关键词预过滤）
├── detector_cc.go         # CC 攻击检测（64 分片滑动窗口）
├── detector_referer.go    # Referer 检测
├── detector_fileupload.go # 文件上传扩展名检测
├── module_test.go         # 适配器单元测试
├── ip_test.go             # IP 匹配单元测试（IPv4/IPv6 CIDR/glob/精确）
├── servehttp_test.go      # ServeHTTP 集成测试
├── keyword_test.go        # 关键词提取与预过滤单元测试
├── bench_test.go          # Go benchmark 测试
├── rule-config/           # 规则配置文件
│   ├── config.json        # 全局 WAF 配置
│   ├── domain.json        # 域名级配置覆盖
│   ├── *.rule             # 规则文件（url/args/post/cookie/ua/referer/fileext/white*）
│   └── domains/           # 域名级独立规则目录
└── test-config/           # 测试用 Caddyfile + 压测脚本
```
