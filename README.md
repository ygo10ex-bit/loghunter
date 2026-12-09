# loghunter

> 从 Nginx / Apache 的 `access.log` 里捞出攻击请求，生成一份看得懂的报告。

单文件 · 零第三方依赖 · 一条命令出结果。

```
python loghunter.py access.log
```

---

## 解决什么问题

一台暴露在公网的小站，日志一天几万行，人工翻根本翻不完。真正要紧的东西——谁在扫、扫什么、打没打进来——散在几百条 404 和 `sqlmap` 的 UA 里。

loghunter 只做三件事：

1. 把可疑请求从噪声里挑出来，按攻击类型归类
2. 按来源 IP 汇总打分，告诉你先看谁
3. 输出一份自包含的 HTML 报告（无外部资源，可直接发人）

它**不做** WAF、不做实时告警、不替代人工判断。它是"早上花五分钟看一眼昨天谁在敲门"的工具。

## 特性

- **零依赖**：只用标准库，不需要 `pip install`，拷一个文件就能跑
- **一条命令三种输出**：终端摘要 / JSON / 自包含 HTML 报告
- **支持 URL 编码变形**：`%27`、`%28`、`+` 这类编码会先解码再匹配
- **16 条检测规则**，覆盖 SQLi / XSS / 路径穿越 / 命令注入 / Log4Shell / SSRF / 上传 / 敏感文件 / 扫描器
- **排除已知误报上下文**：例如 SQL 注入里的 `LOAD_FILE('/etc/passwd')` 不会误报成路径穿越
- **零配置**：不需要规则文件、不需要账号、不需要联网

## 快速开始

需要 Python 3.9+。

```bash
# 1. 直接看终端摘要
python loghunter.py /var/log/nginx/access.log

# 2. 同时生成 HTML 报告
python loghunter.py access.log -o report.html

# 3. 一次分析整个目录，导出 JSON
python loghunter.py /var/log/nginx/ --json result.json --top 20

# 4. 只想看结果，不写文件
python loghunter.py access.log --format text --no-color
```

用自带的样例日志试一下：

```bash
python loghunter.py samples/access.log -o report.html
```

### 参数

| 参数 | 说明 |
|---|---|
| `logs` | 日志文件或目录，可传多个 |
| `-o, --output` | HTML 报告路径，默认 `loghunter-report.html` |
| `--json PATH` | 额外导出 JSON |
| `--format` | `text` / `html` / `both`（默认 both） |
| `--top N` | IP 排行条数，默认 10 |
| `--sample N` | 命中样本条数，默认 15 |
| `--no-color` | 关闭终端颜色 |

> Windows 老版本控制台如果中文显示乱码，先执行 `chcp 65001`。程序内部已强制用 UTF-8 输出，不会因此崩溃。

## 输出长什么样

### 终端摘要

```
  loghunter  v1.0.0  ·  63 行
  ──────────────────────────────────────────────────────────────
  日志时间范围    2026-12-08 08:01 → 2026-12-09 16:05
  可疑请求        58
  命中攻击类型    10

  攻击类型分布
  ──────────────────────────────────────────────────────────────
  Scanner           █████████████ 23
  SQLi              █████ 8
  PathTraversal     ████ 6
  SensitiveFile     ████ 6
  Recon             ███ 5
  CommandInjection  ██ 3

  可疑来源 IP（Top 6）
  ──────────────────────────────────────────────────────────────
  IP               风险分  级别     命中  404   攻击类型
  203.0.113.99     112.5   critical 9     0     CommandInjection, Log4j, PathTraversal, Upload
  203.0.113.45     86.5    high     15    2     SQLi, Scanner
  192.0.2.77       61.0    high     6     0     PathTraversal, SSRF, XSS
  45.155.205.233   57.5    medium   20    12    Recon, Scanner, SensitiveFile
  ...
```

### HTML 报告

![HTML 报告示例](examples/report-screenshot.png)

> 截图使用 `samples/access.log`（自建测试数据）生成。完整报告见 `examples/loghunter-report.html`。

## 检测规则

| 类别 | 严重度 | 匹配示例 |
|---|---|---|
| `SQLi` | high | `union select`、`' or 1=1`、`sleep(`、`information_schema` |
| `XSS` | medium | `<script`、`onerror=`、`javascript:` |
| `PathTraversal` | high | `../../`、`%2e%2e/`、`/etc/passwd` |
| `CommandInjection` | critical | `;cat`、`\|whoami`、`$(...)` |
| `Log4j` | critical | `${jndi:ldap://...}` |
| `SSRF` | medium | `?url=http://`、`gopher://`、`dict://` |
| `SensitiveFile` | high | `/.env`、`/.git/`、`/backup.sql`、`/phpinfo.php` |
| `Upload` | medium | `shell.php.jpg`、`?cmd=`、`eval($_POST)` |
| `Recon` | low | `/admin`、`/wp-login.php`、`/actuator` |
| `Scanner` | high | UA 含 `sqlmap`、`nuclei`、`nikto`、`gobuster` 等 |

匹配前会对 URL 做一次解码（`unquote_plus`），所以 `%27 OR %271%27=%271` 和 `' OR '1'='1` 一样能被识别。

## 风险分怎么算

```
score = Σ(每条规则只计一次其严重度权重)
      + 0.5 × (命中总次数 − 命中规则数)
      + min(404 次数, 60) × 0.5
```

权值：`critical 40` / `high 20` / `medium 10` / `low 3`。

级别阈值：`≥60 high`（或含 critical 且 `≥40`）、`≥25 medium`、其余 `low`。

这个分数**只用于排序**——告诉你先看哪个 IP，不代表真实威胁定级。一个 IP 分数高不等于它打进来了。

## 已知限制

写出来是为了让你知道什么时候不该信它：

- **只解析 combined 格式**。nginx 的 `log_format json`、带 `$upstream_response_time` 的自定义格式需要改解析器。
- **启发式，会误报也会漏报**。`?id=1 and 2=2` 这种弱特征不会报；正常业务里含 `?url=` 的跳转会被算成 SSRF 探测。
- **URL 只解码一层**。双重编码（`%2528`）需要自己先处理。
- **不解析代理链**。经过 CDN / 反向代理时日志里的 IP 是代理 IP，需要先确认 `X-Forwarded-For` 的配置。
- **没有基线**。它不知道"这个 IP 平时是不是老访问者"，也不会判断某个路径对这台机器是否正常。
- **不做实时**。这是一次性分析工具，不是监控。

## 路线图

- [ ] 支持 nginx JSON 日志格式
- [ ] `X-Forwarded-For` / CDN 真实 IP 还原
- [ ] 按路径访问频率做基线异常分
- [ ] 导出 CSV / STIX

## 许可

MIT，见 [LICENSE](LICENSE)。

规则表是启发式清单，不保证覆盖全部攻击手法，也不构成任何安全结论。
