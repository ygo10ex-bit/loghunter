#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
loghunter — Web 访问日志攻击识别与报告生成

从 Nginx / Apache 的 access.log 里提取可疑请求，按攻击类型分类，
给每个来源 IP 打风险分，并输出终端摘要、JSON 或自包含 HTML 报告。

零第三方依赖，单文件即用。

用法:
    python loghunter.py access.log
    python loghunter.py access.log -o report.html
    python loghunter.py *.log --json out.json --top 20
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote_plus

__version__ = "1.0.0"

# --------------------------------------------------------------------------
# 日志解析
# --------------------------------------------------------------------------

LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)
TIME_FORMATS = ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S")


@dataclass
class Entry:
    ip: str
    method: str
    path: str
    status: int
    size: int
    time: str
    ua: str
    raw: str


def parse_line(line: str) -> Entry | None:
    """解析一行 combined 格式日志；不匹配返回 None。"""
    m = LOG_RE.match(line)
    if not m:
        return None
    request = m.group("request")
    parts = request.split()
    if len(parts) >= 2:
        method, path = parts[0], parts[1]
    elif parts:  # 形如 "-" 或只有一个词
        method, path = "-", parts[0]
    else:
        method, path = "-", "/"
    try:
        status = int(m.group("status"))
    except ValueError:
        return None
    try:
        size = int(m.group("size"))
    except ValueError:
        size = 0
    return Entry(
        ip=m.group("ip"),
        method=method.upper(),
        path=path,
        status=status,
        size=size,
        time=m.group("time"),
        ua=(m.group("ua") or "").strip(),
        raw=line.rstrip("\n"),
    )


def iter_entries(paths: list[Path]):
    for p in paths:
        try:
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    entry = parse_line(line)
                    if entry:
                        yield entry
        except OSError as exc:
            print(f"[!] 无法读取 {p}: {exc}", file=sys.stderr)


# --------------------------------------------------------------------------
# 检测规则
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    rid: str
    category: str
    severity: str
    pattern: re.Pattern
    desc: str
    scope: str = "request"  # request | ua
    not_pattern: re.Pattern | None = None  # 命中此模式则视为误报上下文


SEVERITY_WEIGHT = {"critical": 40, "high": 20, "medium": 10, "low": 3}
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _r(*args, **kwargs) -> Rule:
    return Rule(*args, **kwargs)


RULES: list[Rule] = [
    _r("sqli-union", "SQLi", "high",
       re.compile(r"union[\s/*+]*(?:all[\s/*+]*)?select", re.I),
       "UNION 联合查询注入"),
    _r("sqli-boolean", "SQLi", "high",
       re.compile(r"(?:'|%27|\")\s*(?:or|and)\s+(?:'?\d+'?\s*=\s*'?\d+|true\b)", re.I),
       "布尔条件注入"),
    _r("sqli-time", "SQLi", "high",
       re.compile(r"(?:sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(", re.I),
       "时间盲注"),
    _r("sqli-meta", "SQLi", "high",
       re.compile(r"information_schema|extractvalue\s*\(|updatexml\s*\(|load_file\s*\(", re.I),
       "读库/报错注入"),
    _r("xss-script", "XSS", "medium",
       re.compile(r"<\s*script|%3c\s*script", re.I),
       "<script> 标签注入"),
    _r("xss-event", "XSS", "medium",
       re.compile(r"on(?:error|load|mouseover|focus|click|pointerover)\s*=", re.I),
       "事件属性注入"),
    _r("xss-js-uri", "XSS", "medium",
       re.compile(r"javascript\s*:|%6a%61%76%61%73%63%72%69%70%74", re.I),
       "javascript: 伪协议"),
    _r("traversal", "PathTraversal", "high",
       re.compile(r"\.\./|\.\.%2f|%2e%2e(?:%2f|/)", re.I),
       "目录穿越"),
    _r("lfi-system", "PathTraversal", "high",
       re.compile(r"/etc/(?:passwd|shadow)|/proc/self/|win\.ini|boot\.ini", re.I),
       "敏感系统文件读取",
       # SQL 注入里的 LOAD_FILE('/etc/passwd') 属于注入，不算路径穿越
       not_pattern=re.compile(r"load_file\s*\(", re.I)),
    _r("cmdinj", "CommandInjection", "critical",
       re.compile(r"[;|`]\s*(?:cat|ls|id|whoami|wget|curl|nc|bash|sh|ping)\b|\$\([^)]{1,80}\)", re.I),
       "命令注入"),
    _r("log4j", "Log4j", "critical",
       re.compile(r"\$\{jndi:", re.I),
       "Log4Shell JNDI 注入"),
    _r("ssrf", "SSRF", "medium",
       re.compile(r"[?&](?:url|dest|redirect|next|target|uri|file|callback)=(?:https?:)?//|gopher://|dict://", re.I),
       "SSRF 参数探测"),
    _r("sensitive-file", "SensitiveFile", "high",
       re.compile(r"/\.env(?:[./?]|$)|/\.git/|/\.svn/|/\.DS_Store|/\.aws/|/\.ssh/"
                  r"|(?:backup|dump|www)\.(?:sql|zip|tar\.gz|rar)$|/phpinfo\.php", re.I),
       "敏感文件探测"),
    _r("upload", "Upload", "medium",
       re.compile(r"\.(?:php|jsp|jspx|asp|aspx|ashx|phtml)\.(?:gif|jpg|jpeg|png)$"
                  r"|\?(?:cmd|exec|shell|pass|command)=|eval\s*\(\s*\$_(?:GET|POST)", re.I),
       "上传绕过 / 一句话木马"),
    _r("recon-admin", "Recon", "low",
       re.compile(r"/(?:wp-login\.php|phpmyadmin|pma/|admin\.php|manager/html"
                  r"|actuator(?:/|$)|console/|login\.action)", re.I),
       "后台/管理面板探测"),
    _r("scanner-ua", "Scanner", "high",
       re.compile(r"sqlmap|nikto|nmap|masscan|dirbuster|gobuster|dirsearch|wpscan"
                  r"|nuclei|zgrab|censys|acunetix|awvs|netsparker|hydra|ffuf", re.I),
       "已知扫描器 UA", scope="ua"),
]

RULES_BY_ID = {r.rid: r for r in RULES}


@dataclass
class Hit:
    entry: Entry
    rule: Rule


# --------------------------------------------------------------------------
# 分析
# --------------------------------------------------------------------------

@dataclass
class Analysis:
    total: int = 0
    scanned_lines: int = 0
    hits: list[Hit] = field(default_factory=list)
    category_count: Counter = field(default_factory=Counter)
    ip_hits: defaultdict = field(default_factory=lambda: defaultdict(list))
    status_count: Counter = field(default_factory=Counter)
    ua_count: Counter = field(default_factory=Counter)
    notfound_by_ip: Counter = field(default_factory=Counter)
    time_first: datetime | None = None
    time_last: datetime | None = None


def _parse_time(raw: str) -> datetime | None:
    for fmt in TIME_FORMATS:
        try:
            return datetime.strptime(raw, fmt)
        except ValueError:
            continue
    return None


def analyze(paths: list[Path]) -> Analysis:
    res = Analysis()
    for entry in iter_entries(paths):
        res.scanned_lines += 1
        res.total += 1
        res.status_count[entry.status] += 1
        if entry.ua:
            res.ua_count[entry.ua] += 1
        if entry.status == 404:
            res.notfound_by_ip[entry.ip] += 1

        dt = _parse_time(entry.time)
        if dt:
            if res.time_first is None or dt < res.time_first:
                res.time_first = dt
            if res.time_last is None or dt > res.time_last:
                res.time_last = dt

        req_text = f"{entry.method} {entry.path} HTTP/1.1"
        req_decoded = f"{entry.method} {unquote_plus(entry.path)} HTTP/1.1"
        matched: set[str] = set()
        for rule in RULES:
            candidates = (entry.ua,) if rule.scope == "ua" else (req_text, req_decoded)
            if not any(rule.pattern.search(c) for c in candidates if c):
                continue
            if rule.not_pattern is not None and any(
                    rule.not_pattern.search(c) for c in candidates if c):
                continue  # 命中误报上下文，跳过
            if rule.rid in matched:  # 同一请求不重复计同一条规则
                continue
            matched.add(rule.rid)
            hit = Hit(entry, rule)
            res.hits.append(hit)
            res.category_count[rule.category] += 1
            res.ip_hits[entry.ip].append(hit)
    return res


def score_ip(hits: list[Hit], notfound: int) -> tuple[float, str]:
    """按命中的类型严重度 + 404 噪声强度给 IP 打分。"""
    by_rule: dict[str, str] = {}
    for h in hits:
        by_rule.setdefault(h.rule.rid, h.rule.severity)
    base = sum(SEVERITY_WEIGHT[sev] for sev in by_rule.values())
    repeat = 0.5 * max(0, len(hits) - len(by_rule))
    noise = min(notfound, 60) * 0.5
    score = base + repeat + noise
    if any(h.rule.severity == "critical" for h in hits) and score >= 40:
        level = "critical"
    elif score >= 60:
        level = "high"
    elif score >= 25:
        level = "medium"
    else:
        level = "low"
    return round(score, 1), level


def build_ip_table(res: Analysis, top: int) -> list[dict]:
    rows = []
    for ip, hits in res.ip_hits.items():
        score, level = score_ip(hits, res.notfound_by_ip.get(ip, 0))
        cats = sorted({h.rule.category for h in hits})
        worst = max((h.rule.severity for h in hits), key=lambda s: SEVERITY_ORDER[s])
        rows.append({
            "ip": ip,
            "score": score,
            "level": level,
            "hits": len(hits),
            "categories": cats,
            "worst": worst,
            "notfound": res.notfound_by_ip.get(ip, 0),
        })
    rows.sort(key=lambda r: (-r["score"], -r["hits"]))
    return rows[:top]


def _short_time(raw: str) -> str:
    """08/Dec/2026:11:20:45 +0800 → 08/Dec 11:20:45"""
    m = re.match(r"^(\d{2}/\w{3})/\d{4}:(\d{2}:\d{2}:\d{2})", raw)
    return f"{m.group(1)} {m.group(2)}" if m else raw


def build_markers(res: Analysis, limit: int) -> list[dict]:
    rows = []
    for hit in res.hits:
        entry = hit.entry
        rows.append({
            "ip": entry.ip,
            "time": entry.time,
            "time_short": _short_time(entry.time),
            "method": entry.method,
            "path": entry.path,
            "status": entry.status,
            "category": hit.rule.category,
            "severity": hit.rule.severity,
            "rule": hit.rule.desc,
            "status_label": _status_label(entry.status),
        })
    rows.sort(key=lambda r: (-SEVERITY_ORDER[r["severity"]], r["ip"]))
    seen: set[tuple] = set()
    per_ip: Counter = Counter()
    uniq = []
    for row in rows:
        key = (row["ip"], row["path"], row["category"])
        if key in seen or per_ip[row["ip"]] >= 4:  # 每 IP 最多 4 条，保证样本多样性
            continue
        seen.add(key)
        per_ip[row["ip"]] += 1
        uniq.append(row)
    return uniq[:limit]


def _status_label(status: int) -> str:
    return {
        200: "OK", 201: "Created", 204: "NoContent",
        301: "Moved", 302: "Found", 400: "BadReq", 401: "Unauth",
        403: "Forbidden", 404: "NotFound", 500: "Error",
    }.get(status, str(status))


# --------------------------------------------------------------------------
# 终端输出
# --------------------------------------------------------------------------

ANSI = {
    "reset": "\033[0m", "dim": "\033[2m", "bold": "\033[1m",
    "red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m",
    "blue": "\033[36m", "magenta": "\033[35m",
}
LEVEL_COLOR = {"critical": "magenta", "high": "red", "medium": "yellow", "low": "blue"}


def _w(text: str) -> int:
    """粗略显示宽度：CJK 记 2 列。"""
    import unicodedata
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def pad(text: str, width: int, align: str = "left") -> str:
    text = str(text)
    gap = max(0, width - _w(text))
    return text + " " * gap if align == "left" else " " * gap + text


def colorize(text: str, color: str | None, enabled: bool) -> str:
    if not color or not enabled:
        return text
    return f"{ANSI[color]}{text}{ANSI['reset']}"


def print_report(res: Analysis, args, use_color: bool) -> None:
    ca = lambda s, c: colorize(s, c, use_color)
    st = lambda s: ca(s, "bold")

    print()
    print(st("  loghunter") + ca(f"  v{__version__}  ·  {res.total} 行", "dim"))
    print("  " + ca("─" * 62, "dim"))

    if res.time_first and res.time_last:
        span = f"{res.time_first:%Y-%m-%d %H:%M} → {res.time_last:%Y-%m-%d %H:%M}"
    else:
        span = "时间信息不可用"
    print(f"  {ca(pad('日志时间范围', 16), 'dim')}{span}")
    print(f"  {ca(pad('可疑请求', 16), 'dim')}{len(res.hits)}")
    print(f"  {ca(pad('命中攻击类型', 16), 'dim')}{len(res.category_count)}")
    print()

    # 攻击类型分布
    if res.category_count:
        print("  " + st("攻击类型分布"))
        print("  " + ca("─" * 62, "dim"))
        total = sum(res.category_count.values())
        for cat, cnt in res.category_count.most_common():
            bar_len = int(round(cnt / total * 34)) or (1 if cnt else 0)
            level = max((h.rule.severity for h in res.hits if h.rule.category == cat),
                        key=lambda s: SEVERITY_ORDER[s])
            bar = ca("█" * bar_len, LEVEL_COLOR[level])
            print(f"  {pad(cat, 18)}{bar} {cnt}")
        print()

    # IP 排行
    rows = build_ip_table(res, args.top)
    if rows:
        print("  " + st(f"可疑来源 IP（Top {len(rows)}）"))
        print("  " + ca("─" * 62, "dim"))
        header = (f"  {pad('IP', 17)}{pad('风险分', 8)}{pad('级别', 9)}"
                  f"{pad('命中', 6)}{pad('404', 6)}攻击类型")
        print(ca(header, "dim"))
        for r in rows:
            line = (
                f"  {pad(r['ip'], 17)}"
                f"{pad(r['score'], 8)}"
                f"{ca(pad(r['level'], 9), LEVEL_COLOR[r['level']])}"
                f"{pad(r['hits'], 6)}"
                f"{pad(r['notfound'], 6)}"
                f"{', '.join(r['categories'])}"
            )
            print(line)
        print()

    # 样本
    samples = build_markers(res, args.sample)
    if samples:
        print("  " + st(f"命中样本（{len(samples)} 条，已去重）"))
        print("  " + ca("─" * 62, "dim"))
        for s in samples:
            sev = ca(pad(s["severity"], 9), LEVEL_COLOR[s["severity"]])
            path = s["path"]
            if len(path) > 52:
                path = path[:49] + "..."
            print(f"  {sev}{pad(s['category'], 18)}{pad(s['ip'], 17)}{s['method']} {path}")
        print()

    if res.notfound_by_ip and not res.ip_hits:
        print(ca("  [!] 未命中规则，但存在 404 噪声，可能只是抓虫或健康检查。", "yellow"))
        print()


# --------------------------------------------------------------------------
# JSON 输出
# --------------------------------------------------------------------------

def to_json(res: Analysis, args) -> dict:
    ip_rows = build_ip_table(res, args.top)
    return {
        "tool": "loghunter",
        "version": __version__,
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "window": {
            "first": res.time_first.isoformat() if res.time_first else None,
            "last": res.time_last.isoformat() if res.time_last else None,
        },
        "summary": {
            "lines": res.total,
            "suspicious_requests": len(res.hits),
            "categories": dict(res.category_count),
            "status_codes": {str(k): v for k, v in sorted(res.status_count.items())},
        },
        "top_ips": ip_rows,
        "samples": build_markers(res, args.sample),
    }


# --------------------------------------------------------------------------
# HTML 报告
# --------------------------------------------------------------------------

STYLE = """<style>
:root{
  --bg:#0d1117; --panel:#161b22; --line:#30363d; --text:#e6edf3; --muted:#8b949e;
  --crit:#ff7b72; --high:#f0883e; --med:#d29922; --low:#58a6ff; --ok:#3fb950; --accent:#bc8cff;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
  font:14px/1.65 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif;}
.wrap{max-width:1080px;margin:0 auto;padding:40px 24px 72px}
header{border-bottom:1px solid var(--line);padding-bottom:22px;margin-bottom:28px}
.eyebrow{color:var(--accent);font-size:12px;letter-spacing:.16em;text-transform:uppercase}
h1{font-size:28px;margin:8px 0 6px;font-weight:600}
.sub{color:var(--muted);font-size:13px}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:34px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px 18px}
.card .k{color:var(--muted);font-size:12px;letter-spacing:.04em}
.card .v{font-size:26px;font-weight:600;margin-top:6px}
.card .v.crit{color:var(--crit)} .card .v.high{color:var(--high)}
.card .v.ok{color:var(--ok)}
h2{font-size:16px;font-weight:600;margin:34px 0 12px;display:flex;align-items:center;gap:10px}
h2::before{content:"";width:3px;height:15px;background:var(--accent);border-radius:2px}
table{width:100%;border-collapse:collapse;background:var(--panel);
  border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:10px 14px;text-align:left;border-bottom:1px solid var(--line);font-size:13px}
th{color:var(--muted);font-weight:500;font-size:12px;letter-spacing:.04em;background:#1c2129}
tr:last-child td{border-bottom:none}
td.mono,code{font-family:"Cascadia Code",Consolas,monospace;font-size:12.5px}
code{background:#1c2129;padding:2px 6px;border-radius:4px;color:#79c0ff}
.pill{display:inline-block;padding:2px 9px;border-radius:20px;font-size:11px;
  border:1px solid;line-height:1.7}
.pill.critical{color:var(--crit);border-color:#5c2b29;background:#2d1517}
.pill.high{color:var(--high);border-color:#5c3b1a;background:#2d1f11}
.pill.medium{color:var(--med);border-color:#5c4813;background:#2d2410}
.pill.low{color:var(--low);border-color:#1f3a5c;background:#111d2d}
.bars{display:flex;flex-direction:column;gap:9px}
.bar-row{display:grid;grid-template-columns:150px 1fr 44px;align-items:center;gap:12px;font-size:13px}
.bar-track{background:#1c2129;border-radius:6px;height:20px;overflow:hidden}
.bar-fill{height:100%;border-radius:6px;
  background:linear-gradient(90deg,rgba(188,140,255,.75),var(--accent))}
.bar-row .n{color:var(--muted);text-align:right}
.note{color:var(--muted);font-size:12.5px;margin-top:10px}
footer{margin-top:52px;padding-top:20px;border-top:1px solid var(--line);
  color:var(--muted);font-size:12px;display:flex;justify-content:space-between}
@media(max-width:760px){.cards{grid-template-columns:repeat(2,1fr)}
  .bar-row{grid-template-columns:110px 1fr 36px}}
</style>"""


def esc(x) -> str:
    return html.escape(str(x), quote=True)


def render_html(res: Analysis, args, files: list[Path]) -> str:
    cats = res.category_count
    top_rows = build_ip_table(res, args.top)
    samples = build_markers(res, args.sample)
    crit_ips = sum(1 for r in top_rows if r["level"] in ("critical", "high"))
    now = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    if res.time_first and res.time_last:
        span = f"{res.time_first:%Y-%m-%d %H:%M} — {res.time_last:%Y-%m-%d %H:%M}"
    else:
        span = "时间信息不可用"

    out: list[str] = []
    a = out.append
    a("<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>")
    a("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    a("<title>loghunter · Web 访问日志攻击分析报告</title>")
    a(STYLE)
    a("</head><body><div class='wrap'>")

    # header
    a("<header><div class='eyebrow'>WEBSERVER LOG TRIAGE</div>")
    a("<h1>访问日志攻击分析报告</h1>")
    a(f"<div class='sub'>数据源：{esc(', '.join(p.name for p in files))} "
      f"· 日志时间范围：{esc(span)} · 生成于 {esc(now)}</div></header>")

    # cards
    a("<div class='cards'>")
    a(f"<div class='card'><div class='k'>分析日志行数</div><div class='v'>{res.total}</div></div>")
    a(f"<div class='card'><div class='k'>可疑请求</div>"
      f"<div class='v high'>{len(res.hits)}</div></div>")
    a(f"<div class='card'><div class='k'>高风险来源 IP</div>"
      f"<div class='v crit'>{crit_ips}</div></div>")
    a(f"<div class='card'><div class='k'>命中攻击类型</div>"
      f"<div class='v'>{len(cats)}</div></div>")
    a("</div>")

    # category bars
    a("<h2>攻击类型分布</h2>")
    if cats:
        total = sum(cats.values())
        a("<div class='bars'>")
        for cat, cnt in cats.most_common():
            pct = cnt / total * 100
            a(f"<div class='bar-row'><div>{esc(cat)}</div>"
              f"<div class='bar-track'><div class='bar-fill' style='width:{pct:.1f}%'></div></div>"
              f"<div class='n'>{cnt}</div></div>")
        a("</div>")
    else:
        a("<div class='note'>未命中任何规则。</div>")

    # IP table
    a("<h2>可疑来源 IP 排行</h2>")
    if top_rows:
        a("<table><thead><tr><th>来源 IP</th><th>风险分</th><th>级别</th>"
          "<th>命中次数</th><th>404 次数</th><th>攻击类型</th></tr></thead><tbody>")
        for r in top_rows:
            a(f"<tr><td class='mono'>{esc(r['ip'])}</td>"
              f"<td>{r['score']}</td>"
              f"<td><span class='pill {esc(r['level'])}'>{esc(r['level'])}</span></td>"
              f"<td>{r['hits']}</td><td>{r['notfound']}</td>"
              f"<td>{esc('、'.join(r['categories']))}</td></tr>")
        a("</tbody></table>")
        a("<div class='note'>风险分 = 命中类型严重度之和 + 重复命中加成 + 404 噪声，"
          "仅用于排序参考，不代表真实威胁定级。</div>")
    else:
        a("<div class='note'>没有检测到可疑来源。</div>")

    # samples
    a("<h2>命中样本</h2>")
    if samples:
        a("<table><thead><tr><th>时间</th><th>来源 IP</th><th>请求</th>"
          "<th>状态</th><th>类型</th><th>触发规则</th></tr></thead><tbody>")
        for s in samples:
            path = s["path"]
            if len(path) > 64:
                path = path[:61] + "..."
            a(f"<tr><td class='mono'>{esc(s['time_short'])}</td>"
              f"<td class='mono'>{esc(s['ip'])}</td>"
              f"<td class='mono'><code>{esc(s['method'])} {esc(path)}</code></td>"
              f"<td>{s['status']} {esc(s['status_label'])}</td>"
              f"<td><span class='pill {esc(s['severity'])}'>{esc(s['category'])}</span></td>"
              f"<td>{esc(s['rule'])}</td></tr>")
        a("</tbody></table>")
    else:
        a("<div class='note'>没有样本。</div>")

    a(f"<footer><div>loghunter v{__version__} · 规则命中为启发式判断，"
      f"需人工复核</div><div>生成于 {esc(now)}</div></footer>")
    a("</div></body></html>")
    return "".join(out)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def expand_inputs(raw: list[str]) -> list[Path]:
    paths: list[Path] = []
    for item in raw:
        p = Path(item)
        if p.is_dir():
            paths.extend(sorted(x for x in p.iterdir() if x.is_file()))
        elif p.is_file():
            paths.append(p)
        else:
            print(f"[!] 找不到文件：{item}", file=sys.stderr)
    return paths


def _force_utf8() -> None:
    """Windows 控制台默认可能是 GBK/CP950，强制切 UTF-8 避免中文输出崩溃。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


def main(argv: list[str] | None = None) -> int:
    _force_utf8()
    ap = argparse.ArgumentParser(
        prog="loghunter",
        description="从 Web 访问日志中识别可疑请求，输出终端摘要 / JSON / HTML 报告。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  python loghunter.py access.log\n"
               "  python loghunter.py access.log -o report.html --top 20\n"
               "  python loghunter.py /var/log/nginx/ --json out.json",
    )
    ap.add_argument("logs", nargs="+", help="access.log 文件或包含日志的目录")
    ap.add_argument("-o", "--output", default="loghunter-report.html",
                    help="HTML 报告输出路径（默认 loghunter-report.html）")
    ap.add_argument("--json", metavar="PATH", help="额外导出 JSON 结果")
    ap.add_argument("--format", choices=["text", "html", "both"], default="both",
                    help="输出形式（默认 both：终端摘要 + HTML）")
    ap.add_argument("--top", type=int, default=10, help="IP 排行条数（默认 10）")
    ap.add_argument("--sample", type=int, default=15, help="样本条数（默认 15）")
    ap.add_argument("--no-color", action="store_true", help="关闭终端颜色")
    ap.add_argument("-v", "--version", action="version", version=f"loghunter {__version__}")
    args = ap.parse_args(argv)

    files = expand_inputs(args.logs)
    if not files:
        print("[!] 没有可读取的日志文件。", file=sys.stderr)
        return 2

    res = analyze(files)
    if res.total == 0:
        print("[!] 没有解析出任何日志行，请检查日志格式是否为 combined。", file=sys.stderr)
        return 2

    use_color = (not args.no_color) and sys.stdout.isatty()
    if args.format in ("text", "both"):
        print_report(res, args, use_color)
    if args.format in ("html", "both"):
        out = Path(args.output)
        if out.parent and not out.parent.exists():
            out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(render_html(res, args, files), encoding="utf-8")
        print(f"  HTML 报告已写入：{out.resolve()}")
        print()
    if args.json:
        jp = Path(args.json)
        if jp.parent and not jp.parent.exists():
            jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(json.dumps(to_json(res, args), ensure_ascii=False, indent=2),
                      encoding="utf-8")
        print(f"  JSON 结果已写入：{jp.resolve()}")
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
