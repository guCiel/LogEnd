# LogLens — Turn noisy logs into actionable error clusters

```
10,000 lines of noise → 12 actionable error groups
```

**LogLens** is a CLI tool that automatically analyzes log files, detects similar errors, clusters them by template, and produces a clear summary. It helps developers, SREs, and test engineers quickly understand what's wrong without reading thousands of log lines.

## Before & After

**Before**: Thousands of raw log lines, mixed errors, repetitive noise
```text
ERROR payment timeout for user 123 order 999
ERROR payment timeout for user 456 order 1000
ERROR payment timeout for user 789 order 1001
ERROR redis connection refused at 198.51.100.2:6379
ERROR redis connection refused at 198.51.100.3:6379
```

**After**: A clean, actionable report
```text
12 error groups from 834 error events
 Top 3 groups account for 61.1% of events

Top Issues:
1. payment timeout for user <NUM> order <NUM>          (312x)
2. redis connection refused at <IP>:<NUM>               (87x)
3. ValueError: invalid id                               (21x)
```

## Quick Start

```bash
# Install
pip install loglens

# Analyze a log file (auto-detects format)
loglens analyze app.log

# Generate HTML report
loglens analyze app.log -o report.html --format-output html

# Analyze multiple files
loglens analyze logs/*.log --output summary.md

# Use stdin
tail -100 app.log | loglens analyze --stdin

# Aggressive normalization (merges more similar lines)
loglens analyze app.log --aggressive
```

## Supported Log Formats

LogLens supports all mainstream log formats out of the box — it **auto-detects** the format by sampling the first few lines, so you rarely need to specify `-f` manually.

| # | Format | Common Users | Auto-Detect | Manually | 示例 |
|---|--------|-------------|:-----------:|:--------:|------|
| 1 | **Plain text** | 通用、自定义日志 | ✅ default | `-f plain` | `2026-07-09 10:00:01 ERROR payment timeout for user 123` |
| 2 | **JSON / JSONL / NDJSON** | 结构化日志、ELK、微服务 | ✅ `.json/.jsonl/.ndjson` | `-f json` | `{"level":"error","msg":"connection refused","host":"192.0.2.1"}` |
| 3 | **Logfmt** (key=value) | Go 应用、Prometheus、K8s 生态 | ✅ by content | `-f logfmt` | `level=error msg="timeout" user_id=123 duration=5000ms` |
| 4 | **Apache / Nginx Combined** | Web 服务器、CDN、反向代理 | ✅ by content | `-f apache` | `192.0.2.1 - - [10/Jul/2026:10:00:01 +0800] "GET /api HTTP/1.1" 500 89 "https://r" "Mozilla/5.0"` |
| 5 | **Syslog (RFC 3164)** | Linux 系统日志、网络设备、Docker | ✅ by content | `-f syslog` | `<134>Jul  9 10:00:01 myhost sshd[123]: Authentication failure for demo-user from 192.0.2.1` |
| 6 | **Glog** | Kubernetes 组件 (kubelet, scheduler, controller-manager) | ✅ by content | `-f glog` | `E0709 10:00:02.654321   12345 controller.go:50] Failed to sync resource` |
| 7 | **Multi-line stack traces** | Python/Go/Java 崩溃日志 | ✅ (plain) | — | `Traceback (most recent call last):\n  File "app.py", line 10\n    main()\nValueError: invalid id` |

> **Tip**: 直接运行 `loglens analyze your.log` 即可，工具会自动识别格式。如果自动检测不准确，用 `-f` 指定即可。

## Features

### 1. Log Reading & Event Parsing

Seamlessly reads all mainstream log formats — plain text, JSON, logfmt, Apache/Nginx, syslog, glog, and multi-line stack traces. Auto-detection works by sampling file content, no config needed.

### 2. Smart Error Detection

- **Parameter normalization** — replaces IDs, IPs, timestamps, numbers, UUIDs, and file paths with placeholders
- **Stack trace grouping** — multi-line tracebacks and panics are treated as single events
- **Severity detection** — automatically identifies FATAL, PANIC, ERROR, WARN, INFO, DEBUG, TRACE levels

### 3. Template Clustering

Groups similar log lines into a single "template" so you see patterns, not duplicates:

```text
ERROR payment timeout for user 123 order 999
ERROR payment timeout for user 456 order 1000
→ "payment timeout for user <NUM> order <NUM>" (2x)
```

### 4. Priority Ranking

Each error group gets a score based on:
- **Frequency** — how often it occurs
- **Severity** — FATAL > ERROR > WARN
- **Recency** — still happening now?
- **Time span** — how long it's persisted

### 5. Report Generation

| Format | Use Case |
|--------|----------|
| Text | Terminal output, quick glance |
| Markdown | GitHub issues, Slack, CI output |
| HTML | Self-contained report with collapsible groups, copy buttons, summary cards |

## Usage

```text
usage: loglens [-h] [--version] {analyze,serve} ...

Turn noisy logs into actionable error clusters.

positional arguments:
  {analyze,serve}
    analyze        Analyze log files and generate a report
    serve          Start local web viewer for a report (coming soon)

options:
  -h, --help       show this help message and exit
  --version        show program's version number and exit
```

### analyze

```text
loglens analyze [files ...] [-f FORMAT] [-o OUTPUT]
                [--format-output {markdown,html,text}]
                [--stdin] [--aggressive] [-n TOP]

  files                   Log files to analyze
  -f, --format            Log format: auto, plain, json, logfmt, apache, syslog, glog (default: auto)
  -o, --output            Output file path (default: stdout)
  --format-output         Report format: markdown, html, text (default: markdown)
  --stdin                 Read from stdin
  --aggressive            Use aggressive normalization
  -n, --top               Show top N groups in console summary
```

## Examples

### Auto-detect (no format flag needed)

```bash
loglens analyze app.log              # plain text, auto-detected
loglens analyze app.jsonl            # JSON, auto-detected by .jsonl extension
loglens analyze access.log           # Apache/Nginx, auto-detected by content
kubectl logs pod | loglens analyze --stdin  # glog from K8s, auto-detected
```

### Specify format explicitly

```bash
loglens analyze app.log -f json                          # force JSON parsing
loglens analyze app.log -f logfmt -o report.html --format-output html   # logfmt → HTML report
cat syslog.txt | loglens analyze --stdin -f syslog        # syslog from stdin
loglens analyze /var/log/nginx/access.log -f apache       # web server logs
kubectl logs kube-system/kube-scheduler | loglens analyze --stdin -f glog -o report.html --format-output html
```

## How It Works

```
┌──────────┐    ┌──────────┐    ┌────────────┐    ┌───────────┐    ┌───────────┐
│  Reader  │ →  │ Splitter │ →  │ Normalizer │ →  │ Clusterer │ →  │  Reporter │
│ (files,  │    │ (multi-  │    │ (replace   │    │ (group by  │    │ (text,    │
│  stdin)  │    │  line)   │    │  params)   │    │  template) │    │  md, html)│
└──────────┘    └──────────┘    └────────────┘    └───────────┘    └───────────┘
```

1. **Read**: Reads log files or stdin
2. **Split**: Detects multi-line events (stack traces, panics)
3. **Normalize**: Replaces dynamic values (IDs, IPs, timestamps) with `<PLACEHOLDER>`
4. **Cluster**: Groups events with the same normalized template
5. **Report**: Generates prioritized summary

## Why LogLens?

This tool is for anyone who has ever had to read through thousands of log lines to find one real problem.

### Who it's for

- **Backend developers** — quickly find errors after deployment
- **SREs / DevOps** — prioritize incidents from log noise
- **Test engineers** — understand test failures faster
- **On-call engineers** — triage production issues efficiently

### When to use it

- Post-deployment regression analysis
- Test failure root cause
- Production incident triage
- Sharing error summaries with your team

## Future Roadmap

- [ ] Custom normalization rules (ignore patterns, regex templates)
- [ ] Report comparison (pre/post release diff)
- [ ] Timeline visualization
- [ ] SARIF / CI artifact output
- [ ] AI-powered root cause tagging

## Development

```bash
git clone https://github.com/LogEnd/loglens.git
cd loglens
python -m venv .venv
source .venv/bin/activate
pip install -e .
pytest tests/
```

## License

MIT