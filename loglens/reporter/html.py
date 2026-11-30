"""HTML report generator with inline CSS/JS (self-contained)."""

from __future__ import annotations

from datetime import datetime
from html import escape

from loglens.analyzer import AnalysisResult


def generate_html(result: AnalysisResult) -> str:
    """Generate a self-contained HTML analysis report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Summary card data
    summary_cards = _build_summary_cards(result)

    # Groups HTML
    groups_html = _build_groups_html(result)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>LogLens Analysis Report</title>
<style>
  {{reset, base, layout}}
  :root {{
    --bg: #0d1117;
    --bg-card: #161b22;
    --bg-hover: #1c2128;
    --border: #30363d;
    --text: #e6edf3;
    --text-muted: #8b949e;
    --accent: #58a6ff;
    --green: #3fb950;
    --yellow: #d29922;
    --red: #f85149;
    --orange: #db6d28;
    --purple: #bc8cff;
  }}
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.6;
    padding: 24px;
  }}
  .container {{ max-width: 960px; margin: 0 auto; }}
  h1 {{ font-size: 1.8rem; margin-bottom: 4px; }}
  h2 {{ font-size: 1.4rem; margin: 32px 0 16px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }}
  h3 {{ font-size: 1.1rem; margin-bottom: 8px; }}
  .subtitle {{ color: var(--text-muted); font-size: 0.9rem; margin-bottom: 24px; }}
  .meta {{ color: var(--text-muted); font-size: 0.85rem; margin-bottom: 32px; }}

  /* Summary cards */
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 32px; }}
  .card {{
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
  }}
  .card .label {{ font-size: 0.8rem; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.05em; }}
  .card .value {{ font-size: 2rem; font-weight: 700; margin-top: 4px; }}
  .card .value.red {{ color: var(--red); }}
  .card .value.yellow {{ color: var(--yellow); }}
  .card .value.green {{ color: var(--green); }}
  .card .value.blue {{ color: var(--accent); }}

  /* Noise bar */
  .noise-bar {{
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
    margin-bottom: 32px;
  }}
  .noise-bar .bar {{
    height: 8px;
    background: var(--border);
    border-radius: 4px;
    overflow: hidden;
    margin-top: 8px;
  }}
  .noise-bar .bar-fill {{
    height: 100%;
    background: linear-gradient(90deg, var(--red), var(--yellow));
    border-radius: 4px;
    transition: width 0.3s;
  }}

  /* Group accordion */
  .group {{
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    margin-bottom: 8px;
    overflow: hidden;
  }}
  .group-header {{
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 14px 16px;
    cursor: pointer;
    user-select: none;
    transition: background 0.15s;
  }}
  .group-header:hover {{ background: var(--bg-hover); }}
  .group-number {{
    width: 28px; height: 28px;
    border-radius: 50%;
    background: var(--accent);
    color: #fff;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 0.75rem;
    font-weight: 700;
    flex-shrink: 0;
  }}
  .group-number.sev-error {{ background: var(--red); }}
  .group-number.sev-warn {{ background: var(--yellow); }}
  .group-number.sev-fatal {{ background: var(--purple); }}
  .group-template {{
    flex: 1;
    font-family: 'SFMono-Regular', 'Menlo', 'Consolas', monospace;
    font-size: 0.85rem;
    word-break: break-all;
  }}
  .group-meta {{
    display: flex;
    align-items: center;
    gap: 12px;
    flex-shrink: 0;
  }}
  .group-count {{
    font-weight: 600;
    font-size: 0.9rem;
    color: var(--accent);
  }}
  .group-severity {{
    font-size: 0.7rem;
    text-transform: uppercase;
    padding: 2px 6px;
    border-radius: 4px;
    font-weight: 600;
  }}
  .sev-error {{ color: var(--red); border: 1px solid var(--red); }}
  .sev-warn {{ color: var(--yellow); border: 1px solid var(--yellow); }}
  .sev-info {{ color: var(--green); border: 1px solid var(--green); }}
  .sev-fatal {{ color: var(--purple); border: 1px solid var(--purple); }}
  .group-score {{
    font-size: 0.75rem;
    color: var(--text-muted);
    flex-shrink: 0;
  }}
  .group-arrow {{
    flex-shrink: 0;
    transition: transform 0.2s;
    color: var(--text-muted);
  }}
  .group.open .group-arrow {{ transform: rotate(90deg); }}
  .group-body {{
    display: none;
    padding: 0 16px 16px;
    border-top: 1px solid var(--border);
  }}
  .group.open .group-body {{ display: block; }}

  .group-body table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 0.85rem;
    margin-top: 12px;
  }}
  .group-body th, .group-body td {{
    padding: 6px 8px;
    text-align: left;
    border-bottom: 1px solid var(--border);
  }}
  .group-body th {{ color: var(--text-muted); font-weight: 500; font-size: 0.75rem; text-transform: uppercase; }}

  .sample-box {{
    background: #0d1117;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 12px;
    margin-top: 12px;
    font-family: 'SFMono-Regular', 'Menlo', 'Consolas', monospace;
    font-size: 0.8rem;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 200px;
    overflow: auto;
  }}
  .tags {{ display: flex; gap: 4px; flex-wrap: wrap; }}
  .tag {{
    font-size: 0.7rem;
    padding: 1px 6px;
    border-radius: 4px;
    background: rgba(88, 166, 255, 0.15);
    color: var(--accent);
    border: 1px solid rgba(88, 166, 255, 0.3);
  }}
  .copy-btn {{
    background: none;
    border: 1px solid var(--border);
    color: var(--text-muted);
    padding: 4px 10px;
    border-radius: 4px;
    cursor: pointer;
    font-size: 0.75rem;
    float: right;
  }}
  .copy-btn:hover {{ background: var(--bg-hover); color: var(--text); }}

  /* Top issues list */
  .top-list {{
    list-style: none;
    margin-bottom: 24px;
  }}
  .top-list li {{
    padding: 8px 12px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 0.9rem;
  }}
  .top-list li:first-child {{ border-top: 1px solid var(--border); }}
  .top-rank {{
    width: 24px; height: 24px;
    border-radius: 50%;
    background: var(--border);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 0.7rem;
    font-weight: 700;
    flex-shrink: 0;
  }}
  .top-rank.r1 {{ background: var(--red); }}
  .top-rank.r2 {{ background: var(--orange); }}
  .top-rank.r3 {{ background: var(--yellow); }}
  .footer {{
    margin-top: 48px;
    text-align: center;
    color: var(--text-muted);
    font-size: 0.8rem;
    border-top: 1px solid var(--border);
    padding-top: 24px;
  }}
</style>
</head>
<body>
<div class="container">

<h1>🔍 LogLens Analysis Report</h1>
<div class="subtitle">Automated log clustering &amp; error group detection</div>
<div class="meta">
  Generated: {escape(now)} &middot;
  Sources: {escape(', '.join(result.sources))}
</div>

<!-- Summary Cards -->
<div class="cards">
  <div class="card">
    <div class="label">Total Events</div>
    <div class="value blue">{result.total_events}</div>
  </div>
  <div class="card">
    <div class="label">Error Events</div>
    <div class="value red">{result.error_events}</div>
  </div>
  <div class="card">
    <div class="label">Error Groups</div>
    <div class="value yellow">{result.group_count}</div>
  </div>
  <div class="card">
    <div class="label">Top Issue (count)</div>
    <div class="value green">{result.groups[0].count if result.groups else 0}</div>
  </div>
</div>

<!-- Noise Concentration -->
<div class="noise-bar">
  <strong>Noise Concentration</strong>
  <span style="float:right;color:var(--text-muted);font-size:0.85rem;">
    Top 3 groups account for <strong>{result.noise_ratio * 100:.1f}%</strong> of all events
  </span>
  <div class="bar">
    <div class="bar-fill" style="width:{result.noise_ratio * 100:.1f}%"></div>
  </div>
</div>

<!-- Top Issues -->
<h2>Top Issues</h2>
<ol class="top-list">
  {_build_top_issues_html(result)}
</ol>

<!-- All Groups -->
<h2>Error Groups</h2>
{groups_html}

<div class="footer">
  Report generated by <a href="https://github.com/LogEnd/loglens" style="color:var(--accent);">LogLens</a> &mdash; Turn noisy logs into actionable error clusters
</div>

</div><!-- /container -->

<script>
document.querySelectorAll('.group-header').forEach(header => {{
  header.addEventListener('click', () => {{
    const group = header.parentElement;
    group.classList.toggle('open');
  }});
}});

document.querySelectorAll('.copy-btn').forEach(btn => {{
  btn.addEventListener('click', (e) => {{
    e.stopPropagation();
    const group = btn.closest('.group');
    const sample = group.querySelector('.sample-box');
    if (sample) {{
      navigator.clipboard.writeText(sample.textContent).then(() => {{
        const orig = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(() => {{ btn.textContent = orig; }}, 1500);
      }});
    }}
  }});
}});
</script>
</body>
</html>"""
    return html


def _build_summary_cards(result: AnalysisResult) -> str:
    """Build summary stat cards HTML."""
    return ""


def _build_top_issues_html(result: AnalysisResult) -> str:
    """Build top issues list HTML."""
    parts = []
    for i, group in enumerate(result.groups[:10], 1):
        rank_class = f"r{i}" if i <= 3 else ""
        parts.append(
            f'<li><span class="top-rank {rank_class}">{i}</span> '
            f'<code>{escape(group.template[:120])}</code> '
            f'<span style="margin-left:auto;color:var(--accent);font-weight:600;">{group.count}x</span></li>'
        )
    return "\n".join(parts)


def _build_groups_html(result: AnalysisResult) -> str:
    """Build detailed group accordion HTML."""
    parts = []
    for i, group in enumerate(result.groups, 1):
        sev_lower = group.severity.lower()
        # Determine group number color class
        num_class = "sev-error"
        if sev_lower in ("warn", "warning"):
            num_class = "sev-warn"
        elif sev_lower in ("info", "debug", "trace"):
            num_class = "sev-info"
        elif sev_lower in ("fatal", "panic", "critical"):
            num_class = "sev-fatal"

        sev_class = f"sev-{sev_lower}" if sev_lower in ("error", "warn", "info", "fatal") else "sev-info"
        tags_html = "".join(f'<span class="tag">{escape(t)}</span>' for t in group.tags)
        prop = group.count / max(result.total_events, 1) * 100

        first_seen = group.first_seen.strftime("%Y-%m-%d %H:%M:%S") if group.first_seen else "-"
        last_seen = group.last_seen.strftime("%Y-%m-%d %H:%M:%S") if group.last_seen else "-"

        parts.append(f"""
<div class="group">
  <div class="group-header">
    <span class="group-number {num_class}">{i}</span>
    <span class="group-template">{escape(group.template[:150])}</span>
    <div class="group-meta">
      <span class="group-count">{group.count}</span>
      <span class="group-severity {sev_class}">{group.severity}</span>
      <span class="group-score">P{group.priority_score:.2f}</span>
    </div>
    <span class="group-arrow">&#9654;</span>
  </div>
  <div class="group-body">
    <table>
      <tr><th>Property</th><th>Value</th></tr>
      <tr><td>First Seen</td><td>{escape(first_seen)}</td></tr>
      <tr><td>Last Seen</td><td>{escape(last_seen)}</td></tr>
      <tr><td>Proportion</td><td>{prop:.1f}%</td></tr>
      <tr><td>Priority Score</td><td>{group.priority_score:.2f}</td></tr>
      <tr><td>Tags</td><td><div class="tags">{tags_html or '-'}</div></td></tr>
    </table>
    <button class="copy-btn">Copy Sample</button>
    <div class="sample-box">{escape(group.sample[:600])}</div>
  </div>
</div>""")
    return "\n".join(parts)