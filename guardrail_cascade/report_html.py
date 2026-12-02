"""Render the evidence ledger summary as a standalone HTML report.

``report --json`` hands a dashboard the raw numbers; this is the human-readable
companion the roadmap called for. :func:`html_report` turns a ledger into one
self-contained HTML page: the block rates per tier, the tier-two cost incurred
and saved, the latency percentiles, the shadow agreement rate, the chain
validity, and a cumulative cost-saved line across the recorded requests. It
embeds its own CSS and draws the trend as an inline SVG, so the file pulls in no
scripts or fonts and opens offline, which is what lets a review attach it as-is.

The summary numbers come from :meth:`EvidenceLedger.summary`, the same source
the text and JSON reports read, so the three cannot disagree. Every value that
reaches the page is HTML-escaped: a policy name or ledger file path is author
controlled, but this is the one report meant to be published onward.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Callable

from guardrail_cascade.ledger import EvidenceLedger, LedgerSummary


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _cumulative_cost_saved(entries: list[dict]) -> list[float]:
    """Running total of cost_saved after each entry, in append order."""
    running = 0.0
    series = []
    for entry in entries:
        running += float(entry.get("cost_saved", 0.0) or 0.0)
        series.append(running)
    return series


def _sparkline_svg(values: list[float], width: int = 560, height: int = 120, pad: int = 8) -> str:
    """Draw a cumulative series as an inline SVG polyline.

    A run with one point or no spend avoided has nothing to trend, so a caller
    checks ``values`` and shows a note instead of calling this. The y axis is
    scaled to the final (largest, since the series only grows) value, and the
    baseline is the zero line, so the slope reads as the rate money was saved.
    """
    top = values[-1]
    span = len(values) - 1
    usable_w = width - 2 * pad
    usable_h = height - 2 * pad
    points = []
    for i, value in enumerate(values):
        x = pad + usable_w * (i / span)
        y = pad + usable_h * (1.0 - value / top)
        points.append("%.1f,%.1f" % (x, y))
    polyline = " ".join(points)
    baseline_y = pad + usable_h
    return (
        '<svg class="trend" viewBox="0 0 %d %d" role="img" '
        'aria-label="Cumulative tier-two cost saved across recorded requests" '
        'preserveAspectRatio="none">'
        '<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" class="axis" />'
        '<polyline points="%s" class="line" />'
        "</svg>"
    ) % (width, height, pad, baseline_y, width - pad, baseline_y, polyline)


_STYLE = """
:root { color-scheme: light dark; }
body { font-family: system-ui, sans-serif; margin: 0; padding: 2rem; line-height: 1.5; }
h1 { font-size: 1.4rem; margin: 0 0 0.25rem; }
.generated { color: #666; font-size: 0.85rem; margin: 0 0 1.5rem; }
table { border-collapse: collapse; width: 100%; max-width: 640px; margin: 0 0 1.5rem; }
th, td { text-align: left; padding: 0.4rem 0.75rem; border-bottom: 1px solid #ddd; }
th { width: 55%; font-weight: 600; }
td { font-variant-numeric: tabular-nums; }
.ok { color: #1a7f37; font-weight: 600; }
.bad { color: #cf222e; font-weight: 600; }
.trend { width: 100%; max-width: 640px; height: auto; border: 1px solid #ddd; border-radius: 6px; }
.trend .line { fill: none; stroke: #2563eb; stroke-width: 2; }
.trend .axis { stroke: #bbb; stroke-width: 1; }
.note { color: #666; max-width: 640px; }
"""


def _rows(summary: LedgerSummary) -> list[tuple[str, str]]:
    agreement = (
        "%.1f%% over %d probe(s)" % (summary.shadow_agreement_rate * 100.0, summary.shadow_probes)
        if summary.shadow_probes
        else "no probes recorded"
    )
    return [
        ("Requests recorded", "%d" % summary.total),
        ("Allowed", "%d" % summary.allowed),
        ("Blocked by tier 1", "%d" % summary.blocked_by_tier1),
        ("Blocked by tier 2", "%d" % summary.blocked_by_tier2),
        ("Short-circuit rate", "%.1f%%" % (summary.short_circuit_rate * 100.0)),
        ("Tier-two cost incurred", "$%.6f" % summary.cost_incurred),
        ("Tier-two cost saved", "$%.6f" % summary.cost_saved),
        ("Latency p50 / p95", "%.2f ms / %.2f ms" % (summary.latency_p50_ms, summary.latency_p95_ms)),
        ("Shadow agreement", agreement),
    ]


def html_report(ledger_file: str, ledger: EvidenceLedger, *, now: Callable[[], str] = _utc_now_iso) -> str:
    """Render *ledger* as a standalone HTML report page.

    ``ledger_file`` labels where the data came from. ``now`` is injectable so
    tests are deterministic. The chain is verified and shown, since a report
    that hides a broken chain is worse than none; the caller decides what exit
    code a broken chain warrants.
    """
    summary = ledger.summary()
    chain_ok = ledger.verify()
    series = _cumulative_cost_saved(ledger.entries)

    rows = "".join(
        "<tr><th>%s</th><td>%s</td></tr>" % (html.escape(label), html.escape(value)) for label, value in _rows(summary)
    )
    chain_class = "ok" if chain_ok else "bad"
    chain_row = '<tr><th>Ledger chain verifies</th><td class="%s">%s</td></tr>' % (chain_class, chain_ok)

    if len(series) >= 2 and series[-1] > 0.0:
        trend = _sparkline_svg(series)
    elif summary.total == 0:
        trend = '<p class="note">No requests have been recorded in this ledger yet.</p>'
    else:
        trend = (
            '<p class="note">No tier-two spend was avoided over these requests, so there is '
            "no cost-saved trend to plot (every request was escalated, or short-circuits were "
            "shadow-sampled and therefore billed).</p>"
        )

    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8" />\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1" />\n'
        "<title>guardrail-cascade report: %s</title>\n"
        "<style>%s</style>\n"
        "</head>\n"
        "<body>\n"
        "<h1>guardrail-cascade evidence report</h1>\n"
        '<p class="generated">%s &middot; generated %s</p>\n'
        "<table>\n%s%s</table>\n"
        "<h2>Cumulative tier-two cost saved</h2>\n"
        "%s\n"
        "</body>\n"
        "</html>\n"
    ) % (
        html.escape(ledger_file),
        _STYLE,
        html.escape(ledger_file),
        html.escape(now()),
        rows,
        chain_row,
        trend,
    )
