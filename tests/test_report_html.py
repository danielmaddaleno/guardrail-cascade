"""Tests for the standalone HTML ledger report."""

from __future__ import annotations

import io

from guardrail_cascade import cli
from guardrail_cascade.ledger import EvidenceLedger
from guardrail_cascade.report_html import html_report


def run(argv, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    out = io.StringIO()
    monkeypatch.setattr("sys.stdout", out)
    code = cli.main(argv)
    return code, out.getvalue()


def _saved_ledger(path):
    """A ledger where two short-circuited allows each avoided tier-two spend."""
    ledger = EvidenceLedger(path=str(path))
    ledger.append({"allowed": True, "decided_by": "tier1", "action": "ALLOW", "cost_saved": 0.0001})
    ledger.append({"allowed": True, "decided_by": "tier1", "action": "ALLOW", "cost_saved": 0.0002})
    return ledger


def test_report_renders_the_summary_numbers_and_a_trend(tmp_path):
    ledger = _saved_ledger(tmp_path / "run.jsonl")
    page = html_report("run.jsonl", ledger, now=lambda: "2026-01-01T00:00:00+00:00")

    assert page.startswith("<!doctype html>")
    assert "guardrail-cascade evidence report" in page
    assert "generated 2026-01-01T00:00:00+00:00" in page
    # The cost saved across both entries is summed and shown to six places.
    assert "$0.000300" in page
    # Two points of a growing series are plotted as a polyline, not a note.
    assert "<polyline" in page
    assert "no cost-saved trend" not in page


def test_report_marks_a_verifying_chain(tmp_path):
    ledger = _saved_ledger(tmp_path / "run.jsonl")
    page = html_report("run.jsonl", ledger)
    assert 'class="ok">True<' in page


def test_report_marks_a_broken_chain(tmp_path):
    ledger = _saved_ledger(tmp_path / "run.jsonl")
    ledger._entries[0]["action"] = "BLOCK"  # rewrite a hashed field, leave the hash stale
    page = html_report("run.jsonl", ledger)
    assert 'class="bad">False<' in page


def test_report_without_spend_saved_shows_a_note_not_an_empty_plot(tmp_path):
    ledger = EvidenceLedger(path=str(tmp_path / "run.jsonl"))
    # Every request escalated, so nothing was saved: there is no trend to draw.
    ledger.append({"allowed": False, "decided_by": "tier2", "action": "BLOCK", "cost_saved": 0.0})
    page = html_report("run.jsonl", ledger)
    assert "no cost-saved trend" in page
    assert "<polyline" not in page


def test_report_on_an_empty_ledger_says_so(tmp_path):
    ledger = EvidenceLedger(path=str(tmp_path / "run.jsonl"))
    page = html_report("run.jsonl", ledger)
    assert "No requests have been recorded" in page
    assert "<polyline" not in page


def test_report_escapes_the_ledger_file_label(tmp_path):
    ledger = _saved_ledger(tmp_path / "run.jsonl")
    page = html_report("x<y>&z.jsonl", ledger)
    assert "x&lt;y&gt;&amp;z.jsonl" in page
    assert "x<y>&z.jsonl" not in page


def test_cli_report_html_writes_a_file_and_reports_it(monkeypatch, tmp_path):
    ledger_path = tmp_path / "run.jsonl"
    _saved_ledger(ledger_path)
    out_path = tmp_path / "report.html"

    code, out = run(["report", "--html", str(out_path), str(ledger_path)], monkeypatch)
    assert code == 0
    assert "Wrote HTML report to %s" % out_path in out
    page = out_path.read_text()
    assert page.startswith("<!doctype html>")
    assert "$0.000300" in page


def test_cli_report_html_exits_one_on_a_tampered_chain(monkeypatch, tmp_path):
    ledger_path = tmp_path / "run.jsonl"
    _saved_ledger(ledger_path)
    records = ledger_path.read_text().splitlines()
    # Rewrite a decided field on disk without fixing the hash.
    records[0] = records[0].replace('"ALLOW"', '"BLOCK"')
    ledger_path.write_text("\n".join(records) + "\n")
    out_path = tmp_path / "report.html"

    code, _ = run(["report", "--html", str(out_path), str(ledger_path)], monkeypatch)
    assert code == 1
    # The page is still written, and it marks the chain as not verifying.
    assert 'class="bad">False<' in out_path.read_text()
