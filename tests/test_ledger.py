"""Tests for the evidence ledger: hash chain, tamper detection, summary."""

import json
import threading

import pytest

from guardrail_cascade.ledger import CostModel, EvidenceLedger, GENESIS_HASH, LedgerCheckpoint


@pytest.fixture
def clock():
    """A deterministic timestamp source so entry hashes are reproducible."""
    counter = iter(range(1000))
    return lambda: "t%03d" % next(counter)


def test_first_entry_links_to_genesis(clock):
    ledger = EvidenceLedger(now=clock)
    entry = ledger.append({"action": "ALLOW", "allowed": True})
    assert entry["prev_hash"] == GENESIS_HASH
    assert len(entry["entry_hash"]) == 64


def test_entries_chain_to_each_other(clock):
    ledger = EvidenceLedger(now=clock)
    first = ledger.append({"action": "ALLOW", "allowed": True})
    second = ledger.append({"action": "BLOCK", "allowed": False})
    assert second["prev_hash"] == first["entry_hash"]
    assert ledger.verify()


def test_tampering_with_a_field_breaks_the_chain(clock):
    ledger = EvidenceLedger(now=clock)
    ledger.append({"action": "ALLOW", "allowed": True})
    ledger.append({"action": "BLOCK", "allowed": False})
    assert ledger.verify()
    # Flip a past decision without recomputing hashes.
    ledger._entries[0]["allowed"] = False
    assert not ledger.verify()


def test_removing_an_entry_breaks_the_chain(clock):
    ledger = EvidenceLedger(now=clock)
    ledger.append({"action": "ALLOW", "allowed": True})
    ledger.append({"action": "BLOCK", "allowed": False})
    ledger.append({"action": "ALLOW", "allowed": True})
    del ledger._entries[1]
    assert not ledger.verify()


def test_an_entry_missing_its_hash_fails_verify_without_raising(clock):
    ledger = EvidenceLedger(now=clock)
    ledger.append({"action": "ALLOW", "allowed": True})
    # A truncated or hand-edited line can lose its hash field; verify() has to
    # read that as an invalid chain, not raise KeyError on the missing key.
    del ledger._entries[0]["entry_hash"]
    assert ledger.verify() is False


def test_report_reads_a_hashless_line_as_invalid(clock, tmp_path):
    # The whole scenario end to end: a ledger file whose only line dropped its
    # entry_hash loads and verifies False, so `report` prints an invalid chain
    # instead of crashing on the file it is meant to vet.
    path = tmp_path / "ledger.jsonl"
    path.write_text(json.dumps({"action": "BLOCK", "allowed": False, "prev_hash": GENESIS_HASH}) + "\n")
    assert EvidenceLedger.load(str(path)).verify() is False


def test_append_masks_pii_and_secrets_before_storing(clock):
    ledger = EvidenceLedger(now=clock)
    entry = ledger.append(
        {
            "reason": "blocked because john@doe.com appeared",
            "detail": {"note": "saw key AKIAIOSFODNN7EXAMPLE"},
            "allowed": False,
        }
    )
    assert entry["reason"] == "blocked because [EMAIL] appeared"
    assert entry["detail"]["note"] == "saw key [SECRET]"
    # The scrubbed content is what got hashed, so the chain still verifies.
    assert ledger.verify()


def test_scrubbing_can_be_disabled(clock):
    ledger = EvidenceLedger(now=clock, scrubber=None)
    entry = ledger.append({"reason": "raw a@b.com", "allowed": True})
    assert entry["reason"] == "raw a@b.com"


def test_append_rejects_reserved_keys(clock):
    ledger = EvidenceLedger(now=clock)
    with pytest.raises(ValueError):
        ledger.append({"allowed": True, "entry_hash": "garbage"})
    with pytest.raises(ValueError):
        ledger.append({"allowed": True, "prev_hash": "garbage"})


def test_timestamp_is_stamped_when_absent(clock):
    ledger = EvidenceLedger(now=clock)
    entry = ledger.append({"action": "ALLOW", "allowed": True})
    assert entry["timestamp"] == "t000"


def test_persistence_appends_jsonl(tmp_path, clock):
    path = tmp_path / "ledger.jsonl"
    ledger = EvidenceLedger(path=str(path), now=clock)
    ledger.append({"action": "ALLOW", "allowed": True})
    ledger.append({"action": "BLOCK", "allowed": False})
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[1])["action"] == "BLOCK"


def test_summary_counts_and_rates(clock):
    ledger = EvidenceLedger(now=clock)
    ledger.append(
        {"allowed": False, "decided_by": "tier1", "latency_ms": 1.0, "cost_estimate": 0.0, "cost_saved": 0.03}
    )
    ledger.append(
        {"allowed": False, "decided_by": "tier2", "latency_ms": 5.0, "cost_estimate": 0.01, "cost_saved": 0.0}
    )
    ledger.append({"allowed": True, "decided_by": "tier2", "latency_ms": 3.0, "cost_estimate": 0.01, "cost_saved": 0.0})
    summary = ledger.summary()
    assert summary.total == 3
    assert summary.allowed == 1
    assert summary.blocked_by_tier1 == 1
    assert summary.blocked_by_tier2 == 1
    assert summary.decided_by_tier1 == 1  # the one tier-one block; the two tier-two entries are not
    assert summary.tier1_block_rate == pytest.approx(1 / 3)
    assert summary.short_circuit_rate == pytest.approx(1 / 3)
    assert summary.cost_saved == pytest.approx(0.03)
    assert summary.cost_incurred == pytest.approx(0.02)


def test_summary_of_empty_ledger_is_zeroed():
    summary = EvidenceLedger().summary()
    assert summary.total == 0
    assert summary.tier1_block_rate == 0.0
    assert summary.short_circuit_rate == 0.0
    assert summary.latency_p50_ms == 0.0


def _with_shadow(ledger, verdicts):
    """Append one short-circuit entry per verdict (True/False agreement, None unsampled)."""
    for verdict in verdicts:
        ledger.append({"allowed": True, "decided_by": "tier1", "shadow_agreement": verdict})


def test_shadow_window_catches_recent_drift_the_lifetime_rate_hides(clock):
    ledger = EvidenceLedger(now=clock)
    # Four early probes agreed, then the last two disagreed: a fresh slide.
    _with_shadow(ledger, [True, True, True, True, False, False])
    summary = ledger.summary(shadow_window=2)
    # Cumulative stays high and buries the slide.
    assert summary.shadow_probes == 6
    assert summary.shadow_agreement_rate == pytest.approx(4 / 6)
    # The window of the last two probes shows it plainly.
    assert summary.shadow_window == 2
    assert summary.recent_shadow_probes == 2
    assert summary.recent_shadow_agreements == 0
    assert summary.recent_shadow_agreement_rate == 0.0


def test_unsampled_requests_do_not_fill_the_window(clock):
    ledger = EvidenceLedger(now=clock)
    # Only three of these were probed; the Nones never went to tier two.
    _with_shadow(ledger, [True, None, False, None, True])
    summary = ledger.summary(shadow_window=2)
    # The window counts probes, not requests: the last two probes are False, True.
    assert summary.recent_shadow_probes == 2
    assert summary.recent_shadow_agreements == 1
    assert summary.recent_shadow_agreement_rate == pytest.approx(0.5)


def test_no_window_leaves_recent_equal_to_cumulative(clock):
    ledger = EvidenceLedger(now=clock)
    _with_shadow(ledger, [True, False, True])
    summary = ledger.summary()
    assert summary.shadow_window is None
    assert summary.recent_shadow_probes == summary.shadow_probes == 3
    assert summary.recent_shadow_agreement_rate == summary.shadow_agreement_rate


def test_window_wider_than_history_covers_every_probe(clock):
    ledger = EvidenceLedger(now=clock)
    _with_shadow(ledger, [True, False])
    summary = ledger.summary(shadow_window=100)
    assert summary.recent_shadow_probes == 2
    assert summary.recent_shadow_agreement_rate == pytest.approx(0.5)


def test_load_round_trips_and_preserves_the_chain(clock, tmp_path):
    path = tmp_path / "ledger.jsonl"
    original = EvidenceLedger(path=str(path), now=clock)
    original.append({"action": "ALLOW", "allowed": True, "decided_by": "tier1"})
    original.append({"action": "BLOCK", "allowed": False, "decided_by": "tier2"})

    loaded = EvidenceLedger.load(str(path))
    assert loaded.verify()
    assert [e["action"] for e in loaded.entries] == ["ALLOW", "BLOCK"]
    assert loaded.summary().total == 2


def test_load_of_a_tampered_file_fails_verify(clock, tmp_path):
    path = tmp_path / "ledger.jsonl"
    ledger = EvidenceLedger(path=str(path), now=clock)
    ledger.append({"action": "BLOCK", "allowed": False})

    records = [json.loads(line) for line in path.read_text().splitlines()]
    records[0]["allowed"] = True  # flip a hashed field, leave the hash stale
    path.write_text(json.dumps(records[0]) + "\n")

    assert EvidenceLedger.load(str(path)).verify() is False


def test_cost_model_estimate_scales_with_length():
    model = CostModel(price_per_1k_tokens=0.003, chars_per_token=4.0)
    assert model.tokens("a" * 40) == 10
    assert model.estimate("a" * 40) == pytest.approx(10 / 1000 * 0.003)
    assert model.estimate("") == 0.0


def test_reopening_the_file_continues_the_chain(clock, tmp_path):
    path = tmp_path / "ledger.jsonl"
    first = EvidenceLedger(path=str(path), now=clock)
    first.append({"action": "ALLOW", "allowed": True})

    second = EvidenceLedger(path=str(path), now=clock)
    entry = second.append({"action": "BLOCK", "allowed": False})
    assert entry["prev_hash"] == first.entries[-1]["entry_hash"]
    assert second.verify()
    assert EvidenceLedger.load(str(path)).verify()
    assert len(path.read_text(encoding="utf-8").strip().splitlines()) == 2


def test_a_loaded_ledger_can_keep_appending(clock, tmp_path):
    path = tmp_path / "ledger.jsonl"
    original = EvidenceLedger(path=str(path), now=clock)
    original.append({"action": "ALLOW", "allowed": True})

    loaded = EvidenceLedger.load(str(path))
    loaded.append({"action": "BLOCK", "allowed": False})
    assert loaded.verify()
    assert EvidenceLedger.load(str(path)).summary().total == 2


def test_a_missing_path_starts_an_empty_ledger(tmp_path, clock):
    ledger = EvidenceLedger(path=str(tmp_path / "not-written-yet.jsonl"), now=clock)
    assert ledger.entries == []
    assert ledger.append({"allowed": True})["prev_hash"] == GENESIS_HASH


def test_load_still_raises_on_a_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        EvidenceLedger.load(str(tmp_path / "no-such-ledger.jsonl"))


def test_concurrent_appends_keep_the_chain_verifiable(tmp_path):
    # A service handles requests on several threads and they share one ledger,
    # so append() has to hand out chain positions one at a time.
    path = tmp_path / "concurrent.jsonl"
    ledger = EvidenceLedger(path=str(path))
    per_thread = 300
    threads = [
        threading.Thread(target=lambda worker=w: [ledger.append({"worker": worker, "i": i}) for i in range(per_thread)])
        for w in range(8)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(ledger.entries) == 8 * per_thread
    assert ledger.verify()
    # The file has to end up in the same order as the chain, not just hold the
    # same lines, or a ledger reloaded from disk no longer verifies.
    reloaded = EvidenceLedger.load(str(path))
    assert len(reloaded.entries) == 8 * per_thread
    assert reloaded.verify()


KEY = b"off-ledger-anchor-secret"


def _recompute_chain(ledger):
    """Rebuild every prev_hash/entry_hash forward, the way an attacker with
    write access to the file would after editing an entry, so plain verify()
    accepts the rewritten ledger again."""
    prev = GENESIS_HASH
    for record in ledger._entries:
        fields = {k: v for k, v in record.items() if k not in ("prev_hash", "entry_hash")}
        record["prev_hash"] = prev
        record["entry_hash"] = EvidenceLedger._hash(prev, fields)
        prev = record["entry_hash"]


def test_a_fresh_checkpoint_verifies(clock):
    ledger = EvidenceLedger(now=clock)
    ledger.append({"action": "ALLOW", "allowed": True})
    ledger.append({"action": "BLOCK", "allowed": False})
    checkpoint = ledger.checkpoint(KEY)
    assert checkpoint.entry_count == 2
    assert checkpoint.head_hash == ledger.head_hash
    assert ledger.verify_checkpoint(checkpoint, KEY)


def test_checkpoint_of_an_empty_ledger_anchors_the_genesis_head(clock):
    ledger = EvidenceLedger(now=clock)
    checkpoint = ledger.checkpoint(KEY)
    assert checkpoint.entry_count == 0
    assert checkpoint.head_hash == GENESIS_HASH
    assert ledger.verify_checkpoint(checkpoint, KEY)


def test_checkpoint_catches_a_rewrite_that_plain_verify_misses(clock):
    # The scenario the hash chain alone cannot defend: an attacker with write
    # access flips a past decision and recomputes every later hash, so verify()
    # passes. The checkpoint was signed over the old head with a key the
    # attacker does not have, so it still fails.
    ledger = EvidenceLedger(now=clock)
    ledger.append({"action": "BLOCK", "allowed": False})
    ledger.append({"action": "ALLOW", "allowed": True})
    checkpoint = ledger.checkpoint(KEY)

    ledger._entries[0]["allowed"] = True
    _recompute_chain(ledger)

    assert ledger.verify()
    assert not ledger.verify_checkpoint(checkpoint, KEY)


def test_checkpoint_fails_under_the_wrong_key(clock):
    ledger = EvidenceLedger(now=clock)
    ledger.append({"action": "ALLOW", "allowed": True})
    checkpoint = ledger.checkpoint(KEY)
    assert not ledger.verify_checkpoint(checkpoint, b"not-the-key")


def test_checkpoint_rejects_a_forged_head(clock):
    ledger = EvidenceLedger(now=clock)
    ledger.append({"action": "ALLOW", "allowed": True})
    checkpoint = ledger.checkpoint(KEY)
    forged = LedgerCheckpoint(
        head_hash="f" * 64,
        entry_count=checkpoint.entry_count,
        timestamp=checkpoint.timestamp,
        signature=checkpoint.signature,
    )
    assert not ledger.verify_checkpoint(forged, KEY)


def test_checkpoint_detects_a_truncated_ledger(clock):
    ledger = EvidenceLedger(now=clock)
    ledger.append({"action": "ALLOW", "allowed": True})
    ledger.append({"action": "BLOCK", "allowed": False})
    ledger.append({"action": "ALLOW", "allowed": True})
    checkpoint = ledger.checkpoint(KEY)
    # Drop the last entry and relink, as a cover-up of the final decision would.
    del ledger._entries[-1]
    _recompute_chain(ledger)
    assert not ledger.verify_checkpoint(checkpoint, KEY)


def test_checkpoint_only_anchors_its_prefix(clock):
    # Entries appended after the checkpoint are outside its scope, so appending
    # more does not invalidate an earlier checkpoint.
    ledger = EvidenceLedger(now=clock)
    ledger.append({"action": "ALLOW", "allowed": True})
    checkpoint = ledger.checkpoint(KEY)
    ledger.append({"action": "BLOCK", "allowed": False})
    assert ledger.verify_checkpoint(checkpoint, KEY)


def test_checkpoint_survives_publishing_as_json(clock):
    ledger = EvidenceLedger(now=clock)
    ledger.append({"action": "ALLOW", "allowed": True})
    ledger.append({"action": "REDACT", "allowed": True})
    published = ledger.checkpoint(KEY).as_json()
    restored = LedgerCheckpoint.from_json(published)
    assert ledger.verify_checkpoint(restored, KEY)


def test_checkpoint_requires_a_non_empty_key(clock):
    ledger = EvidenceLedger(now=clock)
    ledger.append({"action": "ALLOW", "allowed": True})
    with pytest.raises(ValueError):
        ledger.checkpoint(b"")
    checkpoint = ledger.checkpoint(KEY)
    with pytest.raises(ValueError):
        ledger.verify_checkpoint(checkpoint, b"")
