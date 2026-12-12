"""Evidence ledger: an append-only, hash-chained record of every decision.

Each entry is hash-chained to the one before it: ``entry_hash`` is the SHA-256
of ``prev_hash`` concatenated with the canonical JSON of the entry fields. Any
edit to a past field, or a removed line, breaks the chain and :meth:`verify`
returns ``False``. That alone detects accidental or partial edits but not an
attacker with full read and write access, who can rewrite an entry and recompute
every later hash forward so the chain still verifies. :meth:`checkpoint` is the
external anchor against that: it signs the current head with an HMAC key kept
off the ledger, and :meth:`verify_checkpoint` later confirms the ledger prefix
still matches a checkpoint taken earlier. The rewrite changes the head, and the
attacker cannot re-sign it without the key. Because the same entries also carry
token counts, latency and cost, the ledger doubles as the observability and
FinOps surface.

Appends are serialized with a lock, so several threads of one service can write
to the same ledger and still produce a chain that verifies.

Every entry is scrubbed before it is hashed and stored (see
:mod:`guardrail_cascade.scrub`), so a raw value a caller left in a field is
masked when it matches one of the shapes that module lists. The list is fixed:
a credential format it does not know, and PII with no shape at all such as a
name, still reach the log.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Callable

from guardrail_cascade.scrub import scrub

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class LedgerCheckpoint:
    """A signed attestation of the ledger head after ``entry_count`` entries.

    The plain hash chain only catches an editor who cannot recompute the hashes
    after the entry they touched. Someone with write access to the file can, so
    the chain reverifies and the tampering is invisible to :meth:`verify`. A
    checkpoint closes that gap: it signs the head hash with an HMAC key the
    ledger writer does not hold, so it can be published out of their reach (a
    printout, a commit in another repo, a write-once bucket) and checked back
    later. A rewrite of any entry in the first ``entry_count`` entries moves the
    head, and the head cannot be re-signed without the key.

    It is a shared-secret MAC, not a public-key signature: whoever verifies needs
    the same key, and the anchor is only as safe as the key is kept off the
    ledger.
    """

    head_hash: str
    entry_count: int
    timestamp: str
    signature: str

    def as_json(self) -> str:
        """Serialize to a one-line JSON string for publishing."""
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_json(cls, data: str) -> "LedgerCheckpoint":
        obj = json.loads(data)
        return cls(
            head_hash=obj["head_hash"],
            entry_count=obj["entry_count"],
            timestamp=obj["timestamp"],
            signature=obj["signature"],
        )


def _read_entries(path: str) -> list[dict]:
    """Read a JSON Lines ledger file back into its records, verbatim."""
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class CostModel:
    """A minimal price model for estimating and saving tier-two spend.

    When a provider reports the tokens it actually billed, the cascade prices
    those through :meth:`cost_for_tokens`. Only when no real count is available
    (the offline stub, or the tier-two spend a short-circuit avoided without
    ever calling the provider) does :meth:`estimate` approximate the count from
    character length, about four characters per token, so no tokenizer
    dependency is pulled in. ``price_per_1k_tokens`` is the tier-two provider's
    blended price.
    """

    price_per_1k_tokens: float = 0.003
    chars_per_token: float = 4.0

    def tokens(self, text: str) -> int:
        return math.ceil(len(text) / self.chars_per_token)

    def cost_for_tokens(self, tokens: int) -> float:
        """Price a known token count. Used when a provider reports the real one."""
        return tokens / 1000.0 * self.price_per_1k_tokens

    def estimate(self, text: str) -> float:
        return self.cost_for_tokens(self.tokens(text))


@dataclass
class LedgerSummary:
    """Aggregate view over the ledger, ready to print on a dashboard."""

    total: int
    allowed: int
    blocked_by_tier1: int
    blocked_by_tier2: int
    decided_by_tier1: int
    tier1_block_rate: float
    short_circuit_rate: float
    cost_incurred: float
    cost_saved: float
    latency_p50_ms: float
    latency_p95_ms: float
    # Shadow sampling is the audit on tier one's short-circuits, so its
    # agreement rate is the drift signal a governance review asks for. The rate
    # is over probes actually sent, not over all requests, and is 0.0 when no
    # probe ran (check ``shadow_probes`` to tell "no data" from "no agreement").
    shadow_probes: int = 0
    shadow_agreements: int = 0
    shadow_agreement_rate: float = 0.0
    # The cumulative rate above averages every probe since the ledger began, so
    # a recent slide in tier-one quality is diluted by a long clean history and
    # does not show. These recent_* fields repeat the agreement rate over only
    # the last ``shadow_window`` probes, which is where drift surfaces first. The
    # window is None unless :meth:`EvidenceLedger.summary` was asked for one, and
    # then the recent figures equal the cumulative ones.
    shadow_window: int | None = None
    recent_shadow_probes: int = 0
    recent_shadow_agreements: int = 0
    recent_shadow_agreement_rate: float = 0.0


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    # Nearest-rank percentile: simple and dependency-free.
    rank = max(0, math.ceil(pct / 100.0 * len(ordered)) - 1)
    return ordered[rank]


class EvidenceLedger:
    """Append-only, hash-chained log of cascade decisions.

    Entries are kept in memory and, when ``path`` is given, also appended to a
    JSON Lines file so the chain survives a restart. If that file already
    exists, its entries are read back at construction time and the next
    :meth:`append` continues their chain instead of restarting from the genesis
    hash. ``now`` is injectable so tests get deterministic timestamps.

    :meth:`append` reads the previous hash, links to it and writes the line
    under a lock, so callers on different threads of one service produce a
    chain that still verifies. The lock does not coordinate separate processes
    writing the same file; one ledger object per file is the assumption.
    """

    def __init__(
        self,
        path: str | None = None,
        now: Callable[[], str] = _utc_now_iso,
        scrubber: Callable[[dict], dict] | None = scrub,
    ):
        self.path = path
        self._now = now
        # Applied to every entry before it is hashed and stored, so a raw value
        # a caller left in a field is masked if the scrubber knows its shape.
        # Pass None to disable.
        self._scrubber = scrubber
        self._entries: list[dict] = []
        self._lock = threading.Lock()
        if path is not None and os.path.exists(path):
            # Resume the chain already on disk. Appending to an existing file
            # from the genesis hash would leave the whole file unverifiable.
            self._entries = _read_entries(path)

    @staticmethod
    def _canonical(fields: dict) -> str:
        return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    @classmethod
    def _hash(cls, prev_hash: str, fields: dict) -> str:
        payload = (prev_hash + cls._canonical(fields)).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def append(self, fields: dict) -> dict:
        """Add ``fields`` as the next chained entry and return the full record.

        A ``timestamp`` is stamped in if the caller did not supply one. The
        stored record is ``fields`` (after scrubbing) plus ``prev_hash`` and
        ``entry_hash``. Those two keys are reserved: passing them in ``fields``
        is rejected, otherwise an entry could be born already failing
        :meth:`verify`. The scrubber masks the PII and secret shapes it knows
        in every string field before the entry is hashed, so a raw value a
        caller left in ``reason`` or ``detail`` is masked if it has one of
        those shapes.
        """
        for reserved in ("prev_hash", "entry_hash"):
            if reserved in fields:
                raise ValueError("%r is a reserved ledger key and cannot be supplied by the caller" % reserved)
        record = dict(fields)
        record.setdefault("timestamp", self._now())
        if self._scrubber is not None:
            record = self._scrubber(record)
        # Reading the previous hash, linking to it and writing the line have to
        # be one step: two threads that read the same previous hash would each
        # claim the same position and leave the chain unverifiable.
        with self._lock:
            prev_hash = self._entries[-1]["entry_hash"] if self._entries else GENESIS_HASH
            entry_hash = self._hash(prev_hash, record)
            record["prev_hash"] = prev_hash
            record["entry_hash"] = entry_hash
            self._entries.append(record)
            if self.path is not None:
                with open(self.path, "a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record

    @property
    def entries(self) -> list[dict]:
        return list(self._entries)

    @classmethod
    def load(cls, path: str) -> "EvidenceLedger":
        """Load a ledger previously written to a JSON Lines file.

        Each line is restored verbatim, including its ``prev_hash`` and
        ``entry_hash``, so :meth:`verify` checks the chain as it was written,
        :meth:`summary` aggregates it, and a later :meth:`append` extends it.
        Loaded records are not re-scrubbed: they were scrubbed when first
        appended, and scrubbing them again would change their bytes and break
        the chain. A missing file is an error here, unlike in the constructor,
        where it just means nothing has been written yet.
        """
        if not os.path.exists(path):
            raise FileNotFoundError("ledger file not found: %s" % path)
        return cls(path=path)

    def verify(self) -> bool:
        """Return True if the whole chain recomputes and links correctly."""
        prev_hash = GENESIS_HASH
        for record in self._entries:
            # A line that dropped its prev_hash or entry_hash is as broken as one
            # whose hash went stale, so a truncated or hand-edited ledger fails
            # here rather than raising KeyError at the integrity check.
            stored_hash = record.get("entry_hash")
            if record.get("prev_hash") != prev_hash or not isinstance(stored_hash, str):
                return False
            fields = {k: v for k, v in record.items() if k not in ("prev_hash", "entry_hash")}
            if stored_hash != self._hash(prev_hash, fields):
                return False
            prev_hash = stored_hash
        return True

    @property
    def head_hash(self) -> str:
        """The entry hash of the last entry, or the genesis hash when empty."""
        with self._lock:
            return str(self._entries[-1]["entry_hash"]) if self._entries else GENESIS_HASH

    @staticmethod
    def _checkpoint_payload(head_hash: str, entry_count: int, timestamp: str) -> bytes:
        fields = {"head_hash": head_hash, "entry_count": entry_count, "timestamp": timestamp}
        return EvidenceLedger._canonical(fields).encode("utf-8")

    @staticmethod
    def _sign(key: bytes, payload: bytes) -> str:
        return hmac.new(key, payload, hashlib.sha256).hexdigest()

    def checkpoint(self, key: bytes) -> LedgerCheckpoint:
        """Sign the current head with ``key`` so it can be published as an anchor.

        ``key`` is an HMAC secret that has to live off the ledger: an attacker
        who can rewrite the file still cannot forge a checkpoint without it.
        Publish the returned checkpoint somewhere outside their reach and pass it
        back to :meth:`verify_checkpoint` later. The head and count are read
        under the append lock, so a checkpoint taken while other threads write is
        a consistent snapshot rather than a half-applied one.
        """
        if not key:
            raise ValueError("a non-empty signing key is required")
        with self._lock:
            entry_count = len(self._entries)
            head = str(self._entries[-1]["entry_hash"]) if self._entries else GENESIS_HASH
            timestamp = self._now()
        payload = self._checkpoint_payload(head, entry_count, timestamp)
        return LedgerCheckpoint(head, entry_count, timestamp, self._sign(key, payload))

    def verify_checkpoint(self, checkpoint: LedgerCheckpoint, key: bytes) -> bool:
        """Check the ledger still matches a checkpoint signed earlier with ``key``.

        Two things have to hold: the signature recomputes under ``key``, so the
        checkpoint was not forged; and the ledger head after
        ``checkpoint.entry_count`` entries is still ``checkpoint.head_hash``, so
        no entry in that prefix was rewritten. Entries appended after the
        checkpoint fall outside its scope and a later checkpoint anchors them.
        Any mismatch, including a ledger shorter than the checkpoint claims,
        returns False rather than raising. The signature is compared first and in
        constant time, so a bad key never reaches the chain.
        """
        if not key:
            raise ValueError("a non-empty signing key is required")
        payload = self._checkpoint_payload(checkpoint.head_hash, checkpoint.entry_count, checkpoint.timestamp)
        if not hmac.compare_digest(self._sign(key, payload), checkpoint.signature):
            return False
        with self._lock:
            if checkpoint.entry_count < 0 or checkpoint.entry_count > len(self._entries):
                return False
            if checkpoint.entry_count == 0:
                head = GENESIS_HASH
            else:
                head = str(self._entries[checkpoint.entry_count - 1]["entry_hash"])
        return hmac.compare_digest(head, checkpoint.head_hash)

    def summary(self, shadow_window: int | None = None) -> LedgerSummary:
        """Aggregate the ledger. ``shadow_window`` bounds the recent agreement rate.

        Everything except the recent_* fields is cumulative over the whole
        ledger. When ``shadow_window`` is a positive int, the recent agreement
        rate is computed over the last that-many probes, so a dashboard can watch
        drift against the window instead of only the lifetime average; a value of
        None (or not positive) leaves the recent figures equal to the cumulative
        ones.
        """
        total = len(self._entries)
        allowed = sum(1 for e in self._entries if e.get("allowed"))
        blocked_t1 = sum(1 for e in self._entries if not e.get("allowed") and e.get("decided_by") == "tier1")
        blocked_t2 = sum(1 for e in self._entries if not e.get("allowed") and e.get("decided_by") == "tier2")
        # A short-circuit is any request tier one decided on its own (allow or
        # block), which is what actually skips the paid tier.
        decided_t1 = sum(1 for e in self._entries if e.get("decided_by") == "tier1")
        latencies = [float(e.get("latency_ms", 0.0)) for e in self._entries]
        # A probe happened wherever agreement was recorded at all; True/False is
        # the verdict, None (or the key missing) means no probe was sent. The
        # verdicts stay in append order, so the tail is the most recent window.
        verdicts = [e["shadow_agreement"] for e in self._entries if e.get("shadow_agreement") is not None]
        probes = len(verdicts)
        agreements = sum(1 for v in verdicts if v is True)
        window = shadow_window if (shadow_window is not None and shadow_window > 0) else None
        recent = verdicts[-window:] if window is not None else verdicts
        recent_probes = len(recent)
        recent_agreements = sum(1 for v in recent if v is True)
        return LedgerSummary(
            total=total,
            allowed=allowed,
            blocked_by_tier1=blocked_t1,
            blocked_by_tier2=blocked_t2,
            decided_by_tier1=decided_t1,
            tier1_block_rate=(blocked_t1 / total if total else 0.0),
            short_circuit_rate=(decided_t1 / total if total else 0.0),
            cost_incurred=sum(float(e.get("cost_estimate", 0.0)) for e in self._entries),
            cost_saved=sum(float(e.get("cost_saved", 0.0)) for e in self._entries),
            latency_p50_ms=_percentile(latencies, 50),
            latency_p95_ms=_percentile(latencies, 95),
            shadow_probes=probes,
            shadow_agreements=agreements,
            shadow_agreement_rate=(agreements / probes if probes else 0.0),
            shadow_window=window,
            recent_shadow_probes=recent_probes,
            recent_shadow_agreements=recent_agreements,
            recent_shadow_agreement_rate=(recent_agreements / recent_probes if recent_probes else 0.0),
        )
