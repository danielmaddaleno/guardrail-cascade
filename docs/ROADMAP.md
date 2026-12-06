# Roadmap

Built incrementally, one small and defensible change at a time. Shipped so far:
the two-tier cascade, the four heuristic guardrails, the offline provider and a
Claude provider, the hash-chained ledger with a cost, latency and
shadow-agreement summary, the shadow sampler (inline or off-path through an
injected executor), the block-only short-circuit
option, the candidate miner, the command-line interface (`check`,
`report` with a `--json` summary and a `--watch` mode that reprints as the
ledger grows, `lint`, `card`), and the governance layer: a typed policy schema
loadable from JSON (YAML with the optional extra), a control catalog
crosswalked to NIST AI RMF, ISO/IEC 42001 and the EU AI Act, a policy lint
gate wired into this repo's own CI, a system card generated from the policy
plus the ledger, and an HTML ledger report (`report --html`) rendering the
summary and a cumulative cost-saved trend as one offline page. What follows is
the order things get added.

## Near term

- **Off-path shadow sampling.** Done at the library level: pass a
  `shadow_executor` to `CascadePolicy` and the audit probe and its ledger write
  run on that executor instead of the request thread, so sampling never holds
  the caller for the paid round trip. The windowed view it feeds is here too:
  `summary` takes a `shadow_window` and `report --shadow-window N` prints the
  agreement rate over the last N probes, where drift shows before the lifetime
  rate does. Surfaced in the CLI too: `check --shadow-async` runs the audit
  probes on a thread pool and drains them before the process exits, so a batch
  screen does not stall on each paid probe in turn.
- **More provider adapters.** `ClaudeProvider`, `BedrockProvider` and
  `LlamaGuardProvider` shipped, all behind the same `Tier2Provider` interface:
  Bedrock wraps the AWS ApplyGuardrail API, and Llama Guard talks to a local
  model over an OpenAI-compatible endpoint so tier two can run on your own
  hardware. The offline stub stays the default so CI stays credential-free.
- **Redaction from a real toolkit.** Let tier one delegate to a dedicated
  guardrails library (for example llm-guardrails-toolkit) behind the `Guardrail`
  interface, instead of the built-in patterns.
- **Push the watch feed somewhere.** `report --watch` re-reads a growing ledger
  and reprints the summary from one process. The next step is to emit each
  refresh over a socket or to an endpoint, so a dashboard subscribes instead of
  tailing stdout.

## Medium term

- **Learned tier 1.5.** A small, cheap classifier trained on tier-two labels
  plus shadow-sampled allows (to counter the selection bias documented in
  ARCHITECTURE.md), sitting between the heuristics and the paid tier.

## Later

- **External anchor for the ledger.** The keyed checkpoint shipped:
  `EvidenceLedger.checkpoint(key)` signs the head hash and entry count with an
  HMAC key held off the ledger, and `verify_checkpoint` confirms a prefix is
  intact, so a rewrite that recomputes every later hash forward no longer slips
  past an anchor taken earlier. What remains is publishing it without a shared
  secret: a periodic checkpoint countersigned with a public key, or posted to a
  write-once store, so a verifier needs no key the ledger writer also holds.
- **Finer crosswalk granularity.** The control catalog cites NIST AI RMF at the
  function level and ISO/IEC 42001 at the clause level on purpose (a wrong
  subcategory is worse than a coarse right one); deepen to subcategories and
  Annex A controls once each mapping can be justified line by line.
