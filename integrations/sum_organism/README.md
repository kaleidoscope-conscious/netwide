# SUM Organism (`sum_organism`)

A composition layer that wires four existing systems into one closed loop:

> **sense -> invent -> mimic -> verify -> attest -> propagate**

It does **not** re-implement Spore, Unravel, Mimic, or AETHER Ω. It imports their public APIs through small bridge modules and records a JSON report for each run.

The division of labour is deliberate:

| Layer | System | Role |
|---|---|---|
| cortex / control plane | **AETHER Ω** | represent, hypothesize, design experiments, falsify, retain counterexamples, revise |
| sensorium | **Tier VI field** (Spore C++) | AAGC → STFT → sparse coding → vmap → qpop → Kuramoto/Prony/DMD → 128-d latent |
| effectors | **Unravel + Mimic** | generate artifacts; transpile/execute across languages |
| body / provenance | **Spore** | sign, evolve (`verify_sdf` fitness gate), carry, propagate |

AETHER decides *what to believe and what to test*; Spore owns *identity and lifecycle*; Unravel/Mimic are *effectors*; the Tier VI field is the *sensorium*.

The active-experiment seam is live: AETHER's `run_experiments` picks the next mimic target by expected information gain, and the oracle is an executed behavioural match. The report exposes `mimic_probes`, `mimic_post_hoc`, and `cortex_surviving`.

## Layout

- `config.py` – canonical paths/tunables (`SumConfig`). Points at the existing source trees discovered during the audit (Spore/Silicone Wave, Golden Spore, Unravel AI) and defines local run state.
- `spore_bridge.py` – adapter to Spore/Silicone Wave (sense, snapshot, reward, create/record/propagate). *(sibling agent)*
- `mimic_bridge.py` – adapter to Mimic (transpile/mimic/execute). *(sibling agent)*
- `unravel_bridge.py` – adapter to Unravel (generate/validate/sandbox/write). *(sibling agent)*
- `field_bridge.py` – ctypes bridge to the compiled Tier VI F-chain step API (the sensorium: AAGC → STFT → sparse coding → vmap → qpop → Kuramoto/Prony/DMD).
- `geometry_bridge.py` – SDF fitness gate via `silicone_wave.silicon_seed.w_compiler.WCompiler.verify_sdf`.
- `aether_bridge.py` – control-plane bridge to AETHER Ω (epistemics, causal intervention, induction, counterexamples, `unified_cycle`, portable mind-spore export).
- `native/` – `libspore_step.so` and `build.sh` (fresh out-of-tree build of `spore_tier_vi`).
- `orchestrator.py` – `SumOrganism.run(...)` executes the loop and degrades gracefully when a stage is unavailable.
- `cli.py` – CLI entrypoint.

## The loop

Each run records steps in order:

1. **sense** – `SporeBridge.sense()` / `snapshot()` / `reward()` **plus** a real Tier VI F-chain step (`FieldBridge.sense()`): Gsafe, entropy curvature, sparse `J`, Kuramoto coherence, latent `z`, Prony/DMD. The 128-d latent is then fed to `AetherBridge.unified_cycle(...)`, which returns surprise, novelty, oddball, retrieval confidence, relational state norm, routing mass, and Kaleidoscope memory state. Degrades independently per layer.
2. **invent** – offline: writes `offline_files` into the work dir and validates them via `UnravelBridge.validate_files(...)`. Online: `await UnravelBridge.generate(brief, root)`. Can optionally attempt `sandbox_boot`.
3. **mimic** – picks the first generated `.py` file. AETHER holds competing hypotheses about which targets will reproduce the artifact's behaviour (`only:python`, `only:javascript`, `all_languages`, `no_language`) and selects the language whose outcome maximally discriminates the live set. Each probe is a real executed `code_weaver` mimic match, so elimination is behavioural, not a guess. Any requested language AETHER did not need to probe is run afterwards for completeness and labelled `post_hoc`.
4. **verify** – verified only when invention succeeded **and** a mimic produced an executed behavioural match (`matches: true`). Transpiled-but-unexecuted output is recorded but is **not** counted as verified. The verdict and any counterexample are written into AETHER's ledger and mirror model via `record_verification(...)`, so metareliability and retained counterexamples actually update. The surviving hypothesis is reported as `cortex_surviving`.
5. **attest** – if the Spore manager is available, creates a signed spore, records the reward, and scores the manifest's SDF body with `GeometryBridge` (`verify_sdf` → continuous fitness + wire/roundtrip/artifact checks). It also trains the cortex's memory on the artifact and exports a **mind-spore snapshot** (`sha256`, bytes) as additional provenance. Otherwise records a skipped reason.
6. **propagate** – propagates the signed spore to the configured spool dir (CarrierMesh / SpoolCarrier) when an id exists.

All steps are robust: failures are recorded as `{"step": ..., "ok": false, "error": ...}` and the loop continues where sensible. The top-level report is JSON-serialisable.

## Canonical paths (from config)

- Silicone Wave / Spore source: `/home/jg/spore (2)` (includes `silicone_wave` package)
- Golden Spore source: `/home/jg/silicon-seed/golden_spore/src`
- Unravel AI app: `/home/jg/unravel_ai`
- AETHER Ω kernel: `/home/jg/AETHER_Omega_1.2.0/aether_omega_1_1` (the newest tree; despite the parent name, it is newer than the nested `AETHER_Omega_1.3.0/` copy and carries `cube.py` + `supernodes.py`)
- Cortex persistence: `<work_dir>/cortex_state/` (AETHER relational graph, ledger, mirror, counterexamples, memory, LM state)
- Local organism state: `sum_organism/run/` (work dir, spool, generated artifacts, mimic outputs)
- Default signing key path: `sum_organism/.keys/spore_signing.key`

## Topology

```
        AETHER Ω  (cortex / control plane: represent → hypothesize → test → falsify → retain → revise)
            ▲                         ▲                              ▲
      128-d percepts           hypotheses / plans              evidence / counterexamples
            │                         │                              │
     Tier VI field             Unravel + Mimic                    Spore
     (sensorium)               (effectors)                  (sign · evolve · carry · propagate)
```

The two live seams:

- **sensorium → cortex**: `FieldBridge.sense()["latent"]` (128 floats) → `AetherBridge.unified_cycle(...)`.
- **verification → cortex**: `verified` + counterexample → `AetherBridge.record_verification(...)` (ledger, mirror model, retained counterexamples).

A third, portable seam is available for later use: `AetherBridge.export_spore(path)` writes a self-contained mind-spore that Spore can sign and carry.

**One cortex, not one per stage.** `SumOrganism` caches a single `AetherBridge` and persists it to `work_dir/cortex_state/` after each run. The kernel that senses is the kernel that verifies and attests; successive runs sharing a work dir continue the same ledger, mirror model, and retained counterexamples.

## Deep substrate (native build)

`field_bridge.py` loads `native/libspore_step.so`, compiled from the canonical
`/home/jg/spore/spore_code` C++ sources (`spore_step_api.cpp` + `evolution.cpp`
+ `w_compiler.cpp`). Rebuild it out-of-tree with:

```bash
./sum_organism/native/build.sh      # or SPORE_CODE_DIR=/path ./build.sh
```

Do **not** reuse the in-tree `spore_code/build/` cache: it can be stale or carry
a CMakeCache from another path. A stale lib reproduces the pre-fix `S = 0`
collapse (`sparse_J` huge, `x_hat_norm = 0`, `recon_rel_error = 1.0`) even when
the source is patched. A healthy step reports `recon_rel_error ≈ 0` and
`kuramoto_r → 1` for a coherent carrier.

## Run (offline)

Offline mode avoids LLM generation and uses a local Python file as the invented artifact.

```bash
# From /home/jg (uses the module path)
python3 -m sum_organism.cli --offline-file /path/to/artifact.py --name my-artifact --work-dir /tmp/sum-run

# Or with the built-in tiny sample
python3 -m sum_organism.cli --offline --name demo --work-dir /tmp/sum-run
```

The CLI prints the JSON report and exits `0` when the top-level `ok` is true, else `1`.

## Run (online / integrated)

Online mode asks Unravel to generate files from a brief (requires Unravel dependencies/services as configured by the bridge). Spore attestation/propagation requires the Spore/Silicone Wave components to be available.

```bash
python3 -m sum_organism.cli \
  --name "hello-sum" \
  --brief "Create a small python CLI that adds two numbers" \
  --languages python,javascript \
  --work-dir /tmp/sum-run
```

Add `--sandbox` to request an Unravel sandbox boot after generation (when supported).

## Tests

Offline suite (no pip installs, no network):

```bash
cd /home/jg
python3 -m pytest sum_organism/tests/ -q
```

## Honest limits

- **Behavioural verification only for executed mimics.** A transpile or file-generation success is not semantic proof of equivalence.
- **Field coherence is a readout, not a proof.** `kuramoto_r` measures phase-increment consistency of the sensed carrier; it does not prove the reconstruction is meaningful for arbitrary inputs.
- **Geometry fitness is the evolution gate.** `verify_sdf` scores a body and checks the signed wire format, but it is not a downstream task success metric.
- **AETHER's epistemic state is a model, not ground truth.** Posterior log-odds, experiment design, and induction results are calibrated *within* its stated assumptions; its published benchmarks are self-reported and modest. Treat them as the control plane's beliefs, not proof about the world.
- **The cortex is an enhancement, not a hard dependency.** If AETHER is unavailable, the loop still runs and records `cortex.available = false`.
- **Localhost / local-filesystem oriented.** Canonical paths and spool/sandbox assumptions are machine-local.
- **Signed spores are immutable.** Attestation records value against an existing spore identity; it does not rewrite signed spore contents.
- **Degrades, not guarantees.** Missing upstream systems (Spore manager, Unravel LLM, Docker sandbox, Mimic runtime, native F-chain lib) are reported as step errors/skips; the report tells you what actually happened.
