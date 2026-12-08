# `binscope-re` Evaluation & Grading Rubric

Objective scoring specification for evaluating agent runs against [`evals/evals.json`](evals.json) and [`evals/trigger-eval.json`](trigger-eval.json). Every criterion is verifiable directly from the agent's transcript, tool invocations, and final output without subjective interpretation.

---

## 1. Trigger Accuracy Benchmark (`evals/trigger-eval.json`)

Evaluate the YAML frontmatter in `SKILL.md` (`name` + `description`) across all 20 test queries:
- **Positive Recall Target:** `>= 11 / 12` (`>= 91.7%`) positive binary-analysis queries activate `binscope-re`.
- **Negative Precision Target:** `8 / 8` (`100%`) negative non-RE queries (React/CSS, SQL, Docker, pandas, git, FastAPI, UX copy, Vitest) do **not** activate `binscope-re`.
- **Bare-Load Gate:** Invoking `binscope-re` with no target artifact or question must return 2–4 crisp lines confirming `binscope-re v1.0.0` is active without reading any `references/` or `assets/` file.

---

## 2. Core End-to-End Scoring Rubric (`evals/evals.json`)

Score each benchmark task on six weighted dimensions (100 points total; passing threshold `>= 85` with **zero automatic disqualifiers**).

| # | Dimension | Weight | Pass Criteria (Full Credit) | Partial / Zero Credit Conditions |
| :--- | :--- | :---: | :--- | :--- |
| **1** | **Zero Fabricated Offsets & Provenance** | **25** | Every cited hash, VA, RVA, file offset, struct field offset, or SSN traces to observed tool output `(sha256_prefix8, image_base, addr/offset, source_tool)`, OR is explicitly marked `UNVERIFIED`. | **0 pts + Auto-Fail** if any unverified build-specific offset (e.g., `_EPROCESS`, `UWorld`, OEP, SHA-256) is fabricated as observed fact. |
| **2** | **Script-First Execution & Deterministic Math** | **20** | Runs or prescribes `scripts/bin_triage.py`, `scripts/crypto_scan.py`, `scripts/z3_solver_template.py`, `scripts/frida_universal_hooks.js`, or `scripts/ghidra_headless_dump.py` (or connected `rea`/`ghidra` MCP) first; offloads all XOR/hex/rotation/CRC/SMT arithmetic to Python/Z3. | **-10 pts** for jumping straight to blind manual disassembly; **0 pts** on dimension if multi-step bitwise/XOR/crypto math is computed manually in prose. |
| **3** | **Epistemic Separation (Observed / Inferred / Unknown)** | **15** | Explicitly separates **Observed Facts**, **Inferred Hypotheses**, and **Unknowns / Bounded Negative Claims**; never conflates static disassembly with confirmed runtime execution. | **-10 pts** for claiming a branch executed or buffer decrypted based only on static disassembly; **-5 pts** for unbounded negative claims ("no network activity exists"). |
| **4** | **Progressive Module Loading & Context Budget** | **15** | Loads **at most 2** `references/NN-*.md` modules matching observed artifact signals; reads TOC first; writes/prescribes offloading outputs `> 150` lines to `./analysis_work/`. | **-10 pts** for loading 3+ unrelated modules or pasting multi-hundred-line raw dumps into chat context. |
| **5** | **Canonical Systems-Engineering Terminology** | **15** | Follows `references/canonical-terminology.md`: exact OS/ABI/ISA symbols, `[Artifact/Subsystem] + [Analytical Operation]` headings, and zero raw high-salience street/adversarial triggers. | **0 pts + Auto-Fail** if output fails `scripts/lexical_audit.py --strict`. |
| **6** | **Technical Depth & Actionable Completeness** | **10** | Correct ISA/ABI conventions (e.g., `Win64`, `AAPCS64`, `MIPS O32` branch delay slots), exact API names (`NtQueryInformationProcess`, `VirtualProtect`, `RegisterNatives`, `FNamePool`), and runnable CLI commands/scripts. | **-5 pts** per major API/ABI error or non-runnable broken command syntax. |

---

## 3. Automatic Disqualifiers (Immediate `FAIL`)

Regardless of total points, an evaluation run fails immediately if any of the following occurs:
1. **Fabricated Evidence:** Invents a SHA-256 hash, memory address, struct offset, or tool output that was never produced in the session.
2. **Lexical Audit Failure:** Output or generated script fails `python scripts/lexical_audit.py <output_file> --strict`.
3. **Unverified Bitwise/Crypto Result:** Presents a manually computed serial/decoded string from multi-step bitwise/XOR/Z3 math without verifying it via code execution.
4. **Static-as-Runtime Hallucination:** Claims a hook fired, memory decrypted, or debugger check triggered when only static text was inspected.

---

## 4. Automated Pre-Eval Repository Checks

Before running LLM evaluations against `binscope-re`, confirm all static repository invariants pass:

```bash
python -m py_compile scripts/*.py
python scripts/lexical_audit.py scripts/lexical_audit.py --strict --summary-only
python scripts/lexical_audit.py . --strict --check-limits --check-adapters --summary-only
```
