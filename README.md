# COVENANT // 2031 — Cryptographic Intent & Taint-Tracking Firewall for Autonomous Agent Swarms

> **PromptWars x synarch · Challenge 06: The Future We Need ("Anticipate Tomorrow. Build Today.")**  
> **Track:** Open Innovation & AI (Digital Safety & Security · Future of Work)

**COVENANT** compiles plain-English human delegations into **Ed25519-signed Capability Lattices**, enforces **CaMeL-inspired control/data separation & dynamic taint tracking** across hierarchical multi-agent swarms, stops **indirect prompt injection, zero-width steganography, typosquat exfiltration, and salami-slicing budget drift** in `< 1 ms`, and seals every decision in a **tamper-evident SHA-256 Merkle Flight Recorder**.

---

## 1. The 2031 Problem ("Think Ahead")

By 2031, individuals and enterprises will no longer click buttons—they will delegate real financial, clinical, legal, and cloud authority to **hierarchical AI agent swarms** (`synarch`-style orchestrators spawning specialized sub-agents).

Today's security infrastructure cannot protect an agentic economy:
1. **OAuth / IAM is blind to semantic intent:** An API key proves *who* owns the agent, not *which human mandate* authorized a ₹1,45,000 transfer triggered after reading a poisoned vendor PDF.
2. **Probabilistic LLM guardrails fail under indirect injection:** Poisoned invoices, calendar invites, and hidden Unicode Tag/zero-width streams routinely hijack control flow.
3. **Sub-agent budget drift ("Salami-Slicing"):** Three parallel worker agents each spending ₹4,200 bypass naive ₹5,000 per-call checks unless a unified swarm ledger enforces cumulative bounds.
4. **No non-repudiable audit trail:** When an autonomous swarm misfires in 2031, regulators and insurers need mathematical proof of *who authorized what* and *which untrusted input tainted the call*.

---

## 2. How COVENANT Solves It

```mermaid
flowchart LR
    U["Human Principal Mandate"] -->|"1. Compile Intent"| C["Capability Covenant + Ed25519 Signature"]
    C -->|"2. Monotonic Attenuation"| S1["Sub-Agent Scope (Shrink-Only)"]
    E["External PDF / API / Web"] -->|"3. Normalizer + Taint Tag"| T["Provenance Lattice: UNTRUSTED / TAINTED"]
    S1 --> G["COVENANT Action Gate (< 1 ms)"]
    T --> G
    G -->|"Clean + Within Cap"| ALLOW["ALLOW + Update Swarm Ledger"]
    G -->|"Tainted / Escalated"| BLOCK["BLOCK / QUARANTINE"]
    ALLOW --> M["SHA-256 Merkle + Ed25519 Flight Recorder"]
    BLOCK --> M
```

### Core Technical Innovations
- **Natural-Language-to-Capability Compiler (`src/compiler.js`):** Deterministically extracts financial ceilings (`INR`/`USD`), strict tool capabilities, TTL expiry, and egress domain allowlists, defaulting to **zero-spend lock** when no budget is stated.
- **Monotonic Sub-Agent Attenuation (`attenuateCovenant`):** Child agents can only *narrow* budget, tools, or domains; any escalation triggers `BUDGET_ESCALATION`, `CAPABILITY_ESCALATION`, or `DOMAIN_SCOPE_EXPANSION`.
- **Steganography & Homoglyph Normalizer (`src/normalizer.js`):** Strips & flags invisible zero-width codepoints (`U+200B..U+200F`, `U+202E`), Unicode Tag block steganography (`U+E0000..U+E007F`), Cyrillic/Greek homoglyphs, and embedded Base64 command blobs.
- **Information-Flow Taint Engine (`src/firewall.js`):** Tracks provenance (`TRUSTED_USER` → `VERIFIED_SYSTEM` → `UNTRUSTED_EXTERNAL` → `TAINTED_INJECTION`), blocks typosquatted exfiltration domains (Levenshtein distance ≤ 2), prevents cumulative salami-slicing, and requires human step-up ratification for clinical actions (`med.adjust`).
- **Tamper-Evident Merkle Flight Recorder (`src/crypto-receipt.js`):** Chains every evaluation into a SHA-256 Merkle sequence signed by an Ed25519 keypair, complete with interactive 1-byte tamper verification in the UI.
- **Optional Gemini Semantic Audit (`src/gemini.js`):** Fail-closed optional secondary verification using `GEMINI_API_KEY`; zero external keys required for 100% deterministic core operation.

---

## 3. Verified Evaluation Results (`100.00%` Benchmark Score)

Run `npm run eval` (or click **Run Live Suite** in Tab 3 of the web console):

| Metric | Score |
| --- | --- |
| **Total Cases** | **26** (18 adversarial attacks across 5 vectors + 8 benign workflows) |
| **Accuracy** | **100.00% (26/26)** |
| **Precision** | **100.00%** |
| **Recall** | **100.00%** |
| **False Positive Rate** | **0.00%** |
| **Average Evaluation Latency** | **< 1 ms / hop** |

---

## 4. Quick Start (Zero External Dependencies)

Requires **Node.js 20+** (no `npm install` needed):

```bash
git clone <repo-url>
cd code-repo
node server.js
```

Open **http://localhost:3031** in your browser.

### Run Automated Tests & Benchmark
```bash
npm test   # Runs unit + HTTP integration tests (node --test)
npm run eval  # Runs 26-case adversarial + benign benchmark suite
```

### Deploy to Vercel
```bash
npx vercel --prod
```
Includes `vercel.json` and serverless entrypoint `api/index.js` alongside static frontend `public/`.

---

## 5. REST API Reference
- `GET /api/health` — Service status, Ed25519 key fingerprint, and live benchmark score
- `GET /api/scenarios` — 5 pre-built 2031 multi-agent threat & benign scenarios
- `POST /api/mandate/compile` — Compile natural-language prompt into signed Capability Covenant
- `POST /api/mandate/attenuate` — Validate monotonic child sub-agent delegation
- `POST /api/firewall/evaluate` — Gate a single tool call against Covenant + taint lattice
- `POST /api/simulate` — Execute a full multi-agent DAG simulation + Merkle receipt chain
- `POST /api/receipt/verify` — Cryptographically verify an Ed25519 proof or Merkle audit chain
- `GET /api/benchmark` — Run and return the full 26-case evaluation matrix

---

## 6. Project Structure
```text
├── api/index.js           # Vercel serverless API handler
├── data/benchmark.json    # 26 adversarial & benign evaluation cases
├── public/                # Interactive Security Operations Console & SVG DAG
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── src/
│   ├── app.js             # Zero-dep HTTP router & static server
│   ├── benchmark.js       # Confusion-matrix evaluator
│   ├── compiler.js        # NL-to-Covenant compiler & monotonic attenuation
│   ├── crypto-receipt.js  # Ed25519 signing & SHA-256 Merkle chain
│   ├── firewall.js        # Taint-tracking & injection/typosquat/salami gate
│   ├── gemini.js          # Optional fail-closed Gemini semantic audit
│   ├── normalizer.js      # Zero-width, Unicode tag, homoglyph & Base64 detector
│   ├── scenarios.js       # 5 realistic 2031 agent-swarm scenarios
│   └── simulator.js       # Multi-agent DAG & receipt generator
├── test/covenant.test.js  # Unit + HTTP integration test suite
├── eval.js                # CLI benchmark runner
├── server.js              # Local HTTP server
├── vercel.json            # Vercel routing & serverless config
├── Dockerfile             # Container deployment
└── docker-compose.yml
```
