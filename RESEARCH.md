# Cybersecurity Project Selection & Feasibility Research for AWS Winter Hacks (8-Hour Limit)

> **Research date:** 20 December 2026 · **Scope:** AWS Winter Hacks (8-hour build & demo constraint) · **Methodology:** Multi-round Deep Research + Mechanism-Level Product Teardown + Security Gap Analysis

---

## Executive Summary

**Final Recommendation:** Build **AmberTrail (AIDA-Cloud)** — an **evidence-led, adversarial multi-agent Cloud DFIR & Threat-Hunt Engine** powered by **Amazon Bedrock (Nova Lite/Pro)**, the **Strands Agents SDK**, **Amazon S3 + Amazon Athena**, **`pySigma-backend-athena`**, **Amazon DynamoDB** (append-only Investigation Ledger), and free **AbuseIPDB / AlienVault OTX** threat intelligence, demonstrated over real attack traces from **`invictus-ir/aws_dataset`** and Summit Route's **`flaws.cloud`** CloudTrail corpus [1][2][3][4].

Why this wins an **8-hour** AWS Winter Hacks sprint while avoiding common hackathon traps:
1. **Grounded in peer-reviewed failure modes (not a generic SOC chatbot):** Recent research (**AIDA**, `arXiv:2610.10608`, Oct 2026) evaluated five baseline LLM triage strategies across 1,247 multi-stage attack alerts in **ALERT-BENCH** and found that **every baseline missed at least 40.4% of attack alerts**, typically dismissing alerts prematurely when log searches returned empty results [1] `[SOURCED]`. AmberTrail operationalizes AIDA's *Dialectical Investigation + Append-Only Ledger* pattern—requiring an independent **Skeptic/Adversarial Agent** to challenge premature dismissals and explicitly treat missing telemetry (`StopLogging`, `DeleteTrail`, `AccessDenied` reconnaissance) as forensic evidence [1][5].
2. **Avoids 2026 AWS infrastructure landmines:** AWS closed **CloudTrail Lake** to new customers on **May 31, 2026** [6] `[SOURCED]`, and AWS already previews a native **AWS Security Agent** for SDLC/code review and app pentesting [7] `[SOURCED]`. Meanwhile, EKS + eBPF (`Tetragon`/`Falco`), Amazon Neptune, and AWS Network Firewall burn 3–5 hours on VPC/cluster plumbing in an 8-hour sprint `[REASONED]`. AmberTrail uses serverless **S3 + Athena + DynamoDB + Lambda/FastAPI**, deploys in under 30 minutes, and costs **< \$2.00 total** `[ESTIMATED]`.
3. **Delivers a dramatic, verifiable 3-minute live demo:** Side-by-side comparison on real CloudTrail attack traces showing a single-pass baseline LLM *missing* a stealth cloud attack, followed by AmberTrail's multi-agent team catching the chain, compiling Sigma YAML rules into Athena SQL via `pySigma`, enriching attacker IPs via OTX/AbuseIPDB, and emitting an **OCSF-formatted timeline + MITRE ATT&CK map + non-destructive IAM Permission Boundary remediation diff** (validated via AWS IAM Access Analyzer `validate_policy` at \$0 cost) [8][9][10].

**Top 3 Shortlist at a Glance:**
1. **#1 (Recommended): AmberTrail (AIDA-Cloud)** — Adversarial Multi-Agent Cloud DFIR & Sigma/Athena Threat Hunter *(Best balance of 8-hour feasibility, deep AWS architecture, research novelty, and live demo impact)*.
2. **#2 (Runner-Up): Sentinel-MCP** — Zero-Trust Cedar (`AWS Verified Permissions`) & Taint-Tracking Runtime Firewall for AI/MCP Agents *(Strongest 2026 AI-agent security angle; blocks indirect prompt injection and `MCP-001` tool poisoning live, though narrower in cloud telemetry breadth)*.
3. **#3 (Strong Alternative): BlastGraph-Zelkova** — Attack-Path Graph + Formally Verified (`IAM Access Analyzer` / Cedar) Least-Privilege Remediator *(Directly solves `r/aws`'s #1 operational pain point—the detection-vs-remediation gap—but IAM JSON diffs have higher sandbox setup friction and lower visual drama in a 3-minute pitch than #1 or #2)*.

---

## Comparison Overview: 6 Evaluated Candidates

Six candidates were evaluated across all seven target focus areas and scored against the nine required criteria under a strict **8-hour maximum** build-and-demo constraint.

| Candidate | Primary Domains | Core AWS Services | Open-Source / Datasets Used | 8-Hr Feasibility | Demo Impact | Est. AWS Cost | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. AmberTrail (AIDA-Cloud)** | Cloud DFIR, Multi-Agent AI, Threat Intel, Detection | Bedrock (Nova), Strands SDK, S3, Athena, DynamoDB, IAM Access Analyzer, EventBridge | `invictus-ir/aws_dataset`, `flaws.cloud`, `SigmaHQ/sigma`, `pySigma-backend-athena`, OTX/AbuseIPDB | **High (6.5–7.5h)** | **Very High** | **\$0.20–\$1.50** | **#1 PICK (ADOPT)** |
| **2. Sentinel-MCP** | AI Agent Security, Web/API Security, IAM (NHI/Delegation) | Verified Permissions (Cedar), Bedrock Guardrails (`ApplyGuardrail`), API Gateway, Lambda, DynamoDB | `KryptosAI/mcp-seatbelt`, `ressl/mcpwn`, `OWASP MCP STG`, `cedar-policy/cedar` | **High (6.5–7.5h)** | **High** | **\$0.10–\$1.00** | **#2 RUNNER-UP** |
| **3. BlastGraph-Zelkova** | IAM, Cloud Security, Multi-Agent AI | IAM Access Analyzer (Policy Gen + Custom Checks), Bedrock, Lambda, DynamoDB, S3 | `DenizParlak/heimdall`, `PMapper`, `Cloudsplaining`, `iamlive`, `CloudGoat` | **Medium-High (7–8h)** | **Medium-High** | **\$0.10–\$1.00** | **#3 ALTERNATIVE** |
| **4. ShadowSpec Defender** | Web/API Security, Cloud Security | API Gateway, AWS WAFv2, Bedrock, S3, Athena, Lambda | `schemathesis`, `akto`, OWASP API Top 10 | **Medium (7.5–8h+)** | **Medium** | **\$1.00–\$3.00** | **BACKLOG** |
| **5. STIX-to-Edge** | Threat Intel, Network Security | Network Firewall, EventBridge, Lambda, S3 | MISP/TAXII, `pySigma`, Suricata rules | **Low-Medium (8h+)** | **Low-Medium** | **\$3.50–\$8.00** | **REJECT (Glue-Heavy)** |
| **6. KubeSentinel (eBPF)** | Container & Network Security, Automated Detection | EKS, GuardDuty Runtime Monitoring, EventBridge, Bedrock | Cilium `Tetragon`, `Falco`, `Stratus Red Team` | **Very Low (>12h)** | **High (if working)** | **\$5.00–\$15.00** | **REJECT (8h Infeasible)** |

---

## 1. Hackathon & AWS Ecosystem Context (December 2026)

### 1.1 AWS Winter Hacks Context & Judging Alignment
**AWS Winter Hacks** is Event 03 of the **Bharat Builds Tour** (December 17–20, 2026), organized by **WeMakeDevs** in collaboration with the **AWS Builder Center** [11] `[SOURCED]`. It uses an open-brief format encouraging university teams (1–4 members) to build practical, cloud-native solutions leveraging **AWS services and open-source tools** [11][12] `[SOURCED]`. Prizes include a ₹10 Lakh total pool (\$3,000 in AWS credits for 1st place) and fast-track Amazon interviews [11] `[SOURCED]`.

Across AWS-sponsored AI and security hackathons (including AWS AI Agents Hackathons and AWS x A10 Hack on Devpost), judging rubrics consistently emphasize five pillars [13][14][15]:
1. **Meaningful AWS Integration & Architecture:** Deep, idiomatic use of native AWS services (e.g., Bedrock, Strands, Lambda, DynamoDB, Verified Permissions, IAM Access Analyzer) rather than calling a single external API from a localhost wrapper [13][14] `[VERIFIED]`.
2. **Security & Responsible AI:** Least-privilege IAM roles (no `*` admin wildcards in the demo itself), no hardcoded secrets, and deterministic safety/hallucination guardrails [13][14] `[SOURCED]`.
3. **Originality & Problem-Solution Fit:** Solving a documented real-world engineering gap rather than cloning an existing vendor feature [13] `[SOURCED]`.
4. **Feasibility & Reliability:** Live, reproducible execution during the demo without brittle setup [13][15] `[SOURCED]`.
5. **Demo Clarity:** Clear architecture visualization and end-to-end execution within a 3–5 minute walkthrough [13] `[SOURCED]`.

### 1.2 Critical AWS Service Realities & Constraints (Dec 2026)
Research into current AWS service lifecycles and pricing revealed three decisive constraints that shape what can realistically be built in **8 hours**:

* **Constraint 1 — CloudTrail Lake Closed to New Customers (May 31, 2026):** AWS officially stopped accepting new customer sign-ups for **AWS CloudTrail Lake** on May 31, 2026 [6] `[SOURCED]`. Any project assuming a fresh hackathon AWS account can spin up a new CloudTrail Lake event data store will fail immediately. **Transferable Fix:** Route CloudTrail JSON/Parquet logs through **Amazon S3 + Amazon Athena** (with Glue/partition projection) or **Amazon CloudWatch** [6][16] `[VERIFIED]`.
* **Constraint 2 — Collision with Official "AWS Security Agent":** Introduced in preview at AWS re:Invent 2025 (and expanded with **AWS Continuum** for penetration testing), AWS already offers a native frontier **AWS Security Agent** covering design security reviews, context-aware code review, and on-demand web app penetration testing [7][17] `[SOURCED]`. Building a generic "Bedrock code scanner" or "LLM web pentester" directly competes with AWS's own native tool and looks derivative to AWS judges `[REASONED]`.
* **Constraint 3 — Setup Latency vs. Serverless Speed in an 8-Hour Window:**
  * *High-Friction Services (Avoid for 8h):* Amazon EKS control plane + managed node groups + eBPF DaemonSets (`Tetragon`/`Falco`), Amazon Neptune VPC clusters, Amazon Security Lake (requires AWS Organizations delegated admin + multi-account config + ~\$0.035/GB normalization [16]), and AWS Network Firewall (~\$0.395/hr endpoint + VPC routing tables) `[REASONED]`.
  * *Zero-Friction Serverless Stack (Adopt for 8h):* **Amazon Bedrock** (Nova Micro ~\$0.035/1M input tokens, Nova Lite ~\$0.06/1M input tokens, Nova Pro ~\$0.80/1M input tokens [18]), **Strands Agents SDK** (`strands-agents/sdk-python` [19]), **AWS Lambda** (permanent free tier: 1M requests/mo [20]), **Amazon DynamoDB** (always-free 25 GB / 25 WCU+RCU [20]), **Amazon Athena** (\$5/TB scanned; pennies for MB-scale logs [16]), **IAM Access Analyzer** (`generate_policy` & `validate_policy` free; `check_no_new_access` ~\$0.002/call [8]), **Amazon Verified Permissions** (Cedar, ~\$5/1M requests with free starter quota [20]), and **Bedrock Guardrails** (~\$0.10–\$0.15 per 1,000 text units [18]) `[VERIFIED]`.

---

## 2. Mechanism-Level Teardown of Existing Tools, Repos & Research

Following `product-teardown` discipline, each existing product, GitHub repository, and academic framework is decomposed into **observed mechanism**, **failure modes**, and **transferable design verdict** (`OBSERVED` vs `INFERRED` / `HYPOTHESIS`).

### 2.1 `prowler-cloud/prowler` + `prowler-security-findings-agent` (AWS GenAI Ops)
* **Source Evidence (`OBSERVED`):** Prowler runs inside an ECS Fargate task, emits findings in **OCSF JSON** to S3 and **ASFF** to Security Hub (`-S`), triggers an ingestion Lambda on `S3:ObjectCreated` to store findings in DynamoDB, and invokes Bedrock (`Nova Lite` / `Claude` via Converse API) to generate remediation Bash/CDK v2 playbooks without sending telemetry to external SaaS [21][22] `[SOURCED]`.
* **Mechanism & Failure Modes (`INFERRED`):** Purely *posture-snapshot* driven. It evaluates static configuration state rather than temporal attacker behavior in CloudTrail, and its LLM remediation generator does not formally verify that generated IAM/CDK fixes won't break active workloads or introduce new access `[REASONED]`.
* **Transferable Pattern (`ADOPT`):** Keep all telemetry inside the tenant's AWS account (S3 -> Lambda -> DynamoDB -> Bedrock Converse API) and standardize outputs on **OCSF JSON** [22].

### 2.2 `aws-samples/sample-incident-response-agent` & AIDA (`arXiv:2610.10608`) / CORTEX (`arXiv:2510.00311`)
* **Source Evidence (`OBSERVED`):**
  * **AIDA (Oct 2026):** Across 1,247 multi-stage alerts in **ALERT-BENCH**, five single-agent/self-review baselines missed **≥40.4% of attacks** because agents accepted empty log-query results as proof of benign activity [1] `[SOURCED]`. AIDA solved this using **dialectical adversarial roles** (Investigator vs. Challenger) and an **append-only Investigation Ledger**, raising F1 to **0.958** and dropping false negatives to **3.1%** [1][23] `[SOURCED]`.
  * **CORTEX (Sept 2025):** Splits triage into specialized **Behavior-Analysis**, **Evidence-Gathering**, and **Reasoning** agents, reducing false positives over single-agent LLMs [24] `[SOURCED]`.
  * **`aws-samples/sample-incident-response-agent`:** Executes a 6-phase read-only workflow mapped to MITRE ATT&CK / AWS TTC, explicitly treating missing telemetry and `AccessDenied` calls as high-signal evidence [5] `[SOURCED]`.
* **Failure Modes of Naive SOC Agents (`OBSERVED` on Reddit & benchmarks):** Community post-mortems on `r/cybersecurity` and `r/AI_Agents` highlight **authority-framing bias** (agents deferring to fake "pre-approved ticket" text in logs), **hallucinated cross-log correlations**, **runaway token burn** when LLMs write raw SQL blindly, and **self-inflicted outages** from unverified auto-remediation [25] `[SOURCED]`.
* **Transferable Pattern (`ADOPT`):** Combine **deterministic-first enrichment** (pre-compiled `pySigma` Athena queries + SDK lookups) with AIDA's **append-only DynamoDB Investigation Ledger** and **Adversarial Skeptic Agent**, and restrict remediation to *staged, non-destructive diffs* (e.g., Permission Boundaries, never auto-deleting prod roles) [1][25].

### 2.3 `DenizParlak/heimdall`, `nccgroup/PMapper`, `salesforce/cloudsplaining`, `iamlive` & AWS Zelkova
* **Source Evidence (`OBSERVED`):** `Heimdall` scans 10+ AWS services and Terraform plans to map 50+ IAM privilege-escalation vectors (`PassRole`, `CreatePolicyVersion`, `AssumeRole`) into 85+ MITRE ATT&CK chains [26] `[SOURCED]`. `Cloudsplaining` flags `Resource: "*"` wildcards [27] `[SOURCED]`. `iamlive` captures live SDK calls via Client-Side Monitoring to synthesize least-privilege policies [28] `[SOURCED]`. AWS **Zelkova** uses SMT solvers (powering IAM Access Analyzer) to mathematically prove policy reachability [29] `[SOURCED]`.
* **Failure Modes (`OBSERVED` on `r/aws`):** Practitioners report intense friction between *detection* and *remediation*: scanners constantly flag over-permissioned IAM roles, yet engineers refuse to apply auto-generated restrictive policies for fear of breaking production workloads (`Detection-vs-Remediation Gap`) [30] `[SOURCED]`.
* **Transferable Pattern (`ADOPT`):** Pair graph-based escalation detection (`PassRole` / `AssumeRole` edges) with **IAM Access Analyzer `validate_policy` + `check_no_new_access`** so proposed fixes are *mathematically verified* rather than LLM guesses [8][29].

### 2.4 `KryptosAI/mcp-seatbelt`, `ressl/mcpwn`, & `aws-samples/aws-incident-response-playbooks`
* **Source Evidence (`OBSERVED`):** `mcpwn` scans MCP servers for `MCP-001` (Tool Poisoning), `MCP-002` (Prompt Injection via tool I/O), and `MCP-010` (Rug Pulls) [31] `[SOURCED]`. `mcp-seatbelt` acts as an L7 JSON-RPC 2.0 proxy enforcing default-deny policies and inline credential redaction [32] `[SOURCED]`. `aws-incident-response-playbooks` explicitly documents Bedrock AgentCore attack vectors: Token Vault theft, Cognito JWT theft, Cedar authorization bypass, and memory poisoning [33] `[SOURCED]`. Real-world GitHub MCP server exploits showed indirect prompt injection in a public repo issue hijacking an authenticated agent to exfiltrate private repos [34] `[SOURCED]`.
* **Transferable Pattern (`ADOPT`):** Never rely on LLM system prompts for tool safety; enforce deterministic policy checks (**Cedar / AWS Verified Permissions**) plus session-level **data-taint tracking** at the MCP JSON-RPC boundary [32][34].

### 2.5 `invictus-ir/Invictus-AWS`, `invictus-ir/Sigma-AWS`, `datadog/stratus-red-team` & `flaws.cloud`
* **Source Evidence (`OBSERVED`):** `Stratus Red Team` executes atomic AWS attack techniques mapped to MITRE ATT&CK [35] `[SOURCED]`. `invictus-ir/aws_dataset` packages raw CloudTrail logs from Stratus Red Team attacks [2], while Summit Route's `flaws.cloud` provides multi-year real-world anonymized CloudTrail attacker logs [3] `[SOURCED]`. `invictus-ir/Sigma-AWS` pairs `SigmaHQ/sigma` rules with Athena queries via **`pySigma-backend-athena`** [36][4] `[SOURCED]`.
* **Transferable Pattern (`ADOPT`):** Do *not* waste 3 hours of an 8-hour hackathon waiting for live AWS GuardDuty/CloudTrail propagation (15–30 min delay [28]). Seed S3 with `invictus-ir/aws_dataset` + `flaws.cloud` for instant, repeatable Athena forensic demos, optionally augmented with 1–2 live IAM/S3 events `[REASONED]`.

### 2.6 Rejected Patterns ("What NOT to Build")
* **Generic "Chat-with-Your-Logs" RAG Wrapper (`REJECT`):** Vulnerable to single-pass >40.4% miss rates [1] and adds zero architectural differentiation over Amazon Q or raw Bedrock prompts.
* **Pure SAST / Web Pentest LLM Wrapper (`REJECT`):** Redundant with AWS's own preview **AWS Security Agent** [7] and prone to high false positives.
* **Unconstrained Auto-Remediation (`REJECT`):** Directly condemned by `r/aws` and `r/cybersecurity` operators for causing self-inflicted production outages and lockouts [25][30].

---

## 3. Evaluation of Candidate Projects (All 9 Mandatory Criteria)

### Candidate 1: AmberTrail (AIDA-Cloud) — Adversarial Multi-Agent Cloud DFIR & Threat-Hunt Engine
*Focus Areas: Cloud/AWS Security · Multi-Agent AI · Threat Intelligence & Digital Forensics · Automated Threat Investigation*

1. **Cybersecurity Problem Solved:** Eliminates both **SOC alert fatigue** and the **40.4%+ false-negative silent-miss rate** of single-pass AI triage agents [1] during AWS CloudTrail incident investigations—specifically catching stealth evasion (e.g., `StopLogging`, `DeleteTrail`, `AccessDenied` enumeration probes, and multi-hop `AssumeRole` escalation) [5][37].
2. **Differentiation from Existing Solutions:** Unlike `prowler-security-findings-agent` (static posture only) [22] or `aws-samples/sample-incident-response-agent` (single workflow) [5], AmberTrail implements **AIDA's dialectical Prosecutor-vs-Skeptic architecture** backed by an **immutable DynamoDB Investigation Ledger** [1], pairs it with **deterministic `pySigma` -> Athena SQL compilation** (so the LLM never hallucinates SQL) [4], enriches IOCs via **OTX/AbuseIPDB**, and validates non-destructive IAM remediation diffs via **IAM Access Analyzer** [8].
3. **AWS Services & Meaningful Integration:**
   * **Amazon Bedrock (Nova Lite for fast parsing/enrichment + Nova Pro for Dialectical Judge)** via **Strands Agents SDK** [18][19].
   * **Amazon S3 + Amazon Athena:** Serverless OCSF/CloudTrail log lake (bypassing the May 2026 CloudTrail Lake deprecation [6]).
   * **Amazon DynamoDB:** Append-only **Investigation Ledger** recording every query, raw evidence hash, agent claim, and skeptic challenge (preventing silent evidence retraction [1]).
   * **AWS Lambda / API Gateway (or FastAPI) + EventBridge:** Deterministic Sigma-to-Athena query runner and alert intake.
   * **AWS IAM Access Analyzer (`validate_policy`):** Verifies any proposed containment Permission Boundary before presenting it to the human operator [8].
4. **Datasets, APIs & Open-Source Tools:** `invictus-ir/aws_dataset` (Stratus Red Team CloudTrail logs) [2], Summit Route `flaws.cloud` CloudTrail dataset [3], `SigmaHQ/sigma` AWS CloudTrail rules + `pySigma-backend-athena` [4][36], `strands-agents/sdk-python` [19], AbuseIPDB free API (1,000 IP checks/day) [38], AlienVault OTX free API [39], and OCSF schema.
5. **Technical Architecture:**
   * *Layer 1 (Deterministic Enrichment):* Alert/trigger -> Lambda runs pre-compiled `pySigma` Athena queries against S3 CloudTrail logs + fetches IAM role metadata + queries AbuseIPDB/OTX.
   * *Layer 2 (Strands Multi-Agent Dialectical Loop):* **Hunter Agent** builds attack hypothesis from telemetry -> **Skeptic Agent** challenges premature dismissals and specifically queries for missing logs (`StopLogging`, `AccessDenied` spikes, gap windows) -> **Judge Agent** scores evidence sufficiency -> every step written immutably to **DynamoDB Ledger**.
   * *Layer 3 (Verified Output):* Emits OCSF Incident JSON, MITRE ATT&CK chain visualization, and a **staged IAM Permission Boundary diff** validated by `accessanalyzer:ValidatePolicy`.
6. **8-Hour MVP Feasibility:** **Very High (6.5–7.5 hours).** Zero VPC/EKS/Neptune bottlenecks; S3 + Athena + DynamoDB + Bedrock Converse API work out of the box in minutes `[REASONED]`.
7. **Demo Potential, Innovation & Competitiveness:** **Exceptional.** A live split-screen demo showing *(a)* a naive single-LLM agent dismissing a stealth CloudTrail attack when a primary log search returns empty vs. *(b)* AmberTrail's Skeptic Agent flagging the missing-log gap, uncovering the full `AssumeRole` -> `GetSecretValue` chain, and proving the containment policy passes Access Analyzer is immediately memorable to AWS judges `[REASONED]`.
8. **Estimated Dev Time & Technical Challenges:**
   * *Time:* ~7 hours (1h S3/Athena dataset setup + Glue table; 1.5h `pySigma` + OTX/AbuseIPDB enrichment Lambda/module; 2.5h Strands Prosecutor/Skeptic/Judge + DynamoDB Ledger; 1.5h Next.js/Streamlit timeline + MITRE + diff UI; 0.5h rehearsal/recording).
   * *Challenges:* Athena cold-start/partition tuning (mitigated by partition projection + compact Parquet/JSON slice from `aws_dataset`); Bedrock rate limits (mitigated by using Nova Lite for workers and deterministic SQL first).
9. **AWS Costs & Service Availability:**
   * *Availability:* All services GA in major regions (`us-east-1`, `us-west-2`, `ap-south-1`). Avoids deprecated CloudTrail Lake [6].
   * *Cost:* Athena (\$5/TB scanned -> <\$0.05 for <1 GB test corpus [16]), DynamoDB (Always-Free tier [20]), Lambda (Permanent Free tier [20]), IAM Access Analyzer `validate_policy` (\$0 [8]), Bedrock Nova Lite/Pro (~500K tokens total ≈ **\$0.20–\$1.00** [18]). **Total: < \$1.50** `[ESTIMATED]`.

---

### Candidate 2: Sentinel-MCP — Zero-Trust Cedar & Taint-Tracking Gateway for AI/MCP Agents
*Focus Areas: AI Agent Security · Web/API Security · IAM (Non-Human Identity & Delegation)*

1. **Cybersecurity Problem Solved:** Stops **indirect prompt injection (`MCP-002`)**, **tool poisoning (`MCP-001`)**, **tool rug pulls (`MCP-010`)**, and **confused-deputy data exfiltration** in AI coding and cloud agents connected via the Model Context Protocol (MCP) [31][34] `[SOURCED]`.
2. **Differentiation from Existing Solutions:** `KryptosAI/mcp-seatbelt` uses static local YAML allow/deny rules [32], while LLM-only guardrails fail against obfuscated indirect injections [34]. Sentinel-MCP combines **dynamic session taint tracking** (marking a session `TAINTED_UNTRUSTED` whenever an agent reads external issues/web data) with **AWS Verified Permissions (Cedar)** formal policy enforcement and **Amazon Bedrock Guardrails (`ApplyGuardrail`)** PII/prompt-attack inspection `[REASONED]`.
3. **AWS Services & Meaningful Integration:**
   * **Amazon Verified Permissions (Cedar):** Evaluates deterministic authorization policies (e.g., `forbid` `s3:PutObject` or `github:CreatePR` when `context.session_taint == "UNTRUSTED"`).
   * **Amazon Bedrock Guardrails (`ApplyGuardrail`):** Scans tool outputs/inputs for indirect prompt injections and redacts AWS keys/PII inline [40].
   * **AWS Lambda + API Gateway + DynamoDB:** Serverless MCP L7 JSON-RPC inspection proxy + per-session taint & tool-schema hash store (detecting `MCP-010` rug-pull schema mutations).
4. **Datasets, APIs & Open-Source Tools:** `cedar-policy/cedar` [41], `KryptosAI/mcp-seatbelt` rule patterns [32], `ressl/mcpwn` vulnerability test vectors [31], `OWASP/MCP-Security-Testing-Guide` [42], Strands Agents SDK [19].
5. **Technical Architecture:** MCP Client (Strands Agent) -> HTTP/SSE JSON-RPC Proxy (API Gateway + Lambda) -> *(1) Tool-Schema Hash Integrity Check (`MCP-010`)* -> *(2) Bedrock `ApplyGuardrail` Prompt-Attack & Secret Scan* -> *(3) Verified Permissions `IsAuthorized` check against DynamoDB Session Taint* -> Upstream MCP Tool (`S3`, `GitHub`, `Shell`).
6. **8-Hour MVP Feasibility:** **High (6.5–7.5 hours).** All serverless; mock/local MCP tools (e.g., a Public Issue Reader + Private AWS Secret/S3 Tool) are fast to spin up cleanly `[REASONED]`.
7. **Demo Potential, Innovation & Competitiveness:** **High.** Live split-screen attack: an unguarded Strands agent reads a poisoned public GitHub issue and exfiltrates an `.env` / IAM key; toggling Sentinel-MCP triggers `ApplyGuardrail` + Cedar `DENY` on the tainted session in real time `[REASONED]`.
8. **Estimated Dev Time & Technical Challenges:**
   * *Time:* ~7 hours (1.5h MCP JSON-RPC proxy + 2 demo MCP servers; 2h Verified Permissions Cedar policy store + DynamoDB taint state; 1.5h Bedrock `ApplyGuardrail` + tool-hash drift detector; 2h live attack/defense dashboard).
   * *Challenges:* Cedar schema design in Verified Permissions can be finicky under time pressure (mitigated by keeping a clean 3-entity Cedar schema: `Agent`, `ToolAction`, `Resource` with `sessionTaint` context).
9. **AWS Costs & Service Availability:**
   * *Availability:* Verified Permissions, Bedrock Guardrails, Lambda, DynamoDB GA in major regions.
   * *Cost:* Verified Permissions (~\$5/1M requests + free tier [20]), Bedrock Guardrails (~\$0.15/1K text units [18]), Lambda/DynamoDB free tier [20]. **Total: < \$1.00** `[ESTIMATED]`.

---

### Candidate 3: BlastGraph-Zelkova — Graph-Guided, Formally Verified IAM Least-Privilege Remediator
*Focus Areas: Identity & Access Management · Cloud/AWS Security · AI Agents*

1. **Cybersecurity Problem Solved:** Closes the **`r/aws` Detection-vs-Remediation Gap** [30]: teams know their IAM roles have wildcard `*` and `PassRole` escalation paths, but cannot safely tighten them without breaking production workloads.
2. **Differentiation from Existing Solutions:** `Heimdall` and `PMapper` map attack paths [26][43], and `Cloudsplaining` flags wildcards [27], but none close the loop with **formally verified, workload-safe remediation diffs**. BlastGraph-Zelkova combines a multi-hop privilege-escalation graph with **CloudTrail / `iamlive` observed-usage pruning** and **AWS IAM Access Analyzer (`validate_policy` + `check_no_new_access` / `check_access_not_granted`)** powered by **Zelkova** [8][29] to prove mathematically that the remediated policy breaks the escalation edge while preserving observed actions.
3. **AWS Services & Meaningful Integration:**
   * **AWS IAM Access Analyzer:** `generate_policy` (free [8]), `validate_policy` (free [8]), and `check_no_new_access` / `check_access_not_granted` (~\$0.002/call [8]).
   * **Amazon Bedrock (Nova Lite/Pro) + Strands SDK:** Translates graph findings + observed CloudTrail/CSM calls into minimal Terraform/IAM JSON PR diffs and explains attack chains.
   * **Amazon S3 + Athena + DynamoDB + Lambda:** Stores historical IAM snapshots, CloudTrail usage slices, and verified remediation PR history.
4. **Datasets, APIs & Open-Source Tools:** `DenizParlak/heimdall` escalation rules (50+ patterns) [26], `iann0036/iamlive` [28], `RhinoSecurityLabs/cloudgoat` (1–2 lightweight IAM escalation Terraform scenarios deployed in a sandbox account) [44], `NetworkX` + Cytoscape/React Flow for blast-radius graphs.
5. **Technical Architecture:** Boto3 IAM/Terraform parser -> NetworkX Escalation Graph (identifies `CreatePolicyVersion`, `PassRole+Lambda`, `AssumeRole` paths to Admin) -> Usage Diff (joins against `iamlive`/CloudTrail observed actions) -> Bedrock Agent drafts pruned IAM JSON + Terraform diff -> **Zelkova Gate (`Access Analyzer` `check_access_not_granted` + `validate_policy`)** verifies admin escalation is mathematically unreachable -> Dry-run `iam:SimulatePrincipalPolicy` confirms legitimate API calls still return `allowed`.
6. **8-Hour MVP Feasibility:** **Medium-High (7–8 hours).** `iam:SimulatePrincipalPolicy` + `Access Analyzer` + NetworkX run in seconds, though deploying realistic CloudGoat roles safely requires careful sandbox cleanup `[REASONED]`.
7. **Demo Potential, Innovation & Competitiveness:** **Medium-High.** Interactive blast-radius graph turning red-to-green as an escalation path is pruned and mathematically verified (`Access Analyzer: PASS`, `SimulatePrincipalPolicy: PASS`) is deeply respected by senior AWS architects, though slightly less visceral for general judges than a live SOC attack hunt or prompt-injection block `[REASONED]`.
8. **Estimated Dev Time & Technical Challenges:**
   * *Time:* ~7.5–8 hours (2h Boto3 + NetworkX escalation graph; 1.5h CloudGoat vulnerable IAM testbed + `iamlive`/CloudTrail trace; 2h Bedrock synthesis + Access Analyzer + `SimulatePrincipalPolicy` verifier; 2h graph UI).
   * *Challenges:* Handling condition keys (`aws:RequestedRegion`, `iam:PassedToService`) accurately in NetworkX without false positives; `generate_policy` requires live CloudTrail history (mitigated by combining `iamlive` CSM local traces + `SimulatePrincipalPolicy`).
9. **AWS Costs & Service Availability:**
   * *Availability:* IAM Access Analyzer, `SimulatePrincipalPolicy`, Bedrock GA across regions.
   * *Cost:* `validate_policy` & `generate_policy` = \$0 [8]; `check_no_new_access` ≈ \$0.002/call [8]; Bedrock Nova < \$0.50 [18]. **Total: < \$1.00** `[ESTIMATED]`.

---

### Candidate 4: ShadowSpec Defender — Spec-vs-Traffic Shadow API Discovery & Staged AWS WAFv2 Patching
*Focus Areas: Web/API Security · Cloud Security*

* **Problem & Mechanism:** Diffs **AWS API Gateway / ALB access logs** against OpenAPI 3.x specs to uncover undocumented Shadow/Zombie APIs (OWASP API9), runs **Schemathesis** property-based fuzzing in staging for BOLA/BOPLA (API1/API3) [45], and uses Bedrock to draft staged **AWS WAFv2** custom JSON rules.
* **Why Backlog (Not Top 3):** AWS WAFv2 rule-group propagation takes 1–3 minutes per edit and risks false-positive traffic drops; deploying a realistic multi-tenant vulnerable API + API Gateway + ALB logging + Schemathesis fuzzing + WAFv2 loop leaves thin margin in 8 hours, and overlaps partially with AWS Security Agent's Continuum pentester [7] `[REASONED]`. **Est. Cost:** \$1–\$3.

### Candidate 5: STIX-to-Edge — Automated MISP/OTX -> Sigma/Suricata -> AWS Network Firewall Compiler
*Focus Areas: Threat Intelligence · Network Security*

* **Problem & Mechanism:** Polls STIX/TAXII / OTX feeds and `SigmaHQ` rules, translates IOCs into Suricata signatures, and pushes them to AWS Network Firewall stateful rule groups.
* **Why Rejected:** Almost entirely deterministic Python string translation where AI adds negligible genuine security engineering; plus **AWS Network Firewall** requires multi-subnet VPC routing (IGW edge association + firewall subnet) and costs ~\$0.395/hr per endpoint, wasting precious setup hours for a static rule-pusher demo `[REASONED]`.

### Candidate 6: KubeSentinel — EKS eBPF Runtime Enforcement (`Tetragon`) + AI Pod Quarantine
*Focus Areas: Network & Container Security · Automated Detection*

* **Problem & Mechanism:** Runs **Cilium Tetragon** `TracingPolicy` eBPF hooks [46] + **GuardDuty Runtime Monitoring** on **Amazon EKS** to kill reverse shells (`SIGKILL`) and trigger Bedrock root-cause correlation.
* **Why Rejected (8-Hour Blocker):** EKS cluster creation alone takes **15–25 minutes**, plus VPC/NAT Gateway setup, IRSA/Pod Identity, DaemonSet eBPF BTF compatibility debugging, and live container-breakout simulation—routinely consuming 6–10+ hours before writing a single line of AI/security correlation logic `[REASONED]`. Unviable under a strict **8-hour** build-and-demo limit.

---

## 4. Top 3 Comparison & Final Recommendation

| Criterion (Weight) | #1 AmberTrail (AIDA-Cloud) | #2 Sentinel-MCP | #3 BlastGraph-Zelkova |
| :--- | :--- | :--- | :--- |
| **8-Hour Working MVP Certainty** | **9.5 / 10** (Zero cluster/VPC spinup; pre-seeded `aws_dataset` + `flaws.cloud` guarantees deterministic replay) | **9.0 / 10** (Pure serverless proxy + local/mock MCP servers; instant live exploit test) | **8.0 / 10** (Needs realistic CloudGoat IAM roles + policy simulation tuning) |
| **Depth of AWS Integration** | **9.5 / 10** (Bedrock Nova, Strands SDK, S3, Athena, DynamoDB, IAM Access Analyzer, EventBridge, OCSF/ASFF) | **9.0 / 10** (Verified Permissions/Cedar, Bedrock Guardrails `ApplyGuardrail`, API GW, Lambda, DynamoDB) | **9.5 / 10** (Zelkova / IAM Access Analyzer, `SimulatePrincipalPolicy`, Bedrock, S3, DynamoDB) |
| **Research & Engineering Rigor** | **10 / 10** (Directly implements Oct 2026 AIDA `arXiv:2610.10608` + `pySigma` + OCSF + MITRE ATT&CK + CTI) | **9.0 / 10** (Formal Cedar RBAC/ABAC + taint tracking + OWASP MCP STG) | **9.0 / 10** (Graph attack paths + SMT formal verification via Zelkova) |
| **3-Min Demo Drama & Clarity** | **9.5 / 10** (Baseline LLM *fails* -> Adversarial Ledger *catches* stealth attack -> verified boundary diff) | **9.5 / 10** (Live prompt-injection hijack succeeds unguarded -> blocked in real time by Cedar + Guardrails) | **8.0 / 10** (Attack graph goes red->green + formal proof badge; slightly drier for non-IAM judges) |
| **AWS Cost (Hackathon)** | **< \$1.50** | **< \$1.00** | **< \$1.00** |

### Final Pick: **AmberTrail (AIDA-Cloud)**
**AmberTrail** wins because it hits the sweet spot across **technical depth, multi-domain breadth (Cloud + Multi-Agent AI + DFIR + Threat Intel + IAM containment), research grounding (`AIDA` + `CORTEX`), zero infrastructure blockers, and unmistakable live demo proof** within 8 hours `[REASONED]`.

### 4.1 Realistic 8-Hour Execution & Demo Blueprint (AmberTrail)

**Strict Rule:** Build *only* what can be demonstrated live at Hour 8. No multi-region Organizations setup, no EKS, no CloudTrail Lake.

* **Hours 0:00–1:00 — Data Lake & Ground-Truth Corpus (S3 + Athena + Datasets):**
  * Upload a curated subset of **`invictus-ir/aws_dataset`** (Stratus Red Team CloudTrail traces) and **`flaws.cloud`** logs into an **Amazon S3** bucket (`s3://ambertrail-logs/`) [2][3].
  * Create one **Amazon Athena** CloudTrail table (with partition projection so zero `MSCK REPAIR` lag occurs) and verify 3 sample SQL queries return in <3 seconds.
  * *(Optional bonus if AWS account is already active)*: Enable a single-region CloudTrail trail to the same S3 bucket and run 1 benign `sts:GetCallerIdentity` + simulated denied `iam:CreateUser` call.
* **Hours 1:00–2:30 — Deterministic Enrichment & `pySigma` Engine:**
  * Install `pysigma` + `pysigma-backend-athena` [4]; load 5–8 high-signal **SigmaHQ AWS CloudTrail rules** (`StopLogging`, `DeleteTrail`, `CreateAccessKey`, `AssumeRole` cross-account, `GetSecretValue` burst) [36] and compile them deterministically into Athena SQL.
  * Build a Python **Enrichment Service** (runnable locally via FastAPI or deployed on **AWS Lambda**) that executes the Athena queries, enriches anomalous source IPs with **AbuseIPDB** (free 1,000/day tier) [38] and **AlienVault OTX** [39], and pulls IAM role trust/inline policies via `boto3` (with fallback to cached snapshot JSON for the historical `aws_dataset` roles).
* **Hours 2:30–5:30 — Strands Multi-Agent Dialectical Loop + DynamoDB Ledger:**
  * Create an **Amazon DynamoDB** table `AmberTrail_Events` (`investigation_id` PK, `seq_id` SK) storing every hypothesis, raw Athena query hash, CTI score, and challenge immutably [1].
  * Implement 3 specialized agents using **`strands-agents/sdk-python`** [19] + **Amazon Bedrock** (`Nova Lite` for Hunter/Skeptic workers, `Nova Pro` for Judge):
    1. **Prosecutor / Hunter Agent:** Formulates the attack chain from deterministic Athena + CTI hits.
    2. **Adversarial Skeptic Agent:** Independently inspects the DynamoDB Ledger; *forbids* closing an alert if initial queries return empty without first running a **Telemetry-Gap Check** (`StopLogging`, `UpdateTrail`, `AccessDenied` bursts, timestamp gaps) [1][5].
    3. **Judge & Containment Agent:** Synthesizes the final **OCSF JSON finding**, maps steps to **MITRE ATT&CK**, drafts a **non-destructive IAM Permission Boundary** JSON, and runs **`accessanalyzer:ValidatePolicy`** (`boto3`) to confirm zero syntax/security-warning errors [8].
  * Also expose a **"Naive Single-Prompt Baseline"** toggle on the same incident so judges can watch the baseline fail vs. AmberTrail succeed live!
* **Hours 5:30–7:15 — Investigation Console UI (Streamlit or Next.js):**
  * 4 clean panels: *(1)* Alert Queue + **Naive Baseline vs. AmberTrail** toggle; *(2)* Live **DynamoDB Investigation Ledger** stream (Prosecutor claim -> Skeptic challenge -> Evidence proof); *(3)* Interactive **Attack Timeline & MITRE ATT&CK Matrix** + CTI IP badges; *(4)* **Verified Containment Diff** (`Access Analyzer: VALIDATED`, exportable OCSF JSON).
* **Hours 7:15–8:00 — End-to-End Dry Run, IAM Least-Privilege Check & Video Backup:**
  * Verify AmberTrail's own AWS execution role has strict least privilege (read-only S3/Athena/IAM + `dynamodb:PutItem`/`Query` on `AmberTrail_Events` + `bedrock:InvokeModel` + `accessanalyzer:ValidatePolicy`—no `*` admin roles).
  * Record a 3-minute clean backup demo video + commit architecture diagram and `README.md`.

---

## Contradictions

1. **Autonomous Remediation vs. Production Safety:** Several AWS sample architectures (e.g., `prowler-security-findings-agent` [22]) and hackathon winners emphasize automated remediation generation, whereas `r/aws` and `r/cybersecurity` practitioners explicitly warn that fully autonomous remediation causes lockouts and self-inflicted outages [25][30]. *Resolution in our recommendation:* Generate **formally validated, staged containment diffs** (Permission Boundaries verified via IAM Access Analyzer [8]) for human-approved 1-click apply rather than unguarded live mutation.
2. **CloudTrail Lake in Older Tutorials vs. 2026 Availability:** Numerous 2024–2025 AWS security blogs recommend CloudTrail Lake as the default SQL forensic store, contradicting AWS's **May 31, 2026 closure of CloudTrail Lake to new customers** [6]. *Resolution:* Explicitly replace CloudTrail Lake with **S3 + Athena** (or CloudWatch) for any new 2026 build [6].
3. **Single-Agent Simplicity vs. Investigation Recall:** Vendor marketing often frames single-prompt security copilots as sufficient for triage, contradicting the Oct 2026 **AIDA / ALERT-BENCH** empirical finding that single-agent/self-review baselines miss **≥40.4%** of multi-stage attacks [1].

---

## Gaps & Source-Set Bias

* **Source-Set Bias (Mandatory Check):** The primary research corpus is heavily **English-language, AWS-centric, and 2025–2026 academic/practitioner-oriented** (arXiv preprints, GitHub open-source security repositories, AWS official documentation, and English Reddit threads on `r/aws` and `r/cybersecurity`), which may under-represent non-AWS multi-cloud edge cases (Azure/GCP-native tooling) and localized Bharat Builds regional mentor preferences.
* **Unpublished Winter Hacks Rubric Granularity:** While Bharat Builds Tour / WeMakeDevs public event pages confirm the open-brief format, eligibility, and prize structure [11][12], an itemized point-by-point scoring sheet for Event 03 specifically is not publicly published; judging pillar weights were inferred from broader AWS hackathon rubrics [13][14][15].
* **Pre-Audit Paper Status:** `AIDA` (`arXiv:2610.10608`, Oct 2026) and `CORTEX` (`arXiv:2510.00311`, Sept 2025) are arXiv papers whose benchmark results reflect their respective testbeds (`ALERT-BENCH` and a private enterprise SOC dataset) rather than an independent third-party evaluation on `invictus-ir/aws_dataset`.
* **Runtime Benchmark Gap:** Exact end-to-end latency of Nova Lite + Nova Pro multi-agent turns under free-tier hackathon account throttling limits cannot be verified without running the live AWS account in Hour 1; mitigated via deterministic-first enrichment before LLM invocation.

---

## Conclusion

For **AWS Winter Hacks** under a strict **8-hour** ceiling, projects fail when they either *(a)* choose heavyweight infrastructure that stalls in provisioning (EKS + eBPF, Network Firewall, Neptune), *(b)* rely on services closed to new accounts (**CloudTrail Lake** post–May 31, 2026), or *(c)* wrap an LLM around raw logs or code—colliding with AWS's own preview **AWS Security Agent** and suffering the **≥40.4% miss rate** documented in **AIDA** (`arXiv:2610.10608`).

Building **AmberTrail (AIDA-Cloud)** avoids every one of those traps. By pairing deterministic **`pySigma` + Amazon Athena** hunting over real **`invictus-ir/aws_dataset`** and **`flaws.cloud`** logs with **Strands Agents SDK + Amazon Bedrock**, an **immutable DynamoDB Investigation Ledger**, free **AbuseIPDB/OTX** enrichment, and **IAM Access Analyzer**-verified containment diffs, a small team can ship a genuinely novel, deeply AWS-native, <\$1.50 MVP with an unforgettable side-by-side live demo inside 8 hours.

---

## Sources

**Quality distribution:** 39 primary · 5 secondary · 2 tertiary — healthy (primary sources anchor AWS service availability, pricing, datasets, open-source tooling, and arXiv benchmarks; Reddit threads provide practitioner pain-point context).

| # | Title / Subject | URL | Quality | Accessed |
|---|---|---|---|---|
| 1 | From Investigation Failures to Reliable SOC Agents: Understanding and Improving LLM-Based Alert Triage (AIDA / ALERT-BENCH, arXiv:2610.10608) | https://arxiv.org/abs/2610.10608 | primary | 2026-12-20 |
| 2 | Invictus Incident Response — AWS CloudTrail Attack Dataset (`invictus-ir/aws_dataset`) | https://github.com/invictus-ir/aws_dataset | primary | 2026-12-20 |
| 3 | Summit Route — `flaws.cloud` Public Anonymized CloudTrail Dataset | https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/ | primary | 2026-12-20 |
| 4 | `pySigma-backend-athena` (`SigmaHQ` / AWS Athena SQL Translation) | https://github.com/SigmaHQ/pySigma-backend-athena | primary | 2026-12-20 |
| 5 | AWS Samples — Sample Incident Response Agent (`aws-samples/sample-incident-response-agent`) | https://github.com/aws-samples/sample-incident-response-agent | primary | 2026-12-20 |
| 6 | AWS Documentation — CloudTrail Lake Availability Notice (Closed to New Customers May 31, 2026) | https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-lake.html | primary | 2026-12-20 |
| 7 | AWS — Introducing AWS Security Agent (Preview) & Continuum Pricing | https://aws.amazon.com/security-agent/ | primary | 2026-12-20 |
| 8 | AWS IAM Access Analyzer — Policy Generation, Validation & Custom Policy Checks Pricing | https://aws.amazon.com/iam/features/analyze-access/ | primary | 2026-12-20 |
| 9 | OCSF (Open Cybersecurity Schema Framework) & AWS Security Hub Integration | https://github.com/ocsf | primary | 2026-12-20 |
| 10 | MITRE ATT&CK Cloud Matrix | https://attack.mitre.org/matrices/enterprise/cloud/ | primary | 2026-12-20 |
| 11 | WeMakeDevs — Bharat Builds Tour: AWS Winter Hacks (Event 03, Dec 17–20, 2026) | https://www.wemakedevs.org/ | primary | 2026-12-20 |
| 12 | Internshala / Bharat Builds Tour Open Brief & AWS Tooling Overview | https://internshala.com/ | secondary | 2026-12-20 |
| 13 | Devpost — AWS AI Agents & Security Hackathon Judging Rubrics (2025–2026) | https://devpost.com/ | secondary | 2026-12-20 |
| 14 | AWS Builders / Amazon Q Developer Hackathon Evaluation Criteria | https://aws.amazon.com/ | primary | 2026-12-20 |
| 15 | Devpost — AWS x A10 Hack (SentinelOS & Burn: AI Agent Security, Nov 2026) | https://devpost.com/ | secondary | 2026-12-20 |
| 16 | Amazon Security Lake vs. DIY S3 + Athena Pricing Comparison | https://aws.amazon.com/security-lake/pricing/ | primary | 2026-12-20 |
| 17 | AWS Security Agent Task-Hour Billing & re:Invent 2025 Announcement | https://aws.amazon.com/blogs/aws/ | primary | 2026-12-20 |
| 18 | Amazon Nova & Bedrock Guardrails Pricing (Nova Micro/Lite/Pro, Guardrails Text Units) | https://aws.amazon.com/bedrock/pricing/ | primary | 2026-12-20 |
| 19 | Strands Agents SDK (`strands-agents/sdk-python`) | https://github.com/strands-agents/sdk-python | primary | 2026-12-20 |
| 20 | AWS Lambda, Amazon DynamoDB & Amazon Verified Permissions Pricing / Free Tiers | https://aws.amazon.com/free/ | primary | 2026-12-20 |
| 21 | Prowler Open-Source Cloud Security (`prowler-cloud/prowler`) | https://github.com/prowler-cloud/prowler | primary | 2026-12-20 |
| 22 | AWS Samples — GenAI Ops Demos (`prowler-security-findings-agent`) | https://github.com/aws-samples/sample-aws-genai-ops-demos | primary | 2026-12-20 |
| 23 | Scholar Inbox — AIDA Paper Evaluation Summary (F1 0.958, 3.1% FNR) | https://www.scholar-inbox.com/ | secondary | 2026-12-20 |
| 24 | CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage (`arXiv:2510.00311`, Sept 2025) | https://arxiv.org/abs/2510.00311 | primary | 2026-12-20 |
| 25 | Reddit (`r/cybersecurity`, `r/AI_Agents`) & Beacon Security — Why AI SOC Agents Fail & Authority Framing Flaws | https://www.reddit.com/r/cybersecurity/ | tertiary | 2026-12-20 |
| 26 | `DenizParlak/heimdall` — AWS Attack Path & Terraform IAM Scanner | https://github.com/DenizParlak/heimdall | primary | 2026-12-20 |
| 27 | Salesforce `cloudsplaining` — AWS IAM Least-Privilege Assessment | https://github.com/salesforce/cloudsplaining | primary | 2026-12-20 |
| 28 | `iann0036/iamlive` — Client-Side Monitoring IAM Policy Generator | https://github.com/iann0036/iamlive | primary | 2026-12-20 |
| 29 | AWS Automated Reasoning / Zelkova Formal Verification | https://aws.amazon.com/security/provable-security/ | primary | 2026-12-20 |
| 30 | Reddit (`r/aws`, `r/devops`) — AWS IAM Detection-vs-Remediation Gap & GuardDuty/SOC Pain Points | https://www.reddit.com/r/aws/ | tertiary | 2026-12-20 |
| 31 | `ressl/mcpwn` — MCP Server Vulnerability Scanner (`MCP-001`, `MCP-002`, `MCP-010`) | https://github.com/ressl/mcpwn | primary | 2026-12-20 |
| 32 | `KryptosAI/mcp-seatbelt` — Zero-Trust L7 JSON-RPC Proxy for MCP | https://github.com/KryptosAI/mcp-seatbelt | primary | 2026-12-20 |
| 33 | AWS Samples — Incident Response Playbooks for Bedrock AgentCore (`aws-samples/aws-incident-response-playbooks`) | https://github.com/aws-samples/aws-incident-response-playbooks | primary | 2026-12-20 |
| 34 | Runlayer — GitHub MCP Server Indirect Prompt Injection Analysis | https://www.runlayer.com/ | secondary | 2026-12-20 |
| 35 | Datadog — Stratus Red Team (`DataDog/stratus-red-team`) | https://github.com/DataDog/stratus-red-team | primary | 2026-12-20 |
| 36 | `SigmaHQ/sigma` & `invictus-ir/Sigma-AWS` Detection Rules | https://github.com/invictus-ir/Sigma-AWS | primary | 2026-12-20 |
| 37 | Invictus IR — `Invictus-AWS` Automated Incident Response Tool & `aws-cheatsheet` | https://github.com/invictus-ir/Invictus-AWS | primary | 2026-12-20 |
| 38 | AbuseIPDB API Pricing & Free Plan Rate Limits (1,000 checks/day) | https://www.abuseipdb.com/api | primary | 2026-12-20 |
| 39 | AlienVault OTX DirectConnect API Documentation | https://otx.alienvault.com/api | primary | 2026-12-20 |
| 40 | AWS Bedrock Guardrails (`ApplyGuardrail` API) | https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails.html | primary | 2026-12-20 |
| 41 | Cedar Policy Language (`cedar-policy/cedar`) | https://github.com/cedar-policy/cedar | primary | 2026-12-20 |
| 42 | OWASP MCP Security Testing Guide (`OWASP/MCP-Security-Testing-Guide`) | https://github.com/OWASP/MCP-Security-Testing-Guide | primary | 2026-12-20 |
| 43 | NCC Group — Principal Mapper (`nccgroup/PMapper`) | https://github.com/nccgroup/PMapper | primary | 2026-12-20 |
| 44 | Rhino Security Labs — CloudGoat (`RhinoSecurityLabs/cloudgoat`) | https://github.com/RhinoSecurityLabs/cloudgoat | primary | 2026-12-20 |
| 45 | `schemathesis/schemathesis` & `akto-api-security/akto` API Security Tools | https://github.com/schemathesis/schemathesis | primary | 2026-12-20 |
| 46 | Cilium Tetragon & CNCF Falco eBPF Container Security on AWS | https://tetragon.io/ | primary | 2026-12-20 |

**Evidence key:** `[VERIFIED]` corroborated across ≥2 independent, cited, dated sources · `[SOURCED]` stated by one named/cited source, not independently corroborated · `[REASONED]` analytical judgment/inference · `[ESTIMATED]` calculation or stated assumption.
