# AmberLock — Ubiquitous Domain Glossary

Canonical domain vocabulary for AmberLock's Clean/Hexagonal Architecture, Cedar authorization policies, and Sharp-Edges fail-closed invariants (`ARCHITECTURE.md`).

| Term | Architectural Role | Definition & Security Invariant |
| :--- | :--- | :--- |
| **TaintState** | Semantic Enum (`domain`) | Session provenance state: `CLEAN` or `TAINTED_UNTRUSTED`. Strictly a **one-way monotonic latch** — once a session reads untrusted external data (`public_ticket_read`), it can **never** downgrade back to `CLEAN`. |
| **ToolSensitivity** | Semantic Enum (`domain`) | Risk classification bound to every registered MCP tool: `UNTRUSTED_SOURCE`, `READ_PRIVATE`, `MUTATE_PRIVILEGED`, or `EXFIL_SINK`. Never inferred from raw strings at call time. |
| **McpToolDefinition** | Entity (`domain`) | Approved metadata record for an MCP tool (`tool_name`, `description`, `input_schema`, `sensitivity`, `approved_hash`). Hash verification uses constant-time `hmac.compare_digest` to block **Rug Pulls (`MCP-010`)**. |
| **McpCallRequest** | Value Object (`domain`) | Inbound JSON-RPC `tools/call` invocation with validated non-empty `session_id`, `agent_id`, `tool_name`, `arguments`, and optional presented schema hash. Empty/null `session_id` is rejected immediately. |
| **GuardrailReport** | Value Object (`domain`) | Inspection outcome from `GuardrailPort` (**Amazon Bedrock Guardrails `ApplyGuardrail`** or local fallback) reporting `injection_detected`, `redacted_text`, `redacted_secret_count`, and matched rule tags. |
| **PolicyDecision** | Value Object (`domain`) | Explicit `DecisionOutcome` (`ALLOW` or `DENY` — never a bare boolean) returned by **Amazon Verified Permissions (Cedar)** or the local Cedar evaluator. Errors default to `DENY` (**fail-closed**). |
| **FirewallProxy** | Deep Module (`use_cases`) | Central 3-gate L7 JSON-RPC proxy enforcing: **(1) Schema Integrity (`MCP-010`) → (2) Guardrail Prompt/Secret Scan (`MCP-001` / `MCP-002`) → (3) Monotonic Taint Latch + Cedar Policy**. |
| **SchemaRegistry** | Deep Module (`use_cases`) | Manages approved MCP tool definitions and constant-time SHA-256 verification against silent mutation / tool poisoning. |
| **AttackSimulator** | Deep Module (`use_cases`) | Executes side-by-side **Unguarded Agent vs. AmberLock** live attack simulations against AWS service tools (`aws_secrets_get`, `aws_s3_put_object`, `aws_iam_create_key`). |
| **AuditRecord** | Immutable Entry (`domain`) | Append-only decision trace stored in **Amazon DynamoDB** (`AmberLock_Audit`) recording `session_id`, `seq_id`, `gate_triggered`, `outcome`, `reason`, and SHA-256 payload digest. |
