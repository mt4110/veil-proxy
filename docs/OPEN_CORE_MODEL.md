# Veil Open-Core Product & Commercial Boundary Model

This document defines the clear boundary between the open-source core (`MIT OR Apache-2.0`) and commercial Enterprise capabilities for `veil-proxy` and `veil-db-guard`.

## 1. Open-Source Core (Free, Self-Hosted, Full Local Security)

Everything required for a developer or engineering team to protect AI agents locally or in single-node staging/production is open source:

- **`veil-proxy` Core**:
  - Loopback-only HTTP/1.1 & HTTPS (`rustls`) Inspect-Before-Forward gateway (`0 B` upstream on deny)
  - In-process `veil-core` DLP (`GatewayStrict` / `NoUnlabeledPii` / `FullDefault`), strict JSON parser-differential guard, line-buffered SSE inspection
  - MCP JSON-RPC 2.0 gate (Tool Poisoning, SHA-256 Rug-Pull pinning, ContextLeak, Destructive SQL)
  - Credential Brokering, persistent hash-chained WAL with atomic compaction, stealth split reconstruction
  - Single-command `veil-proxy init`, `veil-proxy doctor`, deployment templates (`systemd`, `launchd`, Docker Compose), and `/metrics` (Prometheus)
  - Local OTel JSON / CEF audit file export
- **`veil-db-guard` Core**:
  - PostgreSQL privilege, sensitive column, and RLS audit (`audit`)
  - Offline protection planner (`guard`) and L0/L1/L2 isolated RLS benchmarks (`bench-rls`, `agent-db-suite`)
  - Single-command `veil-db-guard init`, `veil-db-guard doctor`, SQL least-privilege / FORCE RLS templates, and OTel/CEF SIEM export

## 2. Commercial Enterprise Tier (Paid License & Support)

Capabilities targeting multi-team organizations, regulated industries (finance, legal, healthcare, enterprise SaaS), and SOC/compliance operations:

| Capability | OSS Core | Enterprise |
| --- | :---: | :---: |
| Single-node HTTPS/SSE/MCP DLP & PostgreSQL RLS protection | Included | Included |
| `init` / `doctor` / Prometheus `/metrics` / local OTel & CEF files | Included | Included |
| Fleet-wide Cross-Layer Kill-Switch Fabric orchestration (multi-host `veil-proxy` + `veil-db-guard` + `veil-amnesia` + cgroup `nftables`) | Single-node primitives | Managed fleet control plane |
| Real-time SIEM/SOAR streaming connectors (Splunk HEC, Datadog, Microsoft Sentinel, Webhook alerting) | File export only | Native streaming + retry/DLQ |
| Compliance Audit Evidence Bundles (signed 4-node BFT quorum certificates + SOC2/ISO27001/EU AI Act evidence exports via `veil-arena`) | Self-built CLI | Automated scheduled packs |
| Hardware CVM (Intel TDX / AMD SEV-SNP) PCS/KDS fleet attestation & signed `fanotify` policy distribution | Offline verifier primitives | Fleet policy distribution |
| Commercial SLA, custom DLP/MCP rule packs, security advisory early access, and integration engineering | Community best-effort | Contracted SLA |

## 3. 5-Minute Evaluation Path

```bash
veil-proxy init --dir ./veil-home --upstream https://api.openai.com
veil-proxy doctor --dir ./veil-home
veil-proxy serve --config ./veil-home/veil-proxy.toml
```

Teams can adopt the OSS Core in under 5 minutes with zero external cloud lock-in, and upgrade to Enterprise when scaling across multiple hosts, CI/CD runners, or SOC/compliance workflows.
