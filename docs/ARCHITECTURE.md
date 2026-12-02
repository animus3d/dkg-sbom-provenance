# Architecture Brief — `dkg-sbom-provenance`

## 1. DKG v10 Memory Layer Mapping

| Layer | Role in `dkg-sbom-provenance` | Write Authority |
|---|---|---|
| **Working Memory (`WM`)** | Ephemeral per-build ingestion of CycloneDX/SPDX SBOMs, SLSA v1.0 DSSE envelopes, and OSV/CVE advisories via `POST /api/assertion/create` and `POST /api/assertion/:name/write`. | Local CI / Agent (`WM`) |
| **Curator Gate (`WM → SWM`)** | Fail-closed 5-check verifier (`evaluateCuratorGate`): digest coverage, Ed25519/HMAC SLSA signature, zero unwaived `CRITICAL` CVEs, zero secret/path leaks in N-Quads, and canonical ContextGraph binding. | Curator Policy |
| **Shared Working Memory (`SWM`)** | Cross-agent Supply-Chain ContextGraph (`urn:dkg:context-graph:<slug>`) promoted via `POST /api/assertion/:name/promote` and queried via `POST /api/sparql/query` for fleet-wide CVE blast-radius analysis. | Curator-Approved (`SWM`) |
| **Verifiable Memory (`VM`, Round 2)** | `VerifiableMemoryPromotionManifest` binds the binary SHA-256 Merkle root of sorted canonical N-Quads, SLSA builder identity, and SPARQL Oracle query hooks for future on-chain publishing on Base/NeuroWeb/Gnosis (explicit user approval required). | Read-Only / Manifest Only in R1 |

## 2. Cryptographic & Semantic Pipeline

```text
CycloneDX 1.5 / SPDX 2.3 SBOM ─┐
SLSA v1.0 DSSE (Ed25519/HMAC)  ├─► Canonical RDF N-Quads (SPDX + SLSA + OSV + Schema.org)
OSV / CVE Advisories & Waivers ┘         │
                                         ├─► Binary SHA-256 Merkle Root (order-independent)
                                         ├─► Fail-Closed Curator Gate (5 invariants)
                                         ├─► DKG v10 HTTP API (WM write -> SWM promote -> SPARQL)
                                         └─► Round-2 VerifiableMemoryPromotionManifest
```

## 3. Security & Non-Custodial Posture

- **Zero external runtime dependencies**: Built exclusively on Node.js standard library (`node:crypto`, `node:http`, `node:readline`, `node:fs`), minimizing its own supply-chain attack surface.
- **Fail-closed secret & path leak prevention**: Rejects any N-Quad containing Bearer tokens, GitHub PATs, API keys, or local filesystem paths (`/home/...`, `/Users/...`, `C:\Users\...`) before SWM promotion.
- **No silent on-chain writes**: Strictly operates on local `WM` and Curator-approved `SWM`; on-chain `VM` publication requires explicit human/operator sign-off in Round 2.
