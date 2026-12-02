# DKG SBOM Provenance (`dkg-sbom-provenance`)

**SLSA v1.0 & CycloneDX/SPDX Software Supply-Chain + OSV/CVE Attestation ContextGraph Integration for OriginTrail DKG v10.**

Zero-dependency Node.js/ESM library, CLI, and JSON-RPC 2.0 MCP server that turns CI/CD software bills of materials (CycloneDX 1.4/1.5 & SPDX 2.3), cryptographically signed SLSA v1.0 DSSE provenance envelopes (Ed25519 & HMAC-SHA256), and OSV/CVE vulnerability advisories into canonical RDF N-Quads, Merkle-committed Working Memory (`WM`) assertions, fail-closed Curator-gated Shared Working Memory (`SWM`) ContextGraphs, and Round-2 Verifiable Memory (`VM`) promotion manifests.

## Why This Matters for DKG v10

Modern autonomous agents install packages, invoke containers, and deploy smart-contract/backend artifacts without a shared, queryable cryptographic memory of *what built an artifact* or *which transitive dependencies just became vulnerable*. `dkg-sbom-provenance` gives any DKG v10 node or MCP-connected agent:

1. **Deterministic Supply-Chain Ingestion**: Parses CycloneDX 1.4/1.5 and SPDX 2.3 SBOMs with Package URL (`pkg:<ecosystem>/<name>@<version>`) normalization and reverse transitive dependency graphs.
2. **Cryptographic SLSA v1.0 Verification**: Verifies DSSE v1.0 Pre-Authentication Encoding (`DSSEv1 ...`) signatures using Node's native `node:crypto` Ed25519 or HMAC-SHA256, checks `in-toto/Statement/v1` + `slsa.dev/provenance/v1`, enforces builder allowlists, and verifies SHA-256 subject digests.
3. **Fail-Closed Curator Gate (`WM → SWM`)**: Blocks Shared Working Memory promotion if any of 5 security invariants fail:
   - Missing 64-hex SHA-256 digest coverage
   - Unverified or tampered SLSA v1.0 DSSE provenance
   - Unwaived `CRITICAL` CVE findings (with time-bounded waiver expiry checks)
   - Leaked credentials, tokens, or local machine paths in canonical N-Quads
   - Missing ContextGraph target or empty N-Quads
4. **Cross-Artifact SPARQL Blast-Radius Queries**: Generates `SELECT DISTINCT` SPARQL queries across DKG v10 named graphs (`GRAPH <urn:dkg:context-graph:...>`) to answer *"Which deployed releases transitively depend on vulnerable package X?"*
5. **Round-2 Forward Compatibility**: Emits a `VerifiableMemoryPromotionManifest` containing the binary SHA-256 Merkle root over sorted canonical N-Quads, SLSA builder metadata, and Conviction/Oracle hooks ready for DKG v10 Round 2 (`SWM → VM`).

## Quick Start

```bash
git clone https://github.com/animus3d/dkg-sbom-provenance.git
cd dkg-sbom-provenance
npm test          # 26/26 unit, cryptographic, HTTP lifecycle, and MCP tests
npm run demo      # Full offline WM -> Curator Gate -> SWM -> SPARQL demo
```

### CLI Usage

```bash
# Run full end-to-end verification + Curator Gate (and optionally publish to DKG v10)
node src/cli.mjs verify \
  --sbom ./sbom.cdx.json \
  --slsa ./provenance.intoto.jsonl \
  --pubkey ./builder.pub.pem \
  --osv ./advisories.json \
  --context-graph swm:supply-chain:prod \
  --publish

# Start JSON-RPC 2.0 MCP stdio server for Claude/Copilot/OpenClaw agents
node src/cli.mjs mcp
```

### Environment Variables

| Variable | Required | Description |
|---|---|---|
| `DKG_API_URL` | Optional | Local DKG v10 HTTP API URL (default: `http://127.0.0.1:9200`) |
| `DKG_AUTH_TOKEN` | Optional | Bearer token if your DKG v10 node requires HTTP auth |
| `SLSA_HMAC_SECRET` | Optional | Shared secret when verifying HMAC-SHA256 DSSE envelopes |

## Architecture & Demo

- Architecture & Data-Flow Brief: [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md)
- Walkthrough Video: [`demo/walkthrough.mp4`](./demo/walkthrough.mp4)

## License

MIT
