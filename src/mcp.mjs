/**
 * Zero-dependency JSON-RPC 2.0 MCP (Model Context Protocol) stdio server
 * exposing DKG v10 Software Supply-Chain & SLSA Provenance tools to AI agents.
 */
import readline from 'node:readline';
import {
  parseSbom,
  verifySlsaDsse,
  evaluateAdvisories,
  buildSupplyChainAsset,
  evaluateCuratorGate,
  buildVerifiableMemoryManifest,
  buildBlastRadiusSparql,
  normalizeDkgSlug,
} from './index.mjs';

export const MCP_TOOLS = [
  {
    name: 'sbom_verify_and_promote',
    description:
      'Parse CycloneDX/SPDX SBOM, verify SLSA v1.0 DSSE provenance, evaluate OSV/CVE advisories, run the fail-closed DKG Curator Gate, and emit canonical N-Quads + Round-2 Verifiable Memory Promotion Manifest.',
    inputSchema: {
      type: 'object',
      required: ['sbom'],
      properties: {
        sbom: { type: 'object', description: 'CycloneDX 1.4/1.5 or SPDX 2.3 JSON document' },
        slsaEnvelope: { type: 'object', description: 'Optional SLSA v1.0 DSSE envelope' },
        publicKeyPem: { type: 'string', description: 'Ed25519 SPKI PEM public key for DSSE verification' },
        advisories: { type: 'array', description: 'Optional OSV/CVE advisory objects' },
        contextGraph: { type: 'string', description: 'Target DKG v10 SWM ContextGraph name' },
        requireSlsa: { type: 'boolean', description: 'Fail closed if SLSA provenance is missing (default true)' },
      },
    },
  },
  {
    name: 'sbom_blast_radius',
    description:
      'Compute transitive dependency blast radius for OSV/CVE advisories across a CycloneDX/SPDX SBOM and return a ready-to-run DKG v10 SPARQL query.',
    inputSchema: {
      type: 'object',
      required: ['sbom', 'advisories'],
      properties: {
        sbom: { type: 'object' },
        advisories: { type: 'array' },
        waivers: { type: 'array' },
        graphIri: { type: 'string' },
      },
    },
  },
];

export function handleMcpRequest(req) {
  const { id = null, method, params = {} } = req || {};
  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2025-03-26',
        serverInfo: { name: 'dkg-sbom-provenance', version: '0.1.0' },
        capabilities: { tools: {} },
      },
    };
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } };
  }
  if (method === 'tools/call') {
    const toolName = params.name;
    const args = params.arguments || {};
    try {
      if (toolName === 'sbom_verify_and_promote') {
        const sbom = parseSbom(args.sbom);
        const slsaResult = args.slsaEnvelope
          ? verifySlsaDsse(args.slsaEnvelope, { publicKeyPem: args.publicKeyPem })
          : null;
        const cveReport = evaluateAdvisories(sbom, args.advisories || []);
        const contextGraph = args.contextGraph || 'swm:supply-chain:default';
        const asset = buildSupplyChainAsset({ contextGraph, sbom, slsaResult, cveReport });
        const curator = evaluateCuratorGate({
          contextGraph,
          sbom,
          slsaResult,
          cveReport,
          asset,
          requireSlsa: args.requireSlsa !== false,
        });
        const manifest = curator.approved
          ? buildVerifiableMemoryManifest({
              assertionName: normalizeDkgSlug(sbom.rootPurl),
              contextGraph,
              sbom,
              slsaResult,
              cveReport,
              asset,
              curatorDecision: curator,
            })
          : null;
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify({ curator, asset, manifest }, null, 2) }],
          },
        };
      }
      if (toolName === 'sbom_blast_radius') {
        const sbom = parseSbom(args.sbom);
        const report = evaluateAdvisories(sbom, args.advisories || [], args.waivers || []);
        const sparql = buildBlastRadiusSparql({
          cveId: report.findings[0]?.cveId || null,
          graphIri: args.graphIri || null,
        });
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify({ report, sparql }, null, 2) }],
          },
        };
      }
      return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${toolName}` } };
    } catch (err) {
      return { jsonrpc: '2.0', id, error: { code: -32000, message: err.message } };
    }
  }
  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
}

export function startMcpStdioServer() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      const res = handleMcpRequest(req);
      if (req.id !== undefined) {
        process.stdout.write(`${JSON.stringify(res)}\n`);
      }
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } })}\n`,
      );
    }
  });
}
