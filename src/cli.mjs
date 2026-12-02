#!/usr/bin/env node
/**
 * CLI for dkg-sbom-provenance:
 *   dkg-sbom demo
 *   dkg-sbom verify --sbom <file> [--slsa <file>] [--pubkey <pem>] [--osv <file>] [--context-graph <name>] [--publish]
 *   dkg-sbom blast-radius --sbom <file> --osv <file>
 *   dkg-sbom mcp
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  parseSbom,
  signDsseEd25519,
  verifySlsaDsse,
  evaluateAdvisories,
  buildSupplyChainAsset,
  evaluateCuratorGate,
  buildVerifiableMemoryManifest,
  DkgV10Client,
  buildBlastRadiusSparql,
  createMockDkgNode,
  normalizeDkgSlug,
} from './index.mjs';
import { startMcpStdioServer } from './mcp.mjs';

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        out[key] = true;
      } else {
        out[key] = next;
        i++;
      }
    } else {
      out._.push(a);
    }
  }
  return out;
}

async function runDemo() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const artifactSha = crypto.createHash('sha256').update('dkg-sbom-provenance-demo-artifact-v1').digest('hex');

  const sampleSbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    metadata: {
      timestamp: '2026-12-02T00:00:00Z',
      component: {
        name: 'acme-payment-router',
        version: '2.4.1',
        purl: 'pkg:npm/acme-payment-router@2.4.1',
        hashes: [{ alg: 'SHA-256', content: artifactSha }],
      },
    },
    components: [
      {
        'bom-ref': 'pkg:npm/acme-payment-router@2.4.1',
        name: 'acme-payment-router',
        version: '2.4.1',
        purl: 'pkg:npm/acme-payment-router@2.4.1',
        hashes: [{ alg: 'SHA-256', content: artifactSha }],
        licenses: [{ license: { id: 'MIT' } }],
      },
      {
        'bom-ref': 'pkg:npm/jose@5.9.6',
        name: 'jose',
        version: '5.9.6',
        purl: 'pkg:npm/jose@5.9.6',
        licenses: [{ license: { id: 'MIT' } }],
      },
      {
        'bom-ref': 'pkg:npm/undici@6.20.1',
        name: 'undici',
        version: '6.20.1',
        purl: 'pkg:npm/undici@6.20.1',
        licenses: [{ license: { id: 'MIT' } }],
      },
    ],
    dependencies: [
      { ref: 'pkg:npm/acme-payment-router@2.4.1', dependsOn: ['pkg:npm/jose@5.9.6', 'pkg:npm/undici@6.20.1'] },
    ],
  };

  const statement = {
    _type: 'https://in-toto.io/Statement/v1',
    subject: [{ name: 'acme-payment-router-2.4.1.tgz', digest: { sha256: artifactSha } }],
    predicateType: 'https://slsa.dev/provenance/v1',
    predicate: {
      buildDefinition: {
        buildType: 'https://slsa.dev/container-based-build/v1',
        externalParameters: { repo: 'https://github.com/acme/payment-router', ref: 'refs/tags/v2.4.1' },
      },
      runDetails: {
        builder: { id: 'https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.0.0' },
        metadata: { invocationId: 'gh-run-20261202-001' },
      },
    },
  };

  const envelope = signDsseEd25519(statement, privateKey, 'ci-ed25519-2026');
  const sbom = parseSbom(sampleSbom);
  const slsaResult = verifySlsaDsse(envelope, { publicKeyPem, expectedSha256: artifactSha });
  const advisories = [
    {
      id: 'CVE-2026-41022',
      ecosystem: 'npm',
      package: 'undici',
      affectedRange: '>=6.0.0 <6.21.0',
      severity: 'HIGH',
      summary: 'HTTP trailer smuggling under specific proxy configurations',
    },
  ];
  const cveReport = evaluateAdvisories(sbom, advisories);
  const contextGraph = 'swm:supply-chain:acme-prod';
  const asset = buildSupplyChainAsset({ contextGraph, sbom, slsaResult, cveReport });
  const curator = evaluateCuratorGate({ contextGraph, sbom, slsaResult, cveReport, asset });
  const manifest = buildVerifiableMemoryManifest({
    assertionName: normalizeDkgSlug('acme-payment-router-2-4-1'),
    contextGraph,
    sbom,
    slsaResult,
    cveReport,
    asset,
    curatorDecision: curator,
  });

  const { server } = createMockDkgNode();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const client = new DkgV10Client({ apiUrl: `http://127.0.0.1:${port}` });

  try {
    await client.createContextGraph(contextGraph, 'SLSA & SBOM supply-chain attestations');
    await client.createAssertion(manifest.assertionName, contextGraph);
    await client.writeAssertion(manifest.assertionName, asset);
    const promoted = await client.promoteAssertion(manifest.assertionName, { contextGraph, manifest });
    const sparql = buildBlastRadiusSparql({ cveId: 'CVE-2026-41022', graphIri: asset.graphIri });
    const queryRes = await client.sparqlQuery(sparql);

    console.log(
      JSON.stringify(
        {
          step1_sbom: { format: sbom.format, rootPurl: sbom.rootPurl, components: sbom.components.length },
          step2_slsa: { valid: slsaResult.valid, alg: slsaResult.verifiedSig.alg, builderId: slsaResult.builderId },
          step3_cve: cveReport.summary,
          step4_rdf: { graphIri: asset.graphIri, quadCount: asset.quadCount, merkleRoot: asset.merkleRoot },
          step5_curator: { approved: curator.approved, decision: curator.decision },
          step6_swmPromotion: promoted,
          step7_blastRadiusHits: queryRes.results.length,
        },
        null,
        2,
      ),
    );
  } finally {
    server.close();
  }
}

async function runVerify(args) {
  if (!args.sbom) throw new Error('Missing --sbom <path>');
  const sbomRaw = JSON.parse(fs.readFileSync(args.sbom, 'utf8'));
  const sbom = parseSbom(sbomRaw);
  const slsaResult = args.slsa
    ? verifySlsaDsse(JSON.parse(fs.readFileSync(args.slsa, 'utf8')), {
        publicKeyPem: args.pubkey ? fs.readFileSync(args.pubkey, 'utf8') : undefined,
        hmacSecret: process.env.SLSA_HMAC_SECRET || undefined,
      })
    : null;
  const advisories = args.osv ? JSON.parse(fs.readFileSync(args.osv, 'utf8')) : [];
  const cveReport = evaluateAdvisories(sbom, advisories);
  const contextGraph = args['context-graph'] || 'swm:supply-chain:default';
  const asset = buildSupplyChainAsset({ contextGraph, sbom, slsaResult, cveReport });
  const curator = evaluateCuratorGate({
    contextGraph,
    sbom,
    slsaResult,
    cveReport,
    asset,
    requireSlsa: Boolean(args.slsa),
  });

  let manifest = null;
  let published = null;
  if (curator.approved) {
    manifest = buildVerifiableMemoryManifest({
      assertionName: normalizeDkgSlug(sbom.rootPurl),
      contextGraph,
      sbom,
      slsaResult,
      cveReport,
      asset,
      curatorDecision: curator,
    });
    if (args.publish) {
      const client = new DkgV10Client();
      await client.createContextGraph(contextGraph, 'SBOM & SLSA Supply Chain ContextGraph');
      await client.createAssertion(manifest.assertionName, contextGraph);
      await client.writeAssertion(manifest.assertionName, asset);
      published = await client.promoteAssertion(manifest.assertionName, { contextGraph, manifest });
    }
  }
  console.log(JSON.stringify({ sbom: { rootPurl: sbom.rootPurl, components: sbom.components.length }, slsaResult, cveReport, curator, manifest, published }, null, 2));
  if (!curator.approved) process.exitCode = 2;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0] || 'demo';
  if (cmd === 'demo') return runDemo();
  if (cmd === 'verify') return runVerify(args);
  if (cmd === 'mcp') return startMcpStdioServer();
  throw new Error(`Unknown command: ${cmd}. Use demo | verify | mcp`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}
