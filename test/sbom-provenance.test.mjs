import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  parsePurl,
  parseSbom,
  findTransitiveDependents,
  redactText,
  detectSecrets,
  dssePae,
  signDsseEd25519,
  signDsseHmac,
  verifySlsaDsse,
  parseSemver,
  compareSemver,
  satisfiesRange,
  evaluateAdvisories,
  normalizeDkgSlug,
  computeQuadsMerkleRoot,
  buildSupplyChainAsset,
  evaluateCuratorGate,
  buildVerifiableMemoryManifest,
  DkgV10Client,
  buildBlastRadiusSparql,
  createMockDkgNode,
} from '../src/index.mjs';
import { handleMcpRequest } from '../src/mcp.mjs';

const ARTIFACT_SHA = crypto.createHash('sha256').update('release-tarball-v1.2.3').digest('hex');

function makeCycloneDx() {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    metadata: {
      timestamp: '2026-12-02T00:00:00Z',
      component: {
        'bom-ref': 'root',
        name: 'my-service',
        version: '1.2.3',
        purl: 'pkg:npm/my-service@1.2.3',
        hashes: [{ alg: 'SHA-256', content: ARTIFACT_SHA }],
      },
    },
    components: [
      { 'bom-ref': 'root', name: 'my-service', version: '1.2.3', purl: 'pkg:npm/my-service@1.2.3', hashes: [{ alg: 'SHA-256', content: ARTIFACT_SHA }] },
      { 'bom-ref': 'mid', name: 'auth-lib', version: '2.0.0', purl: 'pkg:npm/@acme/auth-lib@2.0.0' },
      { 'bom-ref': 'leaf', name: 'crypto-util', version: '1.4.2', purl: 'pkg:npm/crypto-util@1.4.2' },
    ],
    dependencies: [
      { ref: 'root', dependsOn: ['mid'] },
      { ref: 'mid', dependsOn: ['leaf'] },
    ],
  };
}

function makeSpdx() {
  return {
    spdxVersion: 'SPDX-2.3',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: 'rust-gateway',
    creationInfo: { created: '2026-12-02T00:00:00Z' },
    packages: [
      {
        SPDXID: 'SPDXRef-Root',
        name: 'rust-gateway',
        versionInfo: '0.9.0',
        checksums: [{ algorithm: 'SHA256', checksumValue: ARTIFACT_SHA }],
        externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:cargo/rust-gateway@0.9.0' }],
        licenseConcluded: 'Apache-2.0',
      },
      {
        SPDXID: 'SPDXRef-Hyper',
        name: 'hyper',
        versionInfo: '1.5.1',
        externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:cargo/hyper@1.5.1' }],
        licenseConcluded: 'MIT',
      },
    ],
    relationships: [
      { spdxElementId: 'SPDXRef-Root', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-Hyper' },
    ],
  };
}

function makeSlsaStatement(sha = ARTIFACT_SHA) {
  return {
    _type: 'https://in-toto.io/Statement/v1',
    subject: [{ name: 'my-service-1.2.3.tgz', digest: { sha256: sha } }],
    predicateType: 'https://slsa.dev/provenance/v1',
    predicate: {
      buildDefinition: { buildType: 'https://slsa.dev/container-based-build/v1' },
      runDetails: {
        builder: { id: 'https://github.com/slsa-framework/slsa-github-generator' },
        metadata: { invocationId: 'run-42' },
      },
    },
  };
}

test('1. parsePurl parses scoped npm and cargo PURLs cleanly', () => {
  const npm = parsePurl('pkg:npm/%40acme/auth-lib@2.0.0');
  assert.equal(npm.type, 'npm');
  assert.equal(npm.namespace, '@acme');
  assert.equal(npm.name, 'auth-lib');
  assert.equal(npm.version, '2.0.0');

  const cargo = parsePurl('pkg:cargo/hyper@1.5.1?arch=x86_64');
  assert.equal(cargo.type, 'cargo');
  assert.equal(cargo.name, 'hyper');
  assert.equal(cargo.version, '1.5.1');
});

test('2. parsePurl rejects malformed PURLs', () => {
  assert.throws(() => parsePurl('https://example.com/pkg'), /Invalid PURL/);
});

test('3. parseSbom parses CycloneDX 1.5 components, hashes, and dependency edges', () => {
  const sbom = parseSbom(makeCycloneDx());
  assert.equal(sbom.format, 'CycloneDX');
  assert.equal(sbom.components.length, 3);
  assert.equal(sbom.edges.length, 2);
  assert.equal(sbom.components[0].sha256, ARTIFACT_SHA);
});

test('4. parseSbom parses SPDX 2.3 packages, checksums, and DEPENDS_ON relationships', () => {
  const sbom = parseSbom(makeSpdx());
  assert.equal(sbom.format, 'SPDX');
  assert.equal(sbom.components.length, 2);
  assert.equal(sbom.edges.length, 1);
  assert.equal(sbom.components[0].licenses[0], 'Apache-2.0');
});

test('5. parseSbom rejects unsupported SBOM format', () => {
  assert.throws(() => parseSbom({ foo: 'bar' }), /Unsupported SBOM format/);
});

test('6. findTransitiveDependents computes full reverse blast radius', () => {
  const sbom = parseSbom(makeCycloneDx());
  const deps = findTransitiveDependents(sbom, 'leaf');
  assert.deepEqual(deps.map((d) => d.ref).sort(), ['mid', 'root']);
});

test('7. redactText strips bearer tokens, GitHub PATs, and local paths', () => {
  const raw = 'token ghp_1234567890abcdefghijklmnop at /home/alice/secret/repo';
  assert.equal(detectSecrets(raw).length >= 2, true);
  const { text: clean, redactions } = redactText(raw);
  assert.equal(redactions >= 2, true);
  assert.equal(detectSecrets(clean).length, 0);
});

test('8. dssePae matches DSSE v1.0 pre-authentication encoding spec', () => {
  const pae = dssePae('application/vnd.in-toto+json', Buffer.from('{}')).toString('utf8');
  assert.equal(pae, 'DSSEv1 28 application/vnd.in-toto+json 2 {}');
});

test('9. verifySlsaDsse verifies real Ed25519 signature + subject SHA-256', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const env = signDsseEd25519(makeSlsaStatement(), privateKey, 'key-ed-1');
  const res = verifySlsaDsse(env, { publicKeyPem: pubPem, expectedSha256: ARTIFACT_SHA });
  assert.equal(res.valid, true);
  assert.equal(res.verifiedSig.alg, 'ed25519');
  assert.equal(res.verifiedSig.keyid, 'key-ed-1');
});

test('10. verifySlsaDsse rejects tampered payload bytes', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const env = signDsseEd25519(makeSlsaStatement(), privateKey, 'key-ed-1');
  env.payload = Buffer.from(JSON.stringify(makeSlsaStatement('0'.repeat(64)))).toString('base64');
  const res = verifySlsaDsse(env, { publicKeyPem: pubPem });
  assert.equal(res.valid, false);
  assert.match(res.errors.join(' '), /signature/i);
});

test('11. verifySlsaDsse supports HMAC-SHA256 verification and rejects digest mismatch', () => {
  const env = signDsseHmac(makeSlsaStatement(), 'ci-shared-secret', 'hmac-1');
  const ok = verifySlsaDsse(env, { hmacSecret: 'ci-shared-secret', expectedSha256: ARTIFACT_SHA });
  assert.equal(ok.valid, true);
  const badDigest = verifySlsaDsse(env, { hmacSecret: 'ci-shared-secret', expectedSha256: 'f'.repeat(64) });
  assert.equal(badDigest.valid, false);
});

test('12. verifySlsaDsse enforces allowedBuilders allowlist', () => {
  const env = signDsseHmac(makeSlsaStatement(), 'secret', 'hmac-1');
  const denied = verifySlsaDsse(env, { hmacSecret: 'secret', allowedBuilders: ['https://trusted.example/builder'] });
  assert.equal(denied.valid, false);
  assert.match(denied.errors.join(' '), /allowlist/);
});

test('13. parseSemver & compareSemver order pre-releases below stable releases', () => {
  assert.equal(compareSemver('1.2.3-rc.1', '1.2.3'), -1);
  assert.equal(compareSemver('2.0.0', '1.9.9'), 1);
  assert.equal(parseSemver('v3.4.5').minor, 4);
});

test('14. satisfiesRange evaluates compound comparator ranges accurately', () => {
  assert.equal(satisfiesRange('1.4.2', '>=1.0.0 <1.5.0'), true);
  assert.equal(satisfiesRange('1.5.0', '>=1.0.0 <1.5.0'), false);
  assert.equal(satisfiesRange('2.1.0', '<1.0.0 || >=2.0.0 <=2.2.0'), true);
});

test('15. evaluateAdvisories detects affected transitive package and blast radius', () => {
  const sbom = parseSbom(makeCycloneDx());
  const report = evaluateAdvisories(sbom, [
    { id: 'CVE-2026-9999', ecosystem: 'npm', package: 'crypto-util', affectedRange: '<1.5.0', severity: 'CRITICAL' },
  ]);
  assert.equal(report.summary.critical, 1);
  assert.equal(report.summary.unwaivedCritical, 1);
  assert.equal(report.findings[0].blastRadiusCount, 2);
});

test('16. evaluateAdvisories honors active waivers and ignores expired waivers', () => {
  const sbom = parseSbom(makeCycloneDx());
  const adv = [{ id: 'CVE-2026-9999', ecosystem: 'npm', package: 'crypto-util', affectedRange: '<1.5.0', severity: 'CRITICAL' }];
  const waived = evaluateAdvisories(sbom, adv, [
    { cveId: 'CVE-2026-9999', purl: 'pkg:npm/crypto-util@1.4.2', justification: 'Not reachable in prod', approvedBy: 'sec-team', expiresAt: '2099-01-01T00:00:00Z' },
  ]);
  assert.equal(waived.summary.unwaivedCritical, 0);
  assert.equal(waived.summary.waived, 1);

  const expired = evaluateAdvisories(sbom, adv, [
    { cveId: 'CVE-2026-9999', purl: 'pkg:npm/crypto-util@1.4.2', justification: 'Expired waiver', approvedBy: 'sec-team', expiresAt: '2020-01-01T00:00:00Z' },
  ]);
  assert.equal(expired.summary.unwaivedCritical, 1);
});

test('17. normalizeDkgSlug applies lowercase ASCII-fold stopword-strip rules', () => {
  assert.equal(normalizeDkgSlug('The Supply Chain of Café v2.0!'), 'supply-chain-cafe-v2-0');
});

test('18. computeQuadsMerkleRoot is order-independent and deterministic', () => {
  const q1 = ['<a> <b> "1" <g> .', '<a> <b> "2" <g> .', '<a> <b> "3" <g> .'];
  const q2 = ['<a> <b> "3" <g> .', '<a> <b> "1" <g> .', '<a> <b> "2" <g> .'];
  assert.equal(computeQuadsMerkleRoot(q1), computeQuadsMerkleRoot(q2));
  assert.equal(computeQuadsMerkleRoot(q1).length, 64);
});

test('19. buildSupplyChainAsset emits canonical N-Quads + JSON-LD for SBOM + SLSA + CVE', () => {
  const sbom = parseSbom(makeCycloneDx());
  const env = signDsseHmac(makeSlsaStatement(), 's', 'k');
  const slsa = verifySlsaDsse(env, { hmacSecret: 's' });
  const cve = evaluateAdvisories(sbom, [
    { id: 'CVE-2026-1001', ecosystem: 'npm', package: 'crypto-util', affectedRange: '<1.5.0', severity: 'HIGH' },
  ]);
  const asset = buildSupplyChainAsset({ contextGraph: 'swm:prod', sbom, slsaResult: slsa, cveReport: cve });
  assert.ok(asset.quadCount > 20);
  assert.match(asset.nquads, /hasProvenance/);
  assert.match(asset.nquads, /affectedBy/);
  assert.equal(asset.jsonld['dkg:slsaVerified'], true);
});

test('20. Curator Gate approves verified clean artifact and builds Round-2 VM manifest', () => {
  const sbom = parseSbom(makeCycloneDx());
  const env = signDsseHmac(makeSlsaStatement(), 's', 'k');
  const slsa = verifySlsaDsse(env, { hmacSecret: 's' });
  const cve = evaluateAdvisories(sbom, []);
  const asset = buildSupplyChainAsset({ contextGraph: 'swm:prod', sbom, slsaResult: slsa, cveReport: cve });
  const gate = evaluateCuratorGate({ contextGraph: 'swm:prod', sbom, slsaResult: slsa, cveReport: cve, asset });
  assert.equal(gate.approved, true);
  const manifest = buildVerifiableMemoryManifest({
    assertionName: 'my-service-1-2-3',
    contextGraph: 'swm:prod',
    sbom,
    slsaResult: slsa,
    cveReport: cve,
    asset,
    curatorDecision: gate,
  });
  assert.equal(manifest.promotedLayer, 'SWM');
  assert.equal(manifest.nextLayer, 'VM');
  assert.equal(manifest.cryptographicCommitment.merkleRootSha256, asset.merkleRoot);
});

test('21. Curator Gate fails closed on unwaived CRITICAL CVE', () => {
  const sbom = parseSbom(makeCycloneDx());
  const env = signDsseHmac(makeSlsaStatement(), 's', 'k');
  const slsa = verifySlsaDsse(env, { hmacSecret: 's' });
  const cve = evaluateAdvisories(sbom, [
    { id: 'CVE-2026-9999', ecosystem: 'npm', package: 'crypto-util', affectedRange: '<1.5.0', severity: 'CRITICAL' },
  ]);
  const asset = buildSupplyChainAsset({ contextGraph: 'swm:prod', sbom, slsaResult: slsa, cveReport: cve });
  const gate = evaluateCuratorGate({ contextGraph: 'swm:prod', sbom, slsaResult: slsa, cveReport: cve, asset });
  assert.equal(gate.approved, false);
  assert.equal(gate.decision, 'REJECT_FAIL_CLOSED');
  assert.throws(() => buildVerifiableMemoryManifest({ assertionName: 'x', contextGraph: 'swm:prod', sbom, slsaResult: slsa, cveReport: cve, asset, curatorDecision: gate }));
});

test('22. Curator Gate fails closed when SLSA provenance is missing', () => {
  const sbom = parseSbom(makeCycloneDx());
  const cve = evaluateAdvisories(sbom, []);
  const asset = buildSupplyChainAsset({ contextGraph: 'swm:prod', sbom, slsaResult: null, cveReport: cve });
  const gate = evaluateCuratorGate({ contextGraph: 'swm:prod', sbom, slsaResult: null, cveReport: cve, asset, requireSlsa: true });
  assert.equal(gate.approved, false);
  assert.ok(gate.blockingReasons.some((r) => r.startsWith('slsa-v1-provenance')));
});

test('23. Curator Gate fails closed if N-Quads contain leaked secret pattern', () => {
  const sbom = parseSbom(makeCycloneDx());
  const env = signDsseHmac(makeSlsaStatement(), 's', 'k');
  const slsa = verifySlsaDsse(env, { hmacSecret: 's' });
  const cve = evaluateAdvisories(sbom, []);
  const asset = buildSupplyChainAsset({ contextGraph: 'swm:prod', sbom, slsaResult: slsa, cveReport: cve });
  asset.nquads += '<urn:a> <urn:b> "ghp_1234567890abcdefghijklmnop" <urn:g> .\n';
  const gate = evaluateCuratorGate({ contextGraph: 'swm:prod', sbom, slsaResult: slsa, cveReport: cve, asset });
  assert.equal(gate.approved, false);
  assert.ok(gate.blockingReasons.some((r) => r.startsWith('zero-secret-leaks')));
});

test('24. End-to-end DKG v10 HTTP lifecycle (WM -> SWM promotion -> SPARQL blast radius)', async () => {
  const { server, state } = createMockDkgNode();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const client = new DkgV10Client({ apiUrl: `http://127.0.0.1:${port}` });

  try {
    const sbom = parseSbom(makeCycloneDx());
    const env = signDsseHmac(makeSlsaStatement(), 's', 'k');
    const slsa = verifySlsaDsse(env, { hmacSecret: 's' });
    const cve = evaluateAdvisories(sbom, [
      { id: 'CVE-2026-2222', ecosystem: 'npm', package: 'crypto-util', affectedRange: '<1.5.0', severity: 'HIGH' },
    ]);
    const asset = buildSupplyChainAsset({ contextGraph: 'swm:ci', sbom, slsaResult: slsa, cveReport: cve });
    const gate = evaluateCuratorGate({ contextGraph: 'swm:ci', sbom, slsaResult: slsa, cveReport: cve, asset });
    const manifest = buildVerifiableMemoryManifest({
      assertionName: 'my-service-1-2-3',
      contextGraph: 'swm:ci',
      sbom,
      slsaResult: slsa,
      cveReport: cve,
      asset,
      curatorDecision: gate,
    });

    await client.createContextGraph('swm:ci', 'CI Supply Chain');
    await client.createAssertion('my-service-1-2-3', 'swm:ci');
    await client.writeAssertion('my-service-1-2-3', asset);
    const promo = await client.promoteAssertion('my-service-1-2-3', { contextGraph: 'swm:ci', manifest });
    assert.equal(promo.layer, 'SWM');
    assert.equal(state.assertions.get('my-service-1-2-3').layer, 'SWM');

    const sparql = buildBlastRadiusSparql({ cveId: 'CVE-2026-2222', graphIri: asset.graphIri });
    const qRes = await client.sparqlQuery(sparql);
    assert.equal(qRes.results.length, 1);
    assert.equal(qRes.results[0].layer, 'SWM');
  } finally {
    server.close();
  }
});

test('25. MCP server handles initialize, tools/list, and sbom_verify_and_promote', () => {
  const init = handleMcpRequest({ id: 1, method: 'initialize' });
  assert.equal(init.result.serverInfo.name, 'dkg-sbom-provenance');

  const list = handleMcpRequest({ id: 2, method: 'tools/list' });
  assert.equal(list.result.tools.length, 2);

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const env = signDsseEd25519(makeSlsaStatement(), privateKey, 'mcp-key');

  const call = handleMcpRequest({
    id: 3,
    method: 'tools/call',
    params: {
      name: 'sbom_verify_and_promote',
      arguments: {
        sbom: makeCycloneDx(),
        slsaEnvelope: env,
        publicKeyPem: pubPem,
        contextGraph: 'swm:mcp-test',
      },
    },
  });
  const payload = JSON.parse(call.result.content[0].text);
  assert.equal(payload.curator.approved, true);
  assert.equal(payload.manifest.promotedLayer, 'SWM');
});

test('26. MCP server sbom_blast_radius returns findings and SPARQL query', () => {
  const call = handleMcpRequest({
    id: 4,
    method: 'tools/call',
    params: {
      name: 'sbom_blast_radius',
      arguments: {
        sbom: makeCycloneDx(),
        advisories: [{ id: 'CVE-2026-5555', ecosystem: 'npm', package: 'crypto-util', affectedRange: '<2.0.0', severity: 'HIGH' }],
      },
    },
  });
  const payload = JSON.parse(call.result.content[0].text);
  assert.equal(payload.report.findings.length, 1);
  assert.match(payload.sparql, /CVE-2026-5555/);
});
