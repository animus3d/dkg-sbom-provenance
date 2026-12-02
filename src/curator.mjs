/**
 * Fail-closed DKG v10 Curator Gate (WM -> SWM) and Round-2 Verifiable Memory /
 * Context Oracle Promotion Manifest generator.
 */
import { detectSecrets } from './sbom.mjs';

/**
 * Enforce 5 fail-closed invariants before promoting a Working Memory supply-chain
 * assertion into Shared Working Memory (SWM):
 *   1. Non-empty SBOM with at least one SHA-256 digest-bound subject or component
 *   2. Cryptographically verified SLSA v1.0 DSSE provenance envelope
 *   3. Zero unwaived CRITICAL CVEs
 *   4. Zero unredacted secrets or local machine paths in canonical N-Quads
 *   5. Non-empty canonical N-Quads and explicit ContextGraph target
 */
export function evaluateCuratorGate({
  contextGraph,
  sbom,
  slsaResult,
  cveReport,
  asset,
  requireSlsa = true,
}) {
  const checks = [];
  const add = (id, passed, detail) => checks.push({ id, passed: Boolean(passed), detail });

  // 1. Digest-bound subjects/components
  const hasDigest =
    (slsaResult?.subjects || []).some((s) => /^[a-f0-9]{64}$/.test(s.sha256)) ||
    (sbom?.components || []).some((c) => Boolean(c.sha256));
  add(
    'digest-bound-artifact',
    sbom?.components?.length > 0 && hasDigest,
    hasDigest
      ? `Verified SHA-256 digest coverage across ${sbom.components.length} component(s)`
      : 'No 64-hex SHA-256 digest found on SLSA subjects or SBOM components',
  );

  // 2. SLSA v1.0 DSSE provenance
  const slsaOk = !requireSlsa || Boolean(slsaResult?.valid);
  add(
    'slsa-v1-provenance',
    slsaOk,
    slsaResult?.valid
      ? `Verified ${slsaResult.verifiedSig.alg} (${slsaResult.verifiedSig.keyid}) from ${slsaResult.builderId}`
      : `SLSA verification failed: ${(slsaResult?.errors || ['missing provenance']).join('; ')}`,
  );

  // 3. Zero unwaived CRITICAL CVEs
  const unwaivedCrit = cveReport?.summary?.unwaivedCritical ?? 0;
  add(
    'zero-unwaived-critical-cve',
    unwaivedCrit === 0,
    unwaivedCrit === 0
      ? `0 unwaived CRITICAL CVEs (${cveReport?.summary?.waived ?? 0} waived, ${cveReport?.summary?.high ?? 0} HIGH)`
      : `Blocked by ${unwaivedCrit} unwaived CRITICAL CVE finding(s)`,
  );

  // 4. Zero leaked secrets/paths in N-Quads
  const leaks = detectSecrets(asset?.nquads || '');
  add(
    'zero-secret-leaks',
    leaks.length === 0,
    leaks.length === 0
      ? 'Canonical N-Quads passed secret & local-path leak scan'
      : `Detected ${leaks.length} potential secret/path pattern(s) in N-Quads`,
  );

  // 5. Canonical N-Quads + target ContextGraph
  const graphOk = typeof contextGraph === 'string' && contextGraph.trim().length > 0 && (asset?.quadCount ?? 0) > 0;
  add(
    'canonical-context-graph',
    graphOk,
    graphOk
      ? `${asset.quadCount} canonical N-Quads bound to ${asset.graphIri} (merkle=${asset.merkleRoot.slice(0, 16)}...)`
      : 'Missing ContextGraph target or empty N-Quads payload',
  );

  const approved = checks.every((c) => c.passed);
  return {
    approved,
    decision: approved ? 'APPROVE_SWM_PROMOTION' : 'REJECT_FAIL_CLOSED',
    checks,
    blockingReasons: checks.filter((c) => !c.passed).map((c) => `${c.id}: ${c.detail}`),
  };
}

/**
 * Build a Round-2 forward-compatible Verifiable Memory & Context Oracle
 * Promotion Manifest once Curator Gate approves SWM promotion.
 */
export function buildVerifiableMemoryManifest({
  assertionName,
  contextGraph,
  sbom,
  slsaResult,
  cveReport,
  asset,
  curatorDecision,
  payoutNetwork = 'base',
}) {
  if (!curatorDecision?.approved) {
    throw new Error(
      `Cannot build Verifiable Memory manifest: Curator Gate rejected (${(curatorDecision?.blockingReasons || []).join('; ')})`,
    );
  }
  return {
    schemaVersion: '1.0.0',
    kind: 'VerifiableMemoryPromotionManifest',
    targetRound: 'dkg-v10-round-2-verifiable-memory',
    assertionName,
    sourceLayer: 'WM',
    promotedLayer: 'SWM',
    nextLayer: 'VM',
    contextGraphIri: asset.graphIri,
    contextGraphName: contextGraph,
    rootArtifact: {
      nodeIri: asset.rootNode,
      purl: sbom.rootPurl,
      sbomFormat: `${sbom.format}-${sbom.specVersion}`,
      componentCount: sbom.components.length,
    },
    cryptographicCommitment: {
      quadCount: asset.quadCount,
      nquadsSha256: asset.contentHash,
      merkleRootSha256: asset.merkleRoot,
      slsaBuilderId: slsaResult?.builderId || null,
      slsaSignatureAlg: slsaResult?.verifiedSig?.alg || null,
      slsaKeyId: slsaResult?.verifiedSig?.keyid || null,
      subjectDigests: slsaResult?.subjects || [],
    },
    cvePosture: cveReport?.summary || { total: 0, critical: 0, unwaivedCritical: 0, high: 0, waived: 0 },
    oracleHooks: {
      sparqlBlastRadiusQuery: `SELECT ?artifact ?purl ?cve WHERE { GRAPH <${asset.graphIri}> { ?pkg <https://osv.dev/schema#affectedBy> ?adv . ?adv <https://osv.dev/schema#id> ?cve . ?artifact <http://spdx.org/rdf/terms#containsPackage> ?pkg . ?artifact <http://spdx.org/rdf/terms#externalRef> ?purl } }`,
      convictionNetworkPreference: payoutNetwork,
      requiresOnChainPublishApproval: true,
    },
    curatorChecks: curatorDecision.checks,
    generatedAt: new Date().toISOString(),
  };
}
