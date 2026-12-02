/**
 * Canonical RDF N-Quads & JSON-LD Knowledge Asset builder, SHA-256 Merkle root
 * over canonical quads, and DKG v10 look-before-mint UAL/slug normalizer.
 */
import crypto from 'node:crypto';

const STOPWORDS = new Set(['the', 'a', 'an', 'of', 'for', 'and', 'or', 'to', 'in', 'on', 'with']);

/**
 * DKG look-before-mint slug normalization:
 * lowercase -> ASCII-fold -> strip stopwords -> hyphenate.
 */
export function normalizeDkgSlug(raw) {
  const ascii = String(raw || '')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
  const tokens = ascii
    .replace(/[^a-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter((t) => t && !STOPWORDS.has(t));
  return tokens.join('-') || 'unnamed-asset';
}

export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function escLiteral(str) {
  return String(str ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r');
}

function lit(str, datatype = null) {
  return datatype ? `"${escLiteral(str)}"^^<${datatype}>` : `"${escLiteral(str)}"`;
}

function iri(uri) {
  return `<${String(uri).replace(/[<>" {}|\\^`]/g, encodeURIComponent)}>`;
}

const NS = {
  rdf: 'http://www.w3.org/1999/02/22-rdf-syntax-ns#',
  xsd: 'http://www.w3.org/2001/XMLSchema#',
  schema: 'https://schema.org/',
  spdx: 'http://spdx.org/rdf/terms#',
  slsa: 'https://slsa.dev/provenance/v1#',
  osv: 'https://osv.dev/schema#',
  dkg: 'https://origintrail.io/dkg/v10#',
};

/**
 * Compute binary SHA-256 Merkle root over sorted canonical N-Quad lines.
 */
export function computeQuadsMerkleRoot(quadLines) {
  if (!Array.isArray(quadLines) || quadLines.length === 0) {
    return sha256Hex('');
  }
  let level = [...quadLines].sort().map((line) => Buffer.from(sha256Hex(line), 'hex'));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(crypto.createHash('sha256').update(Buffer.concat([left, right])).digest());
    }
    level = next;
  }
  return level[0].toString('hex');
}

/**
 * Emit canonical RDF N-Quads + JSON-LD Knowledge Asset for an SBOM + SLSA + CVE bundle.
 */
export function buildSupplyChainAsset({
  contextGraph = 'swm:supply-chain:default',
  sbom,
  slsaResult = null,
  cveReport = null,
  artifactUal = null,
}) {
  const graphIri = `urn:dkg:context-graph:${normalizeDkgSlug(contextGraph)}`;
  const rootSlug = normalizeDkgSlug(sbom.rootPurl);
  const rootNode = `urn:dkg:artifact:${rootSlug}`;
  const quads = [];
  const q = (s, p, o) => quads.push(`${s} ${p} ${o} ${iri(graphIri)} .`);

  q(iri(rootNode), iri(`${NS.rdf}type`), iri(`${NS.schema}SoftwareSourceCode`));
  q(iri(rootNode), iri(`${NS.rdf}type`), iri(`${NS.dkg}SupplyChainArtifact`));
  q(iri(rootNode), iri(`${NS.spdx}externalRef`), lit(sbom.rootPurl));
  q(iri(rootNode), iri(`${NS.dkg}sbomFormat`), lit(`${sbom.format}-${sbom.specVersion}`));
  q(iri(rootNode), iri(`${NS.schema}dateCreated`), lit(sbom.timestamp, `${NS.xsd}dateTime`));
  if (artifactUal) {
    q(iri(rootNode), iri(`${NS.dkg}ual`), lit(artifactUal));
  }

  for (const comp of sbom.components) {
    const compNode = `urn:dkg:component:${sha256Hex(comp.purl).slice(0, 24)}`;
    q(iri(compNode), iri(`${NS.rdf}type`), iri(`${NS.spdx}Package`));
    q(iri(compNode), iri(`${NS.schema}name`), lit(comp.name));
    q(iri(compNode), iri(`${NS.schema}version`), lit(comp.version));
    q(iri(compNode), iri(`${NS.spdx}externalRef`), lit(comp.purl));
    q(iri(compNode), iri(`${NS.dkg}ecosystem`), lit(comp.ecosystem));
    if (comp.sha256) {
      q(iri(compNode), iri(`${NS.spdx}checksumValue`), lit(comp.sha256));
    }
    for (const lic of comp.licenses || []) {
      q(iri(compNode), iri(`${NS.spdx}licenseConcluded`), lit(lic));
    }
    q(iri(rootNode), iri(`${NS.spdx}containsPackage`), iri(compNode));
  }

  const refToNode = new Map(
    sbom.components.map((c) => [c.ref, `urn:dkg:component:${sha256Hex(c.purl).slice(0, 24)}`]),
  );
  for (const edge of sbom.edges) {
    const fromNode = refToNode.get(edge.from);
    const toNode = refToNode.get(edge.to);
    if (fromNode && toNode) {
      q(iri(fromNode), iri(`${NS.spdx}dependsOn`), iri(toNode));
    }
  }

  if (slsaResult && slsaResult.valid) {
    const provNode = `urn:dkg:slsa:${sha256Hex(`${slsaResult.builderId}:${slsaResult.invocationId || rootSlug}`).slice(0, 24)}`;
    q(iri(provNode), iri(`${NS.rdf}type`), iri(`${NS.slsa}Provenance`));
    q(iri(provNode), iri(`${NS.slsa}builderId`), iri(slsaResult.builderId));
    q(iri(provNode), iri(`${NS.slsa}buildType`), iri(slsaResult.buildType));
    q(iri(provNode), iri(`${NS.dkg}verifiedSignatureAlg`), lit(slsaResult.verifiedSig.alg));
    q(iri(provNode), iri(`${NS.dkg}verifiedKeyId`), lit(slsaResult.verifiedSig.keyid));
    for (const subj of slsaResult.subjects) {
      q(iri(provNode), iri(`${NS.slsa}subjectDigestSha256`), lit(subj.sha256));
    }
    q(iri(rootNode), iri(`${NS.slsa}hasProvenance`), iri(provNode));
  }

  if (cveReport) {
    for (const f of cveReport.findings) {
      const advNode = `urn:dkg:advisory:${normalizeDkgSlug(f.cveId)}`;
      const compNode = refToNode.get(f.componentRef) || `urn:dkg:component:${sha256Hex(f.componentPurl).slice(0, 24)}`;
      q(iri(advNode), iri(`${NS.rdf}type`), iri(`${NS.osv}Vulnerability`));
      q(iri(advNode), iri(`${NS.osv}id`), lit(f.cveId));
      q(iri(advNode), iri(`${NS.osv}severity`), lit(f.severity));
      q(iri(advNode), iri(`${NS.osv}affectedRange`), lit(f.affectedRange));
      q(iri(advNode), iri(`${NS.dkg}waived`), lit(String(f.waived), `${NS.xsd}boolean`));
      q(iri(compNode), iri(`${NS.osv}affectedBy`), iri(advNode));
    }
  }

  const canonicalQuads = [...new Set(quads)].sort();
  const nquads = canonicalQuads.join('\n') + '\n';
  const contentHash = sha256Hex(nquads);
  const merkleRoot = computeQuadsMerkleRoot(canonicalQuads);

  const jsonld = {
    '@context': {
      schema: NS.schema,
      spdx: NS.spdx,
      slsa: NS.slsa,
      osv: NS.osv,
      dkg: NS.dkg,
    },
    '@id': rootNode,
    '@type': ['schema:SoftwareSourceCode', 'dkg:SupplyChainArtifact'],
    'spdx:externalRef': sbom.rootPurl,
    'dkg:contextGraph': graphIri,
    'dkg:quadCount': canonicalQuads.length,
    'dkg:contentHashSha256': contentHash,
    'dkg:merkleRootSha256': merkleRoot,
    'dkg:componentCount': sbom.components.length,
    'dkg:slsaVerified': Boolean(slsaResult?.valid),
    'dkg:cveSummary': cveReport?.summary || { total: 0, critical: 0, unwaivedCritical: 0, high: 0, waived: 0 },
  };

  return {
    graphIri,
    rootNode,
    quadCount: canonicalQuads.length,
    nquads,
    contentHash,
    merkleRoot,
    jsonld,
  };
}
