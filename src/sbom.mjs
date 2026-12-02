/**
 * CycloneDX 1.5 & SPDX 2.3 SBOM parser, PURL normalizer, transitive dependency
 * graph resolver, and fail-closed secret/local-path redactor.
 */

const SECRET_PATTERNS = [
  /ghp_[A-Za-z0-9]{20,}/g,
  /github_pat_[A-Za-z0-9_]{20,}/g,
  /sk-[A-Za-z0-9_-]{20,}/g,
  /AKIA[0-9A-Z]{16}/g,
  /npm_[A-Za-z0-9]{20,}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /Bearer\s+[A-Za-z0-9._-]{20,}/gi,
  /(?:\/home\/[A-Za-z0-9._-]+|\/Users\/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)/g,
];

export function redactText(input) {
  if (typeof input !== 'string') return { text: '', redactions: 0 };
  let text = input;
  let redactions = 0;
  for (const re of SECRET_PATTERNS) {
    text = text.replace(re, () => {
      redactions += 1;
      return '[REDACTED]';
    });
  }
  return { text, redactions };
}

export function detectSecrets(input) {
  if (typeof input !== 'string') return [];
  const hits = [];
  for (const re of SECRET_PATTERNS) {
    const m = input.match(re);
    if (m) hits.push(...m.map(() => re.source));
  }
  return hits;
}

/**
 * Parse a Package URL (PURL) per https://github.com/package-url/purl-spec
 * Example: pkg:npm/%40scope/name@1.2.3?vcs_url=...
 */
export function parsePurl(purl) {
  if (typeof purl !== 'string' || !purl.startsWith('pkg:')) {
    throw new Error(`Invalid PURL: ${String(purl)}`);
  }
  const withoutScheme = purl.slice(4);
  const [mainPart] = withoutScheme.split(/[?#]/);
  const firstSlash = mainPart.indexOf('/');
  if (firstSlash === -1) {
    throw new Error(`Malformed PURL (missing type/name): ${purl}`);
  }
  const type = mainPart.slice(0, firstSlash).toLowerCase();
  const rest = mainPart.slice(firstSlash + 1);
  const atIdx = rest.lastIndexOf('@');
  const pathPart = atIdx === -1 ? rest : rest.slice(0, atIdx);
  const version = atIdx === -1 ? '' : decodeURIComponent(rest.slice(atIdx + 1));
  const segments = pathPart.split('/').filter(Boolean).map(decodeURIComponent);
  if (segments.length === 0) {
    throw new Error(`Malformed PURL (missing name): ${purl}`);
  }
  const name = segments.pop();
  const namespace = segments.join('/');
  const canonical = namespace
    ? `pkg:${type}/${namespace}/${name}${version ? '@' + version : ''}`
    : `pkg:${type}/${name}${version ? '@' + version : ''}`;
  return { type, namespace, name, version, canonical };
}

function extractSha256(hashes) {
  if (!Array.isArray(hashes)) return null;
  for (const h of hashes) {
    const alg = String(h.alg || h.algorithm || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (alg === 'SHA256') {
      const val = String(h.content || h.checksumValue || '').toLowerCase();
      if (/^[a-f0-9]{64}$/.test(val)) return val;
    }
  }
  return null;
}

/**
 * Parse CycloneDX 1.4/1.5 or SPDX 2.3 JSON SBOM into a normalized model.
 */
export function parseSbom(doc) {
  if (!doc || typeof doc !== 'object') {
    throw new Error('SBOM document must be a JSON object');
  }
  let totalRedactions = 0;
  const clean = (s) => {
    const r = redactText(String(s ?? ''));
    totalRedactions += r.redactions;
    return r.text;
  };

  if (doc.bomFormat === 'CycloneDX') {
    const rootComp = doc.metadata?.component || {};
    const rootPurl = rootComp.purl ? parsePurl(rootComp.purl).canonical : `pkg:generic/${clean(rootComp.name || 'root')}@${clean(rootComp.version || '0.0.0')}`;
    const rootRef = rootComp['bom-ref'] || rootPurl;
    const components = new Map();

    const addComp = (c) => {
      const purl = c.purl ? parsePurl(c.purl) : parsePurl(`pkg:generic/${c.name || 'unknown'}@${c.version || '0.0.0'}`);
      const ref = c['bom-ref'] || purl.canonical;
      const licenses = Array.isArray(c.licenses)
        ? c.licenses.map((l) => l.license?.id || l.license?.name || l.expression).filter(Boolean)
        : [];
      components.set(ref, {
        ref,
        name: clean(c.name || purl.name),
        version: clean(c.version || purl.version),
        purl: purl.canonical,
        ecosystem: purl.type,
        sha256: extractSha256(c.hashes),
        licenses,
        scope: c.scope || 'required',
      });
    };

    if (rootComp.name || rootComp.purl) addComp(rootComp);
    for (const c of doc.components || []) addComp(c);

    const edges = [];
    for (const d of doc.dependencies || []) {
      const from = d.ref;
      for (const to of d.dependsOn || []) {
        edges.push({ from, to });
      }
    }

    return {
      format: 'CycloneDX',
      specVersion: String(doc.specVersion || '1.5'),
      serialNumber: clean(doc.serialNumber || ''),
      timestamp: doc.metadata?.timestamp || new Date().toISOString(),
      rootRef,
      rootPurl,
      components: [...components.values()],
      edges,
      redactions: totalRedactions,
    };
  }

  if (typeof doc.spdxVersion === 'string' && doc.spdxVersion.startsWith('SPDX-')) {
    const components = new Map();
    for (const pkg of doc.packages || []) {
      const purlRef = (pkg.externalRefs || []).find((r) => r.referenceType === 'purl');
      const purl = purlRef
        ? parsePurl(purlRef.referenceLocator)
        : parsePurl(`pkg:generic/${pkg.name || 'unknown'}@${pkg.versionInfo || '0.0.0'}`);
      const ref = pkg.SPDXID || purl.canonical;
      components.set(ref, {
        ref,
        name: clean(pkg.name || purl.name),
        version: clean(pkg.versionInfo || purl.version),
        purl: purl.canonical,
        ecosystem: purl.type,
        sha256: extractSha256(pkg.checksums),
        licenses: pkg.licenseConcluded && pkg.licenseConcluded !== 'NOASSERTION' ? [pkg.licenseConcluded] : [],
        scope: 'required',
      });
    }
    const edges = [];
    for (const rel of doc.relationships || []) {
      if (rel.relationshipType === 'DEPENDS_ON') {
        edges.push({ from: rel.spdxElementId, to: rel.relatedSpdxElement });
      }
    }
    const first = [...components.values()][0];
    return {
      format: 'SPDX',
      specVersion: doc.spdxVersion,
      serialNumber: clean(doc.documentNamespace || ''),
      timestamp: doc.creationInfo?.created || new Date().toISOString(),
      rootRef: first ? first.ref : 'SPDXRef-DOCUMENT',
      rootPurl: first ? first.purl : 'pkg:generic/document@0.0.0',
      components: [...components.values()],
      edges,
      redactions: totalRedactions,
    };
  }

  throw new Error('Unsupported SBOM format (expected CycloneDX JSON or SPDX 2.x JSON)');
}

/**
 * Compute transitive dependents of a given component ref or PURL via reverse BFS.
 */
export function findTransitiveDependents(sbom, targetPurlOrRef) {
  const byRef = new Map(sbom.components.map((c) => [c.ref, c]));
  const startRefs = new Set();
  for (const c of sbom.components) {
    if (c.ref === targetPurlOrRef || c.purl === targetPurlOrRef) {
      startRefs.add(c.ref);
    }
  }
  const reverseAdj = new Map();
  for (const { from, to } of sbom.edges) {
    if (!reverseAdj.has(to)) reverseAdj.set(to, []);
    reverseAdj.get(to).push(from);
  }
  const visited = new Set(startRefs);
  const queue = [...startRefs].map((ref) => ({ ref, depth: 0 }));
  const dependents = [];
  while (queue.length > 0) {
    const { ref, depth } = queue.shift();
    for (const parent of reverseAdj.get(ref) || []) {
      if (!visited.has(parent)) {
        visited.add(parent);
        const comp = byRef.get(parent);
        dependents.push({
          ref: parent,
          purl: comp ? comp.purl : parent,
          depth: depth + 1,
        });
        queue.push({ ref: parent, depth: depth + 1 });
      }
    }
  }
  return dependents;
}
