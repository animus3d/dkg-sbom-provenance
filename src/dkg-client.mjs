/**
 * OriginTrail DKG v10 HTTP API client (WM, SWM promotion, SPARQL blast-radius)
 * plus a zero-dependency in-process mock DKG v10 HTTP server for deterministic
 * integration tests and offline demos.
 */
import http from 'node:http';

export class DkgV10Client {
  constructor({ apiUrl = process.env.DKG_API_URL || 'http://127.0.0.1:9200', authToken = process.env.DKG_AUTH_TOKEN || '' } = {}) {
    this.apiUrl = apiUrl.replace(/\/+$/, '');
    this.authToken = authToken;
  }

  async _request(method, path, body = null) {
    const headers = { 'Content-Type': 'application/json' };
    if (this.authToken) headers.Authorization = `Bearer ${this.authToken}`;
    const res = await fetch(`${this.apiUrl}${path}`, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = { raw: text };
    }
    if (!res.ok) {
      throw new Error(`DKG HTTP ${res.status} on ${method} ${path}: ${text.slice(0, 300)}`);
    }
    return json;
  }

  createContextGraph(name, description = '') {
    return this._request('POST', '/api/context-graph/create', { name, description });
  }

  createAssertion(name, contextGraph) {
    return this._request('POST', '/api/assertion/create', { name, contextGraph, layer: 'WM' });
  }

  writeAssertion(name, { nquads, jsonld, contentHash, merkleRoot }) {
    return this._request('POST', `/api/assertion/${encodeURIComponent(name)}/write`, {
      nquads,
      jsonld,
      contentHash,
      merkleRoot,
    });
  }

  promoteAssertion(name, { contextGraph, manifest }) {
    return this._request('POST', `/api/assertion/${encodeURIComponent(name)}/promote`, {
      targetLayer: 'SWM',
      contextGraph,
      manifest,
    });
  }

  sparqlQuery(query) {
    return this._request('POST', '/api/sparql/query', { query });
  }
}

export function buildBlastRadiusSparql({ cveId = null, purl = null, graphIri = null } = {}) {
  const filters = [];
  if (cveId) filters.push(`FILTER(?cve = "${cveId.replace(/"/g, '\\"')}")`);
  if (purl) filters.push(`FILTER(?pkgPurl = "${purl.replace(/"/g, '\\"')}")`);
  const body = `
    ?artifact <http://spdx.org/rdf/terms#containsPackage> ?pkg .
    ?artifact <http://spdx.org/rdf/terms#externalRef> ?artifactPurl .
    ?pkg <http://spdx.org/rdf/terms#externalRef> ?pkgPurl .
    ?pkg <https://osv.dev/schema#affectedBy> ?adv .
    ?adv <https://osv.dev/schema#id> ?cve .
    ?adv <https://osv.dev/schema#severity> ?severity .
    ${filters.join('\n    ')}
  `.trim();
  const wrapped = graphIri ? `GRAPH <${graphIri}> {\n    ${body}\n  }` : body;
  return `SELECT DISTINCT ?artifactPurl ?pkgPurl ?cve ?severity WHERE {\n  ${wrapped}\n}`;
}

/**
 * In-memory DKG v10 HTTP API server for tests and offline walkthroughs.
 */
export function createMockDkgNode() {
  const state = {
    contextGraphs: new Map(),
    assertions: new Map(),
  };

  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      const url = new URL(req.url, 'http://127.0.0.1');
      const body = raw ? JSON.parse(raw) : {};
      const send = (code, obj) => {
        res.writeHead(code, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(obj));
      };

      if (req.method === 'POST' && url.pathname === '/api/context-graph/create') {
        state.contextGraphs.set(body.name, { ...body, createdAt: new Date().toISOString() });
        return send(201, { ok: true, name: body.name });
      }
      if (req.method === 'POST' && url.pathname === '/api/assertion/create') {
        state.assertions.set(body.name, { ...body, layer: 'WM', writes: [] });
        return send(201, { ok: true, name: body.name, layer: 'WM' });
      }
      const writeMatch = url.pathname.match(/^\/api\/assertion\/([^/]+)\/write$/);
      if (req.method === 'POST' && writeMatch) {
        const name = decodeURIComponent(writeMatch[1]);
        const a = state.assertions.get(name);
        if (!a) return send(404, { error: 'Assertion not found' });
        a.writes.push(body);
        a.nquads = body.nquads;
        a.jsonld = body.jsonld;
        return send(200, { ok: true, name, layer: a.layer, merkleRoot: body.merkleRoot });
      }
      const promoteMatch = url.pathname.match(/^\/api\/assertion\/([^/]+)\/promote$/);
      if (req.method === 'POST' && promoteMatch) {
        const name = decodeURIComponent(promoteMatch[1]);
        const a = state.assertions.get(name);
        if (!a) return send(404, { error: 'Assertion not found' });
        a.layer = 'SWM';
        a.manifest = body.manifest;
        return send(200, { ok: true, name, layer: 'SWM', contextGraph: body.contextGraph });
      }
      if (req.method === 'POST' && url.pathname === '/api/sparql/query') {
        const q = String(body.query || '');
        const rows = [];
        for (const [name, a] of state.assertions.entries()) {
          if (!a.nquads) continue;
          if (q.includes('affectedBy') && a.nquads.includes('affectedBy')) {
            rows.push({
              assertion: name,
              layer: a.layer,
              rootPurl: a.jsonld?.['spdx:externalRef'] || '',
              merkleRoot: a.jsonld?.['dkg:merkleRootSha256'] || '',
            });
          }
        }
        return send(200, { ok: true, results: rows });
      }
      return send(404, { error: `Unknown route ${req.method} ${url.pathname}` });
    });
  });

  return { server, state };
}
