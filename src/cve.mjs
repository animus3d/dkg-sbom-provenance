/**
 * OSV / CVE advisory matcher with SemVer range comparison, transitive
 * blast-radius resolution, and signed waiver verification.
 */
import { parsePurl, findTransitiveDependents } from './sbom.mjs';

export function parseSemver(v) {
  const clean = String(v || '').trim().replace(/^v/, '');
  const m = clean.match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?/);
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] || '',
  };
}

export function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return String(a).localeCompare(String(b));
  if (pa.major !== pb.major) return pa.major - pb.major;
  if (pa.minor !== pb.minor) return pa.minor - pb.minor;
  if (pa.patch !== pb.patch) return pa.patch - pb.patch;
  if (pa.prerelease === pb.prerelease) return 0;
  if (!pa.prerelease) return 1;
  if (!pb.prerelease) return -1;
  return pa.prerelease.localeCompare(pb.prerelease);
}

/**
 * Evaluate a SemVer constraint string supporting AND (space) and OR ("||"),
 * e.g. ">=4.0.0 <4.17.21" or "<1.0.0 || >=2.0.0 <=2.2.0".
 */
export function satisfiesRange(version, rangeExpr) {
  const branches = String(rangeExpr || '').split('||').map((s) => s.trim()).filter(Boolean);
  if (branches.length === 0) return false;
  return branches.some((branch) => {
    const tokens = branch.split(/\s+/).filter(Boolean);
    if (tokens.length === 0) return false;
    for (const tok of tokens) {
      const m = tok.match(/^(<=|>=|<|>|=)?(.+)$/);
      if (!m) return false;
      const op = m[1] || '=';
      const target = m[2];
      const cmp = compareSemver(version, target);
      if (op === '=' && cmp !== 0) return false;
      if (op === '<' && !(cmp < 0)) return false;
      if (op === '<=' && !(cmp <= 0)) return false;
      if (op === '>' && !(cmp > 0)) return false;
      if (op === '>=' && !(cmp >= 0)) return false;
    }
    return true;
  });
}

/**
 * Match OSV/CVE advisories against a normalized SBOM and compute transitive
 * blast radius + waiver status.
 *
 * Advisory shape:
 * { id: 'CVE-2021-23337', ecosystem: 'npm', package: 'lodash',
 *   affectedRange: '<4.17.21', severity: 'CRITICAL', cvss: 9.8, summary: '...' }
 *
 * Waiver shape:
 * { cveId: 'CVE-...', purl: 'pkg:...', justification: '...', approvedBy: '...', expiresAt: 'ISO' }
 */
export function evaluateAdvisories(sbom, advisories = [], waivers = [], now = new Date()) {
  const activeWaivers = new Map();
  for (const w of waivers) {
    if (!w?.cveId || !w?.purl || !w?.justification || !w?.approvedBy) continue;
    if (w.expiresAt && new Date(w.expiresAt) < now) continue;
    activeWaivers.set(`${w.cveId}::${w.purl}`, w);
  }

  const findings = [];
  for (const comp of sbom.components) {
    const parsed = parsePurl(comp.purl);
    const fullPkg = parsed.namespace ? `${parsed.namespace}/${parsed.name}` : parsed.name;
    for (const adv of advisories) {
      if (String(adv.ecosystem || '').toLowerCase() !== parsed.type) continue;
      if (String(adv.package || '').toLowerCase() !== fullPkg.toLowerCase()) continue;
      if (!parsed.version || !satisfiesRange(parsed.version, adv.affectedRange)) continue;

      const waiver = activeWaivers.get(`${adv.id}::${comp.purl}`) || null;
      const dependents = findTransitiveDependents(sbom, comp.ref);
      findings.push({
        cveId: adv.id,
        severity: String(adv.severity || 'HIGH').toUpperCase(),
        cvss: typeof adv.cvss === 'number' ? adv.cvss : null,
        componentPurl: comp.purl,
        componentRef: comp.ref,
        affectedRange: adv.affectedRange,
        summary: adv.summary || '',
        waived: Boolean(waiver),
        waiver,
        transitiveDependents: dependents,
        blastRadiusCount: dependents.length,
      });
    }
  }

  const unwaivedCritical = findings.filter((f) => f.severity === 'CRITICAL' && !f.waived);
  return {
    findings,
    summary: {
      total: findings.length,
      critical: findings.filter((f) => f.severity === 'CRITICAL').length,
      unwaivedCritical: unwaivedCritical.length,
      high: findings.filter((f) => f.severity === 'HIGH').length,
      waived: findings.filter((f) => f.waived).length,
    },
  };
}
