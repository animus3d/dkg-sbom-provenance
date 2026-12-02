/**
 * SLSA v1.0 in-toto Provenance Statement & DSSE cryptographic verifier
 * (Ed25519 + HMAC-SHA256 using Node built-in node:crypto, zero external deps).
 */
import crypto from 'node:crypto';

export const INTOTO_STATEMENT_V1 = 'https://in-toto.io/Statement/v1';
export const SLSA_PROVENANCE_V1 = 'https://slsa.dev/provenance/v1';
export const INTOTO_PAYLOAD_TYPE = 'application/vnd.in-toto+json';

/**
 * DSSE Pre-Authentication Encoding (PAE):
 * "DSSEv1 " + LEN(type) + " " + type + " " + LEN(body) + " " + body
 */
export function dssePae(payloadType, payloadBytes) {
  const typeBytes = Buffer.from(payloadType, 'utf8');
  const prefix = Buffer.from(
    `DSSEv1 ${typeBytes.length} ${payloadType} ${payloadBytes.length} `,
    'utf8',
  );
  return Buffer.concat([prefix, payloadBytes]);
}

export function signDsseEd25519(statementObj, privateKeyPem, keyid = 'ed25519-key-1') {
  const payloadBytes = Buffer.from(JSON.stringify(statementObj), 'utf8');
  const pae = dssePae(INTOTO_PAYLOAD_TYPE, payloadBytes);
  const sig = crypto.sign(null, pae, privateKeyPem);
  return {
    payloadType: INTOTO_PAYLOAD_TYPE,
    payload: payloadBytes.toString('base64'),
    signatures: [{ keyid, alg: 'ed25519', sig: sig.toString('base64') }],
  };
}

export function signDsseHmac(statementObj, secret, keyid = 'hmac-key-1') {
  const payloadBytes = Buffer.from(JSON.stringify(statementObj), 'utf8');
  const pae = dssePae(INTOTO_PAYLOAD_TYPE, payloadBytes);
  const sig = crypto.createHmac('sha256', secret).update(pae).digest();
  return {
    payloadType: INTOTO_PAYLOAD_TYPE,
    payload: payloadBytes.toString('base64'),
    signatures: [{ keyid, alg: 'hmac-sha256', sig: sig.toString('base64') }],
  };
}

/**
 * Verify a DSSE envelope and its inner SLSA v1.0 in-toto Statement.
 * keys: { ed25519PublicKeys?: Record<string, string>, hmacSecrets?: Record<string, string> }
 */
export function verifySlsaDsse(envelope, keys = {}) {
  const errors = [];
  if (!envelope || typeof envelope !== 'object') {
    return { valid: false, errors: ['Envelope must be a JSON object'], statement: null };
  }
  if (envelope.payloadType !== INTOTO_PAYLOAD_TYPE) {
    errors.push(`Unsupported DSSE payloadType: ${envelope.payloadType}`);
  }
  if (typeof envelope.payload !== 'string' || envelope.payload.length === 0) {
    return { valid: false, errors: ['Missing base64 DSSE payload'], statement: null };
  }
  const payloadBytes = Buffer.from(envelope.payload, 'base64');
  let statement;
  try {
    statement = JSON.parse(payloadBytes.toString('utf8'));
  } catch (err) {
    return { valid: false, errors: [`Invalid JSON in DSSE payload: ${err.message}`], statement: null };
  }

  // Validate SLSA v1.0 statement structure
  if (statement._type !== INTOTO_STATEMENT_V1) {
    errors.push(`Expected _type ${INTOTO_STATEMENT_V1}, got ${statement._type}`);
  }
  if (statement.predicateType !== SLSA_PROVENANCE_V1) {
    errors.push(`Expected predicateType ${SLSA_PROVENANCE_V1}, got ${statement.predicateType}`);
  }
  if (!Array.isArray(statement.subject) || statement.subject.length === 0) {
    errors.push('SLSA statement must declare at least one subject');
  } else {
    for (const s of statement.subject) {
      const sha = s?.digest?.sha256;
      if (typeof sha !== 'string' || !/^[a-f0-9]{64}$/.test(sha.toLowerCase())) {
        errors.push(`Subject "${s?.name || 'unknown'}" missing valid 64-hex sha256 digest`);
      }
    }
  }
  const builderId = statement.predicate?.runDetails?.builder?.id;
  if (typeof builderId !== 'string' || !builderId.startsWith('https://')) {
    errors.push('SLSA predicate.runDetails.builder.id must be an https:// URI');
  }
  const buildType = statement.predicate?.buildDefinition?.buildType;
  if (typeof buildType !== 'string' || !buildType.startsWith('https://')) {
    errors.push('SLSA predicate.buildDefinition.buildType must be an https:// URI');
  }

  // Verify at least one cryptographic signature over DSSE PAE
  const sigs = Array.isArray(envelope.signatures) ? envelope.signatures : [];
  if (sigs.length === 0) {
    errors.push('DSSE envelope has no signatures');
  }
  const pae = dssePae(envelope.payloadType || INTOTO_PAYLOAD_TYPE, payloadBytes);
  let verifiedSig = null;

  for (const entry of sigs) {
    const keyid = entry.keyid || '';
    const alg = String(entry.alg || 'ed25519').toLowerCase();
    const sigBytes = Buffer.from(entry.sig || '', 'base64');

    const edKey = keys.ed25519PublicKeys?.[keyid] || keys.publicKeyPem;
    const hmacKey = keys.hmacSecrets?.[keyid] || keys.hmacSecret;

    if (alg === 'ed25519' && edKey) {
      try {
        if (crypto.verify(null, pae, edKey, sigBytes)) {
          verifiedSig = { keyid, alg };
          break;
        }
      } catch {
        // continue checking other signatures
      }
    } else if (alg === 'hmac-sha256' && hmacKey) {
      const expected = crypto.createHmac('sha256', hmacKey).update(pae).digest();
      if (expected.length === sigBytes.length && crypto.timingSafeEqual(expected, sigBytes)) {
        verifiedSig = { keyid, alg };
        break;
      }
    }
  }

  if (!verifiedSig) {
    errors.push('No DSSE signature verified against trusted keys');
  }

  if (keys.expectedSha256) {
    const want = String(keys.expectedSha256).toLowerCase();
    const matched = (statement.subject || []).some(
      (s) => String(s?.digest?.sha256 || '').toLowerCase() === want,
    );
    if (!matched) {
      errors.push(`Expected subject sha256 ${want} not present in SLSA statement`);
    }
  }

  if (Array.isArray(keys.allowedBuilders) && keys.allowedBuilders.length > 0) {
    if (!keys.allowedBuilders.includes(builderId)) {
      errors.push(`Builder "${builderId}" is not in allowedBuilders allowlist`);
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    verifiedSig,
    statement,
    subjects: (statement.subject || []).map((s) => ({
      name: s.name,
      sha256: String(s.digest?.sha256 || '').toLowerCase(),
    })),
    builderId: builderId || null,
    buildType: buildType || null,
    invocationId: statement.predicate?.runDetails?.metadata?.invocationId || null,
  };
}
