// Compact test-tier certificates and trust store.
// A real deployment uses X.509 chains from keyboard manufacturers (design doc).
// This format carries the same fields so an X.509 adapter can replace it
// without touching the verifier: the verifier only calls TrustStore.verifyChain.

import { encode, decode } from './cbor.js';
import { concat, toUtf8, verifySig, hex, randomBytes } from './crypto.js';

const DOM = toUtf8('insaniyat/v0/cert');
export class TrustError extends Error { constructor(code, msg) { super(msg); this.code = code; } }

/** Issue a certificate for `pub`, signed by `issuerSigner`. Returns canonical CBOR bytes. */
export async function issueCert({ subject, issuer, kind, pub, notBefore, notAfter, serial }, issuerSigner) {
  const tbs = { v: 0, serial: serial || randomBytes(8), subject, issuer, kind, pub, nb: notBefore, na: notAfter };
  const sig = await issuerSigner.sign(concat(DOM, encode(tbs)));
  return encode({ ...tbs, sig });
}

export class TrustStore {
  /** roots: [{ name, pub, tier: 'test' | 'production' }]; revoked: iterable of hex serials. */
  constructor({ roots = [], revoked = [] } = {}) {
    this.roots = new Map(roots.map((r) => [r.name, r]));
    this.revoked = new Set(revoked);
  }
  revoke(serialHex) { this.revoked.add(serialHex); }

  /** chain: array of cert bytes, leaf first. Returns { leaf, tier, root }. */
  async verifyChain(chain, now) {
    if (!Array.isArray(chain) || chain.length < 1 || chain.length > 4) throw new TrustError('chain_invalid', 'bad chain length');
    const certs = chain.map((b) => {
      let c; try { c = decode(b); } catch { throw new TrustError('chain_invalid', 'cert not canonical CBOR'); }
      const ok = c && c.v === 0 && c.serial instanceof Uint8Array && c.pub instanceof Uint8Array && c.pub.length === 65 &&
        c.sig instanceof Uint8Array && typeof c.subject === 'string' && typeof c.issuer === 'string' &&
        typeof c.kind === 'string' && Number.isSafeInteger(c.nb) && Number.isSafeInteger(c.na);
      if (!ok) throw new TrustError('chain_invalid', 'malformed cert');
      return c;
    });
    for (let i = 0; i < certs.length; i++) {
      const c = certs[i];
      if (i === 0 && c.kind !== 'keyboard') throw new TrustError('chain_invalid', 'leaf must be a keyboard certificate');
      if (i > 0 && c.kind !== 'ca') throw new TrustError('chain_invalid', 'intermediate must be a CA');
      if (now < c.nb || now > c.na) throw new TrustError('cert_expired', `certificate ${c.subject} not valid at this time`);
      if (this.revoked.has(hex(c.serial))) throw new TrustError('cert_revoked', `certificate ${c.subject} revoked`);
      const { sig, ...tbs } = c;
      const issuerPub = i + 1 < certs.length ? certs[i + 1].pub : this.roots.get(c.issuer)?.pub;
      if (i + 1 < certs.length && certs[i + 1].subject !== c.issuer) throw new TrustError('chain_invalid', 'issuer name mismatch');
      if (!issuerPub) throw new TrustError('untrusted_root', `issuer ${c.issuer} is not a trusted root`);
      if (!(await verifySig(issuerPub, concat(DOM, encode(tbs)), sig))) throw new TrustError('chain_invalid', `bad signature on ${c.subject}`);
    }
    const last = certs[certs.length - 1];
    const root = this.roots.get(last.issuer);
    if (!root) throw new TrustError('untrusted_root', `issuer ${last.issuer} is not a trusted root`);
    return { leaf: certs[0], tier: root.tier, root: root.name };
  }
}
