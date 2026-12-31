// Single-use, expiring challenges bound to a site and field.

import { encode } from './cbor.js';
import { concat, toUtf8, sha256, randomBytes, hex } from './crypto.js';

const DOM = toUtf8('insaniyat/v0/challenge');
/** The bytes the keyboard commits to: canonical encoding of the public challenge. */
export function challengeHash(ch) {
  return sha256(concat(DOM, encode({ id: ch.id, nonce: ch.nonce, site: ch.site, field: ch.field, exp: ch.exp })));
}

/** In-memory store. Production would use a database with atomic delete. */
export class MemoryChallengeStore {
  constructor({ ttlMs = 60 * 60 * 1000, now = () => Date.now() } = {}) { this.ttlMs = ttlMs; this.now = now; this.map = new Map(); }
  async issue({ site, field }) {
    const ch = { id: randomBytes(16), nonce: randomBytes(32), site, field, exp: this.now() + this.ttlMs };
    this.map.set(hex(ch.id), ch);
    return ch;
  }
  async peek(id) { return this.map.get(hex(id)) || null; }
  /** Atomic: returns the challenge once, then never again. */
  async consume(id) { const k = hex(id); const ch = this.map.get(k) || null; this.map.delete(k); return ch; }
}
