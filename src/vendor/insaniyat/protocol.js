// Constants and byte layouts shared by keyboard, host and verifier. Wire format v0.1 (submission and session version number 1).

import { concat, toUtf8, u32, sha256 } from './crypto.js';
import { encode } from './cbor.js';
import { encodeKey } from './layout.js';

export const LAYOUT = 'us-hid-v0';
export const DOMAIN = {
  start: toUtf8('insaniyat/v1/start'),
  chain: toUtf8('insaniyat/v1/chain'),
  event: toUtf8('insaniyat/v1/event'),
  final: toUtf8('insaniyat/v1/final'),
};

/** The structure the keyboard signs at session start. */
export function sessionStart({ chal, sid }) { return encode({ v: 1, chal, sid, layout: LAYOUT }); }

export const startMessage = (startBytes) => concat(DOMAIN.start, startBytes);
export const chainSeed = (startBytes) => sha256(concat(DOMAIN.chain, startBytes));

export const ZERO_SALT = new Uint8Array(16);
export const COMMIT_LEN = 16;

/**
 * Commitment to one key event: first 16 bytes of SHA-256 over the session, position, salt and key.
 * Characters get a random salt (so a deleted one stays hidden); every other category is public
 * by design and uses ZERO_SALT. 128 bits is enough: the keyboard picks the salt, so a host would
 * need a second preimage to reveal a different key.
 */
export function eventCommit(sid, seq, salt, usage, mods) {
  return sha256(concat(DOMAIN.event, sid, u32(seq), salt, encodeKey(usage, mods))).slice(0, COMMIT_LEN);
}

/**
 * Wire form of one event: a single byte string.
 *   character, hidden:    [cat] commit(16)          17 bytes
 *   character, revealed:  [cat] salt(16) key(3)     20 bytes
 *   any other category:   [cat] key(3)               4 bytes   (public; the commitment is derived with a zero salt)
 */
export function packEvent({ cat, commit, salt, key }) {
  return cat === 0 ? (key ? concat(Uint8Array.of(cat), salt, key) : concat(Uint8Array.of(cat), commit)) : concat(Uint8Array.of(cat), key);
}
export function unpackEvent(b) {
  if (!(b instanceof Uint8Array) || b.length < 4 || b[0] > 6) return null;
  const cat = b[0];
  if (cat === 0) {
    if (b.length === 17) return { cat, commit: b.slice(1) };
    if (b.length === 20) return { cat, salt: b.slice(1, 17), key: b.slice(17) };
    return null;
  }
  return b.length === 4 ? { cat, salt: ZERO_SALT, key: b.slice(1) } : null;
}
/** Next hash-chain value. */
export function chainStep(prev, seq, cat, commit) { return sha256(concat(prev, u32(seq), Uint8Array.of(cat), commit)); }
export const finalMessage = (head, n, sid) => concat(DOMAIN.final, head, u32(n), sid);
