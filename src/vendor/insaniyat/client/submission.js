// Assemble a submission from a finished keyboard session and the host's claim.

import { encode } from '../cbor.js';
import { CAT, encodeKey } from '../layout.js';
import { packEvent } from '../protocol.js';

/**
 * Build the submission object (decoded form, so tests can tamper with it before encoding).
 * Only characters can be hidden; every other category is public. A character is revealed
 * when the claim relies on it (typed or copy root). Deleted characters stay hidden.
 */
export function buildSubmissionObject({ keyboard, final, tracker, cid, sources, revealAll = false }) {
  const runs = tracker.toRuns();
  const need = new Set();
  for (const r of runs) if (r[0] === 'T' || r[0] === 'C') for (const [k, n] of r[2]) for (let i = 0; i < n; i++) need.add(k + i);
  const events = keyboard.log.map((e) => {
    const reveal = revealAll || e.cat !== CAT.CHAR || need.has(e.ordinal);
    return packEvent({ cat: e.cat, commit: e.commit, salt: e.salt, key: reveal ? encodeKey(e.usage, e.mods) : null });
  });
  const obj = { v: 1, cid, chain: keyboard.chain, start: keyboard.startBytes, startSig: keyboard.startSig, events, final, runs };
  if (sources && sources.length) obj.sources = sources;
  return obj;
}
export const encodeSubmission = (obj) => encode(obj);
