// The verifier. Pure checking logic: bytes in, report out. Never trusts the
// page, the host or the claim; every claim is checked against the
// keyboard-signed log. It never says a human wrote anything.

import { decode } from './cbor.js';
import { equalBytes, verifySig, hex } from './crypto.js';
import { challengeHash } from './challenge.js';
import { CAT, CAT_NAME, catOf, charOf, decodeKey, MOD } from './layout.js';
import { startMessage, chainSeed, eventCommit, chainStep, finalMessage, unpackEvent, LAYOUT } from './protocol.js';
import { analyseJoins, keyOf } from './joins.js';

export const LIMITS = [
  'This shows how characters were produced, not who composed them.',
  'Text retyped from another source (including AI text) on a real keyboard looks the same as composed text.',
  'A rig or modified electronics that presses keys passes.',
  'The host can claim a rearrangement was ordinary editing; it cannot hide that the order differs from typing order.',
  'Where text was selected or inserted with a pointer is a host claim.',
  'The log cannot show which window received a key press: keys typed elsewhere can be claimed as typed here.',
  'Missing or weaker proof (voice, switch access, input methods, stripped metadata) is not evidence of anything.',
];

/** Thresholds are measured on real editing logs (KLiCKe, 4,894 essays); see docs/spec-v0.md. */
export const DEFAULT_POLICY = {
  scatteredInfo: 3, scatteredModerate: 4, scatteredStrong: 5, // in-word joins in one word
  densityModerate: 48,                                          // joins per 1000 chars (honest p99)
  deletedWithoutRemovalInfo: 1,                                 // typed chars missing with no deleting key after them: INFO only (a real keyboard also logs keys typed in other windows, and one spare Backspace evades it)
  excessDeletedModerate: Infinity,                              // OFF: honest essays delete whole sentences by selection (34% would trip a 40-char limit)
};

const MAX_BYTES = 8 * 1024 * 1024, MAX_EVENTS = 1_000_000, MAX_RUNS = 1_000_000, MAX_DEPTH = 3, MAX_SOURCES = 64;   // sources: total across all nesting levels
export class Fail extends Error { constructor(code, message) { super(message); this.code = code; } }
const fail = (code, msg) => { throw new Fail(code, msg || code); };
const isBytes = (x, n) => x instanceof Uint8Array && (n === undefined || x.length === n);
const isInt = (x, min = 0) => Number.isSafeInteger(x) && x >= min;

/**
 * verifySubmission(bytes, { text, trust, challenges, expect:{site,field}, now, policy, acceptTest })
 * `acceptTest: true` is required to accept chains that end at a test root.
 */
export async function verifySubmission(bytes, opts) {
  const ctx = { now: Date.now(), policy: DEFAULT_POLICY, acceptTest: false, historic: false, work: { sources: 0 }, ...opts };
  try {
    const r = await core(bytes, ctx, 0);
    return { ok: true, errors: [], ...r.report };
  } catch (e) {
    if (e instanceof Fail) return { ok: false, errors: [{ code: e.code, message: e.message }], warnings: [], limits: LIMITS };
    throw e;
  }
}

async function core(bytes, ctx, depth) {
  if (depth > MAX_DEPTH) fail('too_deep', 'embedded sources nest too deeply');
  if (!isBytes(bytes) || bytes.length > MAX_BYTES) fail('bad_encoding', 'submission missing or too large');
  let sub; try { sub = decode(bytes); } catch (e) { fail('bad_encoding', e.message); }
  if (!sub || sub.v !== 1 || !Array.isArray(sub.chain) || !isBytes(sub.start) || !isBytes(sub.startSig, 64) ||
      !Array.isArray(sub.events) || !sub.final || !isInt(sub.final.n) || !isBytes(sub.final.sig, 64) || !Array.isArray(sub.runs)) fail('bad_shape', 'malformed submission');
  if (sub.events.length > MAX_EVENTS || sub.runs.length > MAX_RUNS) fail('too_large', 'too many events or runs');
  const text = ctx.text;
  if (typeof text !== 'string') fail('bad_shape', 'text required');
  const L = text.length;

  let start; try { start = decode(sub.start); } catch { fail('bad_encoding', 'session start not canonical'); }
  if (!start || start.v !== 1 || !isBytes(start.chal, 32) || !isBytes(start.sid, 16) || start.layout !== LAYOUT) fail('bad_shape', 'bad session start or unsupported layout');

  // 1. device certificate chain
  let tr;
  try { tr = await ctx.trust.verifyChain(sub.chain, ctx.now); } catch (e) { if (e.code) fail(e.code, e.message); throw e; }
  if (tr.tier !== 'production' && !ctx.acceptTest) fail('test_tier_not_accepted', 'chain ends at a test root and acceptTest is off');

  // 2. challenge binding (live submissions only)
  let rec = null;
  if (!ctx.historic) {
    if (!isBytes(sub.cid, 16)) fail('bad_shape', 'challenge id missing');
    rec = await ctx.challenges.peek(sub.cid);
    if (!rec) fail('challenge_unknown', 'challenge unknown, expired or already used');
    if (!ctx.expect || rec.site !== ctx.expect.site || rec.field !== ctx.expect.field) fail('challenge_binding', 'challenge was issued for a different site or field');
    if (ctx.now > rec.exp) fail('challenge_expired', 'challenge expired');
    if (!equalBytes(challengeHash(rec), start.chal)) fail('challenge_mismatch', 'session was not started for this challenge');
  }

  // 3. signatures and hash chain
  if (!(await verifySig(tr.leaf.pub, startMessage(sub.start), sub.startSig))) fail('start_sig', 'bad session start signature');
  const n = sub.events.length;
  const evs = new Array(n), charSeq = [];
  let head = chainSeed(sub.start);
  for (let i = 0; i < n; i++) {
    const e = unpackEvent(sub.events[i]);
    if (!e) fail('bad_shape', 'malformed event ' + i);
    const cat = e.cat; let rev = null, commit = e.commit;
    if (e.key) {
      const { usage, mods } = decodeKey(e.key);
      if (catOf(usage, mods) !== cat) fail('reveal_category', 'revealed key has the wrong category at event ' + i);
      commit = eventCommit(start.sid, i, e.salt, usage, mods);   // derived, never sent
      rev = { usage, mods };
    }
    head = chainStep(head, i, cat, commit);
    evs[i] = { cat, rev };
    if (cat === CAT.CHAR) charSeq.push(i);
  }
  if (sub.final.n !== n) fail('final_count', 'event count does not match the signed final count (log cut or padded)');
  if (!(await verifySig(tr.leaf.pub, finalMessage(head, n, start.sid), sub.final.sig))) fail('final_sig', 'hash chain or final signature invalid (events dropped, reordered or altered)');
  const nChar = charSeq.length;
  const revChar = (k) => { const e = evs[charSeq[k]]; return e.rev ? charOf(e.rev.usage, e.rev.mods) : null; };

  // 4. embedded sources (earlier signed submissions), verified recursively
  const srcCache = new Map();
  const loadSource = async (i) => {
    if (srcCache.has(i)) return srcCache.get(i);
    if (++ctx.work.sources > MAX_SOURCES) fail('too_large', 'too many embedded sources');
    const s = Array.isArray(sub.sources) ? sub.sources[i] : null;
    if (!s || !isBytes(s.sub) || typeof s.text !== 'string') fail('bad_source', 'missing embedded source ' + i);
    const r = await core(s.sub, { ...ctx, text: s.text, historic: true }, depth + 1);
    const uniq = Array.from(new Set(r.chars.map((c) => c.key))).sort((a, b) => a - b);
    const dense = new Map(uniq.map((k, j) => [k, j]));
    const out = { text: s.text, chars: r.chars, dense, tier: r.report.tier, device: r.report.device, devicePub: r.devicePub };
    srcCache.set(i, out); return out;
  };

  // 5. check the claim: every final character has a unique, matching origin
  const kinds = new Array(L), keys = new Array(L);
  const usedT = new Uint8Array(nChar), ordPos = new Map(), accounted = new Set();   // accounted: paste keystrokes the claim explains
  // last Ctrl/Cmd+C or +X at or before each event: a paste can only be corroborated if a copy came after its roots
  const lastCopy = new Int32Array(n); { let last = -1; for (let i = 0; i < n; i++) { const e = evs[i]; if (e.cat === CAT.SHORTCUT && e.rev && (e.rev.usage === 0x06 || e.rev.usage === 0x1b) && (e.rev.mods & (MOD.CTRL | MOD.META))) last = i; lastCopy[i] = last; } }
  const runOut = [];
  let pos = 0;
  for (let ri = 0; ri < sub.runs.length; ri++) {
    const r = sub.runs[ri];
    if (!Array.isArray(r) || typeof r[0] !== 'string' || !isInt(r[1], 1)) fail('bad_run', 'malformed run ' + ri);
    const kind = r[0], len = r[1]; let maxRootEv = -1;
    if (pos + len > L) fail('run_coverage', 'runs cover more than the text');
    const entry = { start: pos, length: len, kind };
    if (kind === 'T' || kind === 'C') {
      const pairs = r[2];
      if (!Array.isArray(pairs)) fail('bad_run', 'run ' + ri + ' lacks character ordinals');
      let sum = 0;
      for (const p of pairs) {
        if (!Array.isArray(p) || !isInt(p[0]) || !isInt(p[1], 1)) fail('bad_run', 'bad ordinal pair');
        sum += p[1];
        for (let j = 0; j < p[1]; j++) {
          const k = p[0] + j;
          if (k >= nChar) fail('bad_ref', 'character ordinal ' + k + ' does not exist');
          if (charSeq[k] > maxRootEv) maxRootEv = charSeq[k];
          const ch = revChar(k);
          if (ch === null) fail('unrevealed_char', 'claim relies on a character whose key was not revealed');
          if (ch !== text[pos]) fail('char_mismatch', `text has ${JSON.stringify(text[pos])} at ${pos} but the signed key was ${JSON.stringify(ch)}`);
          if (kind === 'T') { if (usedT[k]) fail('event_reuse', 'one key press is used for two places in the text'); usedT[k] = 1; ordPos.set(k, pos); }
          kinds[pos] = kind; keys[pos] = keyOf(0, k); pos++;
        }
      }
      if (sum !== len) fail('bad_run', 'run length does not match its ordinals');
      if (kind === 'C') {
        const via = r[3];
        let corroborated = false;
        if (via !== null && via !== undefined) {
          if (!isInt(via) || via >= n) fail('bad_ref', 'bad paste event');
          accounted.add(via);
          const v = evs[via];
          corroborated = !!(v.cat === CAT.SHORTCUT && v.rev && v.rev.usage === 0x19 && (v.rev.mods & (MOD.CTRL | MOD.META)) && // 'v'
            via > maxRootEv && via > 0 && lastCopy[via - 1] > maxRootEv);                                          // pasted after the roots were typed and copied
        }
        entry.corroborated = corroborated;
      }
    } else if (kind === 'M' || kind === 'U') {
      if (!(r.length === 2 || (kind === 'U' && r.length === 3 && (r[2] === null || (isInt(r[2]) && r[2] < n))))) fail('bad_run', 'bad run');
      if (kind === 'U' && r.length === 3 && r[2] !== null) accounted.add(r[2]);
      for (let j = 0; j < len; j++) { kinds[pos] = kind; keys[pos] = keyOf(-(ri + 1), j); pos++; }
    } else if (kind === 'X') {
      const [, , si, s0, mode] = r;
      if (!isInt(si) || !isInt(s0) || (mode !== 0 && mode !== 1)) fail('bad_run', 'bad source run');
      const src = await loadSource(si);
      if (s0 + len > src.text.length) fail('bad_ref', 'source range out of bounds');
      for (let j = 0; j < len; j++) {
        if (src.text[s0 + j] !== text[pos]) fail('source_char_mismatch', 'text differs from the embedded source at ' + pos);
        kinds[pos] = 'X'; keys[pos] = keyOf(si + 1, src.dense.get(src.chars[s0 + j].key)); pos++;
      }
      entry.source = si; entry.mode = mode === 0 ? 'copy' : 'carried'; entry.sourceTier = src.tier;
      entry.sourceDevice = src.device; entry.sameDevice = src.devicePub === hex(tr.leaf.pub);   // a 'carried' claim from another keyboard is not continuity
    } else fail('bad_run', 'unknown run kind ' + kind);
    runOut.push(entry);
  }
  if (pos !== L) fail('run_coverage', 'runs do not cover the whole text');

  // 6a. every Ctrl/Cmd+V in the signed log should be explained by pasted text (copied or unknown origin)
  const pasteKeys = [];
  for (let i = 0; i < n; i++) { const e = evs[i]; if (e.cat === CAT.SHORTCUT && e.rev && e.rev.usage === 0x19 && (e.rev.mods & (MOD.CTRL | MOD.META))) pasteKeys.push(i); }
  const unaccounted = pasteKeys.filter((i) => !accounted.has(i)).length;

  // 6. analysis: deletions, gaps, joins
  const used = []; for (let k = 0; k < nChar; k++) if (usedT[k]) used.push(k);
  const deleted = nChar - used.length;
  let removalKeys = 0, lastRemoval = -1;
  for (let i = 0; i < n; i++) {
    const e = evs[i];
    const isRemoval = e.cat === CAT.BACKSPACE || e.cat === CAT.DELETE ||
      (e.cat === CAT.SHORTCUT && e.rev && (e.rev.usage === 0x1b || e.rev.usage === 0x1d) && (e.rev.mods & (MOD.CTRL | MOD.META))); // x (cut), z (undo)
    if (isRemoval) { removalKeys++; lastRemoval = i; }
  }
  let deletedAfterLastRemoval = 0;
  for (let k = 0; k < nChar; k++) if (!usedT[k] && charSeq[k] > lastRemoval) deletedAfterLastRemoval++;
  const gaps = [];
  { let prev = -1;
    for (const k of used.concat([nChar])) {
      const size = k - prev - 1;
      if (size > 0) gaps.push({ afterPosition: prev >= 0 ? ordPos.get(prev) : -1, size });
      prev = k;
    } }
  const jn = analyseJoins(text, keys);
  const counts = { 'device-typed': 0, copied: 0, 'platform-composed': 0, 'unknown-origin': 0, 'from-signed-source': 0 };
  const LABEL = { T: 'device-typed', C: 'copied', M: 'platform-composed', U: 'unknown-origin', X: 'from-signed-source' };
  for (const e of runOut) { e.label = LABEL[e.kind]; counts[e.label] += e.length; }

  const P = ctx.policy, warnings = [];
  const warn = (code, level, message, extra) => warnings.push({ code, level, message, ...extra });
  for (const w of jn.scattered) {
    const level = w.joins >= P.scatteredStrong ? 'strong' : w.joins >= P.scatteredModerate ? 'moderate' : 'info';
    warn('scattered_word', level, `"${w.word}" is built from ${w.joins + 1} separate typing runs`, { at: w.at, joins: w.joins });
  }
  if (L >= 200 && jn.density > P.densityModerate) warn('high_edit_density', 'moderate', `${jn.density.toFixed(0)} order breaks per 1000 characters`, { density: jn.density });
  if (deletedAfterLastRemoval >= P.deletedWithoutRemovalInfo) {
    warn('deleted_without_removal_key', 'info',
      `${deletedAfterLastRemoval} logged character keys are missing from the text and no deleting key was pressed after them (keys typed in other windows look the same)`, { count: deletedAfterLastRemoval });
  }
  if (unaccounted > 0) warn('unaccounted_paste', 'info',
    `${unaccounted} paste keystroke${unaccounted > 1 ? 's' : ''} in the signed log ${unaccounted > 1 ? 'are' : 'is'} not accounted for by any pasted text here: pasted into another window, or pasted here and claimed as typed`, { count: unaccounted });
  const excess = Math.max(0, deleted - removalKeys);
  if (excess >= P.excessDeletedModerate) warn('bulk_deletion', 'moderate', `${excess} characters were removed beyond one per deleting key (selection by pointer is a host claim)`, { excess });

  const report = {
    tier: tr.tier, device: tr.leaf.subject, root: tr.root,
    textLength: L, bytes: bytes.length, events: n,
    runs: runOut, counts,
    deletions: { deleted, removalKeys, excessDeleted: excess, deletedAfterLastRemoval, gaps },
    pastes: { keys: pasteKeys.length, accounted: pasteKeys.length - unaccounted, unaccounted },
    joins: { count: jn.joins, inWord: jn.inWord, maxInWord: jn.maxWord, density: jn.density, positions: jn.joined.reduce((a, j, i) => (j && a.push(i), a), []) },
    warnings, limits: LIMITS,
    categories: CAT_NAME,
  };

  // 7. consume the challenge last, atomically (single use)
  if (!ctx.historic) {
    const got = await ctx.challenges.consume(sub.cid);
    if (!got) fail('challenge_replayed', 'challenge was already used');
  }
  return { report, devicePub: hex(tr.leaf.pub), chars: kinds.map((k, i) => ({ kind: k, key: keys[i] })) };
}
