// Minimal deterministic CBOR (RFC 8949 section 4.2 core deterministic encoding).
// Supports: unsigned/negative integers (safe range), byte strings (Uint8Array),
// text strings, arrays, maps with text keys, booleans, null. No floats, no tags,
// no indefinite lengths. The decoder REJECTS anything that is not the canonical
// encoding, so one value has exactly one valid byte string (no malleability).

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });

function head(major, n, out) {
  if (n < 24) out.push(Uint8Array.of((major << 5) | n));
  else if (n < 0x100) out.push(Uint8Array.of((major << 5) | 24, n));
  else if (n < 0x10000) out.push(Uint8Array.of((major << 5) | 25, n >> 8, n & 255));
  else if (n < 0x100000000) out.push(Uint8Array.of((major << 5) | 26, n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255));
  else {
    const hi = Math.floor(n / 0x100000000), lo = n >>> 0;
    out.push(Uint8Array.of((major << 5) | 27, hi >>> 24, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255,
      lo >>> 24, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255));
  }
}

function cmpBytes(a, b) {
  if (a.length !== b.length) return a.length - b.length; // length-first (RFC 8949 4.2.1)
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return 0;
}

function put(v, out, depth) {
  if (depth > 32) throw new Error('cbor: too deep');
  if (v === null) out.push(Uint8Array.of(0xf6));
  else if (v === true) out.push(Uint8Array.of(0xf5));
  else if (v === false) out.push(Uint8Array.of(0xf4));
  else if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error('cbor: only safe integers');
    if (v >= 0) head(0, v, out); else head(1, -1 - v, out);
  } else if (typeof v === 'string') {
    const b = enc.encode(v); head(3, b.length, out); out.push(b);
  } else if (v instanceof Uint8Array) {
    head(2, v.length, out); out.push(v);
  } else if (Array.isArray(v)) {
    head(4, v.length, out); for (const x of v) put(x, out, depth + 1);
  } else if (typeof v === 'object') {
    const entries = [];
    for (const k of Object.keys(v)) {
      if (v[k] === undefined) continue;
      const kb = []; put(k, kb, depth + 1);
      const vb = []; put(v[k], vb, depth + 1);
      entries.push([concat(kb), concat(vb)]);
    }
    entries.sort((a, b) => cmpBytes(a[0], b[0]));
    head(5, entries.length, out);
    for (const [k, val] of entries) { out.push(k); out.push(val); }
  } else throw new Error('cbor: unsupported type ' + typeof v);
}

function concat(chunks) {
  let n = 0; for (const c of chunks) n += c.length;
  const r = new Uint8Array(n); let o = 0;
  for (const c of chunks) { r.set(c, o); o += c.length; }
  return r;
}

export function encode(v) { const out = []; put(v, out, 0); return concat(out); }

export class CborError extends Error {}

export function decode(buf) {
  let p = 0;
  const bad = (m) => { throw new CborError('cbor: ' + m); };
  function arg(ai) {
    if (ai < 24) return ai;
    let v, min;
    if (ai === 24) { if (p + 1 > buf.length) bad('eof'); v = buf[p++]; min = 24; }
    else if (ai === 25) { if (p + 2 > buf.length) bad('eof'); v = (buf[p] << 8) | buf[p + 1]; p += 2; min = 0x100; }
    else if (ai === 26) { if (p + 4 > buf.length) bad('eof'); v = ((buf[p] << 24) >>> 0) + ((buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3]); p += 4; min = 0x10000; }
    else if (ai === 27) {
      if (p + 8 > buf.length) bad('eof');
      const hi = ((buf[p] << 24) >>> 0) + ((buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3]);
      const lo = ((buf[p + 4] << 24) >>> 0) + ((buf[p + 5] << 16) | (buf[p + 6] << 8) | buf[p + 7]);
      p += 8; if (hi > 0x1fffff) bad('integer too large'); v = hi * 0x100000000 + lo; min = 0x100000000;
    } else bad('indefinite or reserved length');
    if (v < min) bad('non-minimal integer');
    return v;
  }
  function item(depth) {
    if (depth > 32) bad('too deep');
    if (p >= buf.length) bad('eof');
    const ib = buf[p++], major = ib >> 5, ai = ib & 31;
    if (major === 7) {
      if (ai === 20) return false; if (ai === 21) return true; if (ai === 22) return null;
      bad('unsupported simple value');
    }
    if (major === 6) bad('tags unsupported');
    const n = arg(ai);
    if (major === 0) return n;
    if (major === 1) return -1 - n;
    if (major === 2 || major === 3) {
      if (p + n > buf.length) bad('eof');
      const s = buf.subarray(p, p + n); p += n;
      if (major === 2) return s.slice();
      try { return dec.decode(s); } catch { bad('invalid utf-8'); }
    }
    if (major === 4) {
      if (n > buf.length - p) bad('array too long');
      const a = new Array(n); for (let i = 0; i < n; i++) a[i] = item(depth + 1); return a;
    }
    if (major === 5) {
      if (n > buf.length - p) bad('map too long');
      const o = Object.create(null); let prev = null;
      for (let i = 0; i < n; i++) {
        const ks = p;
        if (p >= buf.length || (buf[p] >> 5) !== 3) bad('map keys must be text');
        const k = item(depth + 1);
        const kb = buf.subarray(ks, p);
        if (prev && cmpBytes(prev, kb) >= 0) bad('map keys not sorted/unique');
        prev = kb;
        o[k] = item(depth + 1);
      }
      return o;
    }
    bad('bad major type');
  }
  const v = item(0);
  if (p !== buf.length) bad('trailing bytes');
  return v;
}
