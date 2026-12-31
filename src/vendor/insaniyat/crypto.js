// Hashing, signing and byte helpers. Uses only standard APIs (crypto.subtle,
// TextEncoder) so the same file runs in Node, workers and browsers.
// SHA-256 is implemented synchronously in JS because the verifier hashes
// every key event and crypto.subtle is async-only.

const utf8 = new TextEncoder();
export const toUtf8 = (s) => utf8.encode(s);

export function concat(...parts) {
  let n = 0; for (const p of parts) n += p.length;
  const r = new Uint8Array(n); let o = 0;
  for (const p of parts) { r.set(p, o); o += p.length; }
  return r;
}
export function u32(n) { return Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255); }
export function hex(b) { let s = ''; for (const x of b) s += x.toString(16).padStart(2, '0'); return s; }
export function unhex(s) {
  if (s.length % 2) throw new Error('odd hex');
  const r = new Uint8Array(s.length / 2);
  for (let i = 0; i < r.length; i++) r[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return r;
}
export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
export function randomBytes(n) { const r = new Uint8Array(n); crypto.getRandomValues(r); return r; }
export function b64(bytes) {
  let s = ''; for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
export function unb64(s) { const bin = atob(s); const r = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) r[i] = bin.charCodeAt(i); return r; }

// ---- SHA-256 (FIPS 180-4), constants derived from primes
const K = new Uint32Array(64), H0 = new Uint32Array(8);
(function init() {
  const primes = []; for (let n = 2; primes.length < 64; n++) if (primes.every((p) => n % p)) primes.push(n);
  const frac = (x) => x - Math.floor(x);
  primes.forEach((p, i) => { K[i] = Math.floor(frac(Math.cbrt(p)) * 4294967296); if (i < 8) H0[i] = Math.floor(frac(Math.sqrt(p)) * 4294967296); });
})();
const W = new Uint32Array(64);
export function sha256(msg) {
  const l = msg.length, padLen = ((l + 9 + 63) >> 6) << 6;
  const p = new Uint8Array(padLen); p.set(msg); p[l] = 0x80;
  const dv = new DataView(p.buffer);
  dv.setUint32(padLen - 8, Math.floor((l * 8) / 4294967296)); dv.setUint32(padLen - 4, (l * 8) >>> 0);
  let h0 = H0[0], h1 = H0[1], h2 = H0[2], h3 = H0[3], h4 = H0[4], h5 = H0[5], h6 = H0[6], h7 = H0[7];
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + 4 * i);
    for (let i = 16; i < 64; i++) {
      const a = W[i - 15], b = W[i - 2];
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const mj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + mj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32), o = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((x, i) => o.setUint32(4 * i, x));
  return out;
}

// ---- ECDSA P-256 / SHA-256. Signatures are raw r||s (64 bytes).
const ALG = { name: 'ECDSA', namedCurve: 'P-256' };
const SIG = { name: 'ECDSA', hash: 'SHA-256' };

/** A signer is { pub: Uint8Array(65, uncompressed), sign(msg) -> Promise<Uint8Array(64)> }. */
export async function generateSigner() {
  const kp = await crypto.subtle.generateKey(ALG, false, ['sign', 'verify']);
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  return { pub, sign: async (msg) => new Uint8Array(await crypto.subtle.sign(SIG, kp.privateKey, msg)) };
}
export async function verifySig(pub, msg, sig) {
  if (pub.length !== 65 || sig.length !== 64) return false;
  try {
    const key = await crypto.subtle.importKey('raw', pub, ALG, false, ['verify']);
    return await crypto.subtle.verify(SIG, key, sig, msg);
  } catch { return false; }
}
