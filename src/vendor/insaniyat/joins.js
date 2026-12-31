// Joins: places where the final order breaks typing order.
// Each final character has a numeric key = namespace * 2^32 + n. Characters are
// ranked by key among those that survive; a neighbouring pair is "continuous"
// only if both are in the same namespace and the second is the next surviving
// key. Copies carry the key of their ROOT (so copying single letters one at a
// time cannot hide a splice).

const NS = 4294967296;
export const keyOf = (ns, n) => ns * NS + n;
const nsOf = (key) => Math.floor(key / NS);

export function pairJoins(keys) {
  const n = keys.length;
  if (n < 2) return [];
  const uniq = Array.from(new Set(keys)).sort((a, b) => a - b);
  const rank = new Map(); uniq.forEach((k, i) => rank.set(k, i));
  const out = new Array(n - 1);
  for (let i = 0; i < n - 1; i++) {
    out[i] = !(nsOf(keys[i]) === nsOf(keys[i + 1]) && rank.get(keys[i + 1]) === rank.get(keys[i]) + 1);
  }
  return out;
}

const WORD = /[A-Za-z0-9'\u2019-]+/g;
export function analyseJoins(text, keys) {
  const joined = pairJoins(keys);
  let joins = 0; for (const j of joined) if (j) joins++;
  let inWord = 0, maxWord = 0; const wordCounts = [];
  WORD.lastIndex = 0;
  let m;
  while ((m = WORD.exec(text))) {
    let c = 0;
    for (let i = m.index; i < m.index + m[0].length - 1; i++) if (joined[i]) c++;
    inWord += c; if (c > maxWord) maxWord = c;
    if (c >= 3) wordCounts.push({ at: m.index, word: m[0], joins: c });
  }
  return { joined, joins, inWord, maxWord, scattered: wordCounts, density: text.length ? (1000 * joins) / text.length : 0 };
}
