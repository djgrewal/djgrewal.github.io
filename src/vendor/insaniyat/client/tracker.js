// Host-side provenance tracker. Positions and lengths count UTF-16 code units (the same as
// string.length and the textarea's selection offsets), so an emoji is two entries.
//  Follows what happens to every character in a
// field and produces the "runs" claim that goes to the verifier. It is NOT
// trusted: the verifier checks every claim against the keyboard-signed log.
//
// Entry kinds:  T typed on the keyboard (k = character ordinal in the log)
//               C copied (k = ordinal of the ROOT typed character, via = paste event)
//               M platform-composed (autocorrect, input methods, voice ...)
//               U pasted, origin unknown
//               X taken from an embedded earlier signed submission

export class ProvenanceTracker {
  constructor() { this.chars = []; this.clip = null; this.counters = { move: 0, copy: 0, unknown: 0 }; }
  get length() { return this.chars.length; }
  get text() { let s = ''; for (const c of this.chars) s += c.ch; return s; }

  insertTyped(pos, ch, ev) { this.chars.splice(pos, 0, { ch, kind: 'T', k: ev.ordinal }); }
  insertComposed(pos, text) { this.chars.splice(pos, 0, ...text.split('').map((ch) => ({ ch, kind: 'M' }))); }
  insertUnknown(pos, text, via = null) { this.chars.splice(pos, 0, ...text.split('').map((ch) => ({ ch, kind: 'U', via }))); }
  /** Insert characters taken from embedded source `srcIndex` (mode 0 = copy, 1 = unchanged carry-over). */
  insertFromSource(pos, text, srcIndex, srcStart, mode) {
    this.chars.splice(pos, 0, ...text.split('').map((ch, i) => ({ ch, kind: 'X', src: srcIndex, pos: srcStart + i, mode })));
  }
  deleteRange(a, b) { return this.chars.splice(a, b - a); }

  copy(a, b) { this.clip = { entries: this.chars.slice(a, b).map((c) => ({ ...c })), text: this.chars.slice(a, b).map((c) => c.ch).join(''), cut: false, used: false }; }
  cut(a, b) { const e = this.deleteRange(a, b); this.clip = { entries: e, text: e.map((c) => c.ch).join(''), cut: true, used: false }; }
  setClipboardEntries(entries) { this.clip = { entries, text: entries.map((c) => c.ch).join(''), cut: false, used: false }; }

  /** Paste text. If it equals our clipboard it keeps provenance (move if first paste of a cut, copy otherwise). */
  paste(pos, text, via = null) {
    const clip = this.clip;
    if (clip && clip.text === text) {
      if (clip.cut && !clip.used) { clip.used = true; this.chars.splice(pos, 0, ...clip.entries.map((e) => ({ ...e }))); this.counters.move++; return 'move'; }
      const ins = clip.entries.map((e) => (e.kind === 'T' || e.kind === 'C') ? { ch: e.ch, kind: 'C', k: e.k, via } : { ...e });
      this.chars.splice(pos, 0, ...ins); this.counters.copy++; return 'copy';
    }
    this.insertUnknown(pos, text, via); this.counters.unknown++; return 'unknown';
  }

  /** Drag-and-drop move of [a,b) to start at c (c counted after removal). Keeps IDs. */
  move(a, b, c) { const seg = this.chars.splice(a, b - a); this.chars.splice(c, 0, ...seg); this.counters.move++; }

  /** Compact run-length claim for the verifier. */
  toRuns() {
    const runs = [];
    let cur = null;
    const pairsOf = (list) => { const p = []; for (const k of list) { const l = p[p.length - 1]; if (l && l[0] + l[1] === k) l[1]++; else p.push([k, 1]); } return p; };
    const flush = () => {
      if (!cur) return;
      const len = cur.list.length;
      if (cur.kind === 'T') runs.push(['T', len, pairsOf(cur.list)]);
      else if (cur.kind === 'C') runs.push(['C', len, pairsOf(cur.list), cur.via]);
      else if (cur.kind === 'X') runs.push(['X', len, cur.src, cur.pos0, cur.mode]);
      else if (cur.kind === 'U' && cur.via !== null && cur.via !== undefined) runs.push(['U', len, cur.via]);   // the Ctrl+V that brought it in
      else runs.push([cur.kind, len]);
      cur = null;
    };
    for (const c of this.chars) {
      const k = c.kind;
      const extend = cur && cur.kind === k && (
        k === 'M' || (k === 'U' && c.via === cur.via) ||
        (k === 'T' && c.k === cur.list[cur.list.length - 1] + 1) ||
        (k === 'C' && c.via === cur.via) ||
        (k === 'X' && c.src === cur.src && c.mode === cur.mode && c.pos === cur.pos0 + cur.list.length));
      if (!extend) { flush(); cur = { kind: k, list: [], via: c.via ?? null, src: c.src, mode: c.mode, pos0: c.pos }; }
      cur.list.push(k === 'T' || k === 'C' ? c.k : 0);
    }
    flush();
    return runs;
  }
}
