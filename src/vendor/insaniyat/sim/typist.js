// A scripted "user + host": drives the virtual keyboard and the provenance
// tracker together the way real typing, editing, copying and pasting would.

import { ProvenanceTracker } from '../client/tracker.js';
import { buildSubmissionObject, encodeSubmission } from '../client/submission.js';
import { keyForChar, USAGE, MOD } from '../layout.js';

const LETTER = (c) => 0x04 + c.charCodeAt(0) - 97;

export class Typist {
  constructor(keyboard, tracker = new ProvenanceTracker()) {
    this.kb = keyboard; this.tr = tracker; this.cursor = 0; this.sel = null; this.sources = [];
  }
  get text() { return this.tr.text; }
  press(usage, mods = 0) { return this.kb.press(usage, mods); }

  _replaceSelection() {
    if (this.sel && this.sel[1] > this.sel[0]) { this.tr.deleteRange(this.sel[0], this.sel[1]); this.cursor = this.sel[0]; }
    this.sel = null;
  }
  type(str) {
    for (const ch of str) {
      const key = keyForChar(ch);
      if (!key) { this._replaceSelection(); this.tr.insertComposed(this.cursor, ch); this.cursor += ch.length; continue; }
      if (key.mods & MOD.SHIFT) this.press(USAGE.LSHIFT);
      const ev = this.press(key.usage, key.mods);
      this._replaceSelection();
      this.tr.insertTyped(this.cursor, ch, ev); this.cursor += 1;
    }
    return this;
  }
  backspace(n = 1) {
    for (let i = 0; i < n; i++) {
      this.press(USAGE.BACKSPACE);
      if (this.sel && this.sel[1] > this.sel[0]) this._replaceSelection();
      else if (this.cursor > 0) { this.tr.deleteRange(this.cursor - 1, this.cursor); this.cursor -= 1; }
    }
    return this;
  }
  del(n = 1) {
    for (let i = 0; i < n; i++) {
      this.press(USAGE.DELETE);
      if (this.sel && this.sel[1] > this.sel[0]) this._replaceSelection();
      else if (this.cursor < this.tr.length) this.tr.deleteRange(this.cursor, this.cursor + 1);
    }
    return this;
  }
  left(n = 1) { for (let i = 0; i < n; i++) { this.press(USAGE.LEFT); this.cursor = Math.max(0, this.cursor - 1); } this.sel = null; return this; }
  right(n = 1) { for (let i = 0; i < n; i++) { this.press(USAGE.RIGHT); this.cursor = Math.min(this.tr.length, this.cursor + 1); } this.sel = null; return this; }
  home() { this.press(USAGE.HOME); this.cursor = 0; this.sel = null; return this; }
  end() { this.press(USAGE.END); this.cursor = this.tr.length; this.sel = null; return this; }
  /** Pointer actions: no key event is produced (the mouse gap). */
  click(pos) { this.cursor = pos; this.sel = null; return this; }
  select(a, b) { this.sel = [a, b]; this.cursor = b; return this; }
  shortcut(letter) { this.press(USAGE.LCTRL); return this.press(LETTER(letter), MOD.CTRL); }
  copy() { this.shortcut('c'); this.tr.copy(this.sel[0], this.sel[1]); return this; }
  cut() { this.shortcut('x'); this.tr.cut(this.sel[0], this.sel[1]); this.cursor = this.sel[0]; this.sel = null; return this; }
  /** Paste the internal clipboard, or `externalText` (text from outside, origin unknown). */
  paste(externalText) {
    const ev = this.shortcut('v');
    const text = externalText ?? this.tr.clip.text;
    this._replaceSelection();
    this.tr.paste(this.cursor, text, ev.seq); this.cursor += text.length;
    return this;
  }
  /** Drag-and-drop move of [a,b) to start at c (counted after removal). */
  drag(a, b, c) { this.tr.move(a, b, c); this.cursor = c + (b - a); this.sel = null; return this; }

  async finish({ cid, revealAll } = {}) {
    const final = await this.kb.finish();
    return buildSubmissionObject({ keyboard: this.kb, final, tracker: this.tr, cid: cid || this.kb.challenge.id, sources: this.sources, revealAll });
  }
  async finishBytes(opts) { return encodeSubmission(await this.finish(opts)); }
}
