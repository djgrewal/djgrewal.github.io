// Browser binder: follows real input events on a <textarea>/<input> and keeps
// the provenance tracker in step. It is NOT the trust anchor: the verifier
// checks every claim against the keyboard-signed log.
//
// A `transport` delivers key events from the keyboard: transport.subscribe(cb)
// calls cb(event) for each signed key press ({ seq, cat, ch, usage, mods, ordinal }).
// Hardware transports (WebHID, extension + companion app) will implement the
// same interface; DomKeyTransport below is the test-tier software stand-in.

import { ProvenanceTracker } from './tracker.js';
import { CAT, MOD, usageFromCode } from '../layout.js';

/** TEST TIER: signs the page's own keydown events with a software key. Not hardware-protected. */
export class DomKeyTransport {
  constructor(el, keyboard) {
    this.el = el; this.kb = keyboard; this.cbs = [];
    this.onKey = (e) => {
      if (e.isComposing || e.repeat || !this.kb.active) return;       // OS key repeat and input methods are not key presses
      const mods = (e.shiftKey ? MOD.SHIFT : 0) | (e.ctrlKey ? MOD.CTRL : 0) | (e.altKey ? MOD.ALT : 0) | (e.metaKey ? MOD.META : 0) |
        (e.getModifierState && e.getModifierState('CapsLock') ? MOD.CAPS : 0);
      const ev = this.kb.press(usageFromCode(e.code), mods);
      for (const cb of this.cbs) cb(ev);
    };
    el.addEventListener('keydown', this.onKey);
  }
  subscribe(cb) { this.cbs.push(cb); }
  detach() { this.el.removeEventListener('keydown', this.onKey); }
}

export class FieldBinder {
  constructor(el, { transport, abortOnWindowBlur = false, onChange = () => {} }) {
    if (el.type === 'password') throw new Error('refusing to bind to a password field');
    this.el = el; this.transport = transport; this.onChange = onChange;
    this.tr = new ProvenanceTracker();
    this.queue = [];            // recent signed CHAR events not yet matched to inserted text
    this.lastShortcut = null;   // most recent Ctrl/Cmd shortcut event
    this.resyncs = 0; this.ended = null;
    this.tr.insertUnknown(0, el.value);       // anything already in the field has no signed origin
    transport.subscribe((ev) => {
      if (ev.cat === CAT.CHAR) { this.queue.push(ev); if (this.queue.length > 32) this.queue.shift(); }
      else if (ev.cat === CAT.SHORTCUT) this.lastShortcut = ev;
    });
    this.h = {
      beforeinput: (e) => this.beforeInput(e),
      input: () => this.afterInput(),
      copy: () => { this.tr.copy(this.el.selectionStart, this.el.selectionEnd); },
    };
    for (const [k, f] of Object.entries(this.h)) el.addEventListener(k, f);
    if (abortOnWindowBlur) {
      this.onBlur = () => this.end('window lost focus');
      window.addEventListener('blur', this.onBlur);
    }
  }
  end(reason) { if (!this.ended) { this.ended = reason; this.transport.kb && this.transport.kb.abort(reason); this.onChange(this); } }
  detach() { for (const [k, f] of Object.entries(this.h)) this.el.removeEventListener(k, f); if (this.onBlur) window.removeEventListener('blur', this.onBlur); this.transport.detach && this.transport.detach(); }

  takeEvent(ch) {   // next unmatched signed key press that produces `ch`
    for (let i = 0; i < this.queue.length; i++) if (this.queue[i].ch === ch) return this.queue.splice(i, 1)[0];
    return null;
  }
  beforeInput(e) {
    const ss = this.el.selectionStart, se = this.el.selectionEnd, t = e.inputType;
    const clearSel = () => { if (se > ss) { this.tr.deleteRange(ss, se); } };
    if (t === 'insertText' || t === 'insertLineBreak' || t === 'insertParagraph') {
      const data = t === 'insertText' ? e.data : '\n';
      if (typeof data === 'string' && data.length === 1) {
        const ev = this.takeEvent(data);
        clearSel();
        if (ev) this.tr.insertTyped(ss, data, ev); else this.tr.insertComposed(ss, data);   // key repeat, autocorrect, dead keys...
        this.synced = true;
      }
    } else if (t === 'deleteContentBackward' || t === 'deleteContentForward') {
      if (se > ss) this.tr.deleteRange(ss, se);
      else if (t === 'deleteContentBackward' && ss > 0) this.tr.deleteRange(ss - 1, ss);
      else if (t === 'deleteContentForward' && ss < this.tr.length) this.tr.deleteRange(ss, ss + 1);
      this.synced = true;
    } else if (t === 'deleteByCut') {
      this.tr.cut(ss, se); this.synced = true;
    } else if (t === 'insertFromPaste') {
      const text = e.data ?? (e.dataTransfer && e.dataTransfer.getData('text/plain')) ?? '';
      if (text) {
        clearSel();
        const via = this.lastShortcut && this.lastShortcut.usage === 0x19 ? this.lastShortcut.seq : null;
        this.tr.paste(ss, text, via);
        this.synced = true;
      }
    }
    // everything else (drops, undo/redo, composition, word deletes ...) is reconciled after the fact
  }
  afterInput() {
    const v = this.el.value;
    if (this.tr.text !== v) this.resync(v);
    this.synced = false;
    this.onChange(this);
  }
  /** The field changed in a way we did not model: keep exact deletions, label anything new as platform-composed. */
  resync(v) {
    this.resyncs++;
    const old = this.tr.text;
    let p = 0; const m = Math.min(old.length, v.length);
    while (p < m && old[p] === v[p]) p++;
    let s = 0; while (s < m - p && old[old.length - 1 - s] === v[v.length - 1 - s]) s++;
    this.tr.deleteRange(p, old.length - s);
    if (v.length - s > p) this.tr.insertComposed(p, v.slice(p, v.length - s));
  }
}

export function attachField(el, opts) { return new FieldBinder(el, opts); }
