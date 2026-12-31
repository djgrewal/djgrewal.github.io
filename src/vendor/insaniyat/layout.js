// USB HID keyboard usages (page 0x07) -> category and character, US-QWERTY only
// (version 1 supports one layout; anything else is "platform-composed").

export const CAT = { CHAR: 0, BACKSPACE: 1, DELETE: 2, NAV: 3, SHORTCUT: 4, MODIFIER: 5, OTHER: 6 };
export const CAT_NAME = ['char', 'backspace', 'delete', 'nav', 'shortcut', 'modifier', 'other'];
export const MOD = { SHIFT: 1, CTRL: 2, ALT: 4, META: 8, CAPS: 16 };
export const USAGE = {
  ENTER: 0x28, ESC: 0x29, BACKSPACE: 0x2a, TAB: 0x2b, SPACE: 0x2c, CAPSLOCK: 0x39,
  HOME: 0x4a, PAGEUP: 0x4b, DELETE: 0x4c, END: 0x4d, PAGEDOWN: 0x4e,
  RIGHT: 0x4f, LEFT: 0x50, DOWN: 0x51, UP: 0x52,
  LCTRL: 0xe0, LSHIFT: 0xe1, LALT: 0xe2, LMETA: 0xe3, RCTRL: 0xe4, RSHIFT: 0xe5, RALT: 0xe6, RMETA: 0xe7,
};

const PLAIN = {}, SHIFTED = {};
for (let i = 0; i < 26; i++) { PLAIN[0x04 + i] = String.fromCharCode(97 + i); SHIFTED[0x04 + i] = String.fromCharCode(65 + i); }
'1234567890'.split('').forEach((c, i) => { PLAIN[0x1e + i] = c; });
')!@#$%^&*('.split('').forEach((c, i) => { SHIFTED[0x27 + (i === 0 ? 0 : i)] = c; });
// digits row: usage 0x1e..0x27 = 1..9,0 ; shifted = ! @ # $ % ^ & * ( )
['!', '@', '#', '$', '%', '^', '&', '*', '(', ')'].forEach((c, i) => { SHIFTED[0x1e + i] = c; });
const SYM = [[0x2d, '-', '_'], [0x2e, '=', '+'], [0x2f, '[', '{'], [0x30, ']', '}'], [0x31, '\\', '|'],
  [0x33, ';', ':'], [0x34, "'", '"'], [0x35, '`', '~'], [0x36, ',', '<'], [0x37, '.', '>'], [0x38, '/', '?']];
for (const [u, a, b] of SYM) { PLAIN[u] = a; SHIFTED[u] = b; }
PLAIN[USAGE.SPACE] = SHIFTED[USAGE.SPACE] = ' ';
PLAIN[USAGE.ENTER] = SHIFTED[USAGE.ENTER] = '\n';
PLAIN[USAGE.TAB] = SHIFTED[USAGE.TAB] = '\t';

const isLetter = (u) => u >= 0x04 && u <= 0x1d;
const isModifierUsage = (u) => (u >= 0xe0 && u <= 0xe7) || u === USAGE.CAPSLOCK;
const isNavUsage = (u) => u >= 0x4a && u <= 0x52 && u !== USAGE.DELETE;

export function catOf(usage, mods) {
  if (isModifierUsage(usage)) return CAT.MODIFIER;
  if (usage === USAGE.BACKSPACE) return CAT.BACKSPACE;
  if (usage === USAGE.DELETE) return CAT.DELETE;
  if (isNavUsage(usage)) return CAT.NAV;
  if (PLAIN[usage] !== undefined) return (mods & (MOD.CTRL | MOD.ALT | MOD.META)) ? CAT.SHORTCUT : CAT.CHAR;
  return CAT.OTHER;
}

/** Character produced by a CHAR-category key, or null. */
export function charOf(usage, mods) {
  if (catOf(usage, mods) !== CAT.CHAR) return null;
  const shift = !!(mods & MOD.SHIFT);
  if (isLetter(usage)) return ((shift ? 1 : 0) ^ (mods & MOD.CAPS ? 1 : 0)) ? SHIFTED[usage] : PLAIN[usage];
  return shift ? SHIFTED[usage] : PLAIN[usage];
}

const INVERSE = new Map();
for (const u of Object.keys(PLAIN)) { const n = +u; if (!INVERSE.has(PLAIN[n])) INVERSE.set(PLAIN[n], { usage: n, mods: 0 }); }
for (const u of Object.keys(SHIFTED)) { const n = +u; if (!INVERSE.has(SHIFTED[n])) INVERSE.set(SHIFTED[n], { usage: n, mods: MOD.SHIFT }); }
/** The key (and modifiers) that types `ch` on the supported layout, or null if none. */
export function keyForChar(ch) { return INVERSE.get(ch) || null; }

export function encodeKey(usage, mods) { return Uint8Array.of((usage >> 8) & 255, usage & 255, mods & 255); }
export function decodeKey(b) { return { usage: (b[0] << 8) | b[1], mods: b[2] }; }

/** Map a DOM KeyboardEvent.code to a HID usage (browser software keyboard, test tier). */
export function usageFromCode(code) {
  if (/^Key[A-Z]$/.test(code)) return 0x04 + code.charCodeAt(3) - 65;
  if (/^Digit[0-9]$/.test(code)) { const d = +code[5]; return d === 0 ? 0x27 : 0x1e + d - 1; }
  const m = { Enter: 0x28, NumpadEnter: 0x28, Escape: 0x29, Backspace: 0x2a, Tab: 0x2b, Space: 0x2c, Minus: 0x2d, Equal: 0x2e,
    BracketLeft: 0x2f, BracketRight: 0x30, Backslash: 0x31, Semicolon: 0x33, Quote: 0x34, Backquote: 0x35, Comma: 0x36,
    Period: 0x37, Slash: 0x38, CapsLock: 0x39, Home: 0x4a, PageUp: 0x4b, Delete: 0x4c, End: 0x4d, PageDown: 0x4e,
    ArrowRight: 0x4f, ArrowLeft: 0x50, ArrowDown: 0x51, ArrowUp: 0x52,
    ControlLeft: 0xe0, ShiftLeft: 0xe1, AltLeft: 0xe2, MetaLeft: 0xe3, ControlRight: 0xe4, ShiftRight: 0xe5, AltRight: 0xe6, MetaRight: 0xe7 };
  return m[code] ?? 0x65; // 0x65 = "application" (other)
}
