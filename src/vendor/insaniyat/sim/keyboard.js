// A virtual attested keyboard: the DEVICE side of the protocol.
// It holds a signing key (software here; a secure element on real hardware),
// signs a hash-chained log of key events, never sees text, and never records
// timing. Test tier: nothing here is hardware-protected unless the signer is.

import { randomBytes } from '../crypto.js';
import { challengeHash } from '../challenge.js';
import { catOf, charOf, CAT } from '../layout.js';
import { sessionStart, startMessage, chainSeed, eventCommit, chainStep, finalMessage, ZERO_SALT } from '../protocol.js';

export class VirtualKeyboard {
  /** signer: { pub, sign(msg) }.  chain: array of certificate bytes, leaf first. */
  constructor({ signer, chain }) { this.signer = signer; this.chain = chain; this.active = false; this.sessionNo = 0; }

  /**
   * Begin a session for a challenge. One live session per keyboard: starting a
   * new one ends any session still running (that one can no longer be finished).
   * Never starts for secure (password) fields.
   */
  async start(challenge, { secureField = false } = {}) {
    if (secureField) throw new Error('keyboard refuses to record in a secure field');
    if (this.active) this.abort('superseded');
    const sid = randomBytes(16);
    this.startBytes = sessionStart({ chal: challengeHash(challenge), sid });
    this.sid = sid;
    this.startSig = await this.signer.sign(startMessage(this.startBytes));
    this.head = chainSeed(this.startBytes);
    this.log = [];            // { cat, commit, salt, usage, mods }
    this.charCount = 0;
    this.challenge = challenge;
    this.active = true; this.finished = false; this.sessionNo++;
    return this;
  }

  /** One key press. Returns the event record (the host keeps salts and keys; the log commits to them). */
  press(usage, mods = 0) {
    if (!this.active) throw new Error('keyboard session not active');
    const seq = this.log.length, cat = catOf(usage, mods);
    const salt = cat === CAT.CHAR ? randomBytes(16) : ZERO_SALT;   // only characters can be hidden
    const commit = eventCommit(this.sid, seq, salt, usage, mods);
    this.head = chainStep(this.head, seq, cat, commit);
    const ev = { seq, cat, commit, salt, usage, mods, ordinal: cat === CAT.CHAR ? this.charCount++ : -1, ch: charOf(usage, mods) };
    this.log.push(ev);
    return ev;
  }

  /** End the session on focus loss etc. A session that was aborted can never be finished. */
  abort(reason = 'aborted') { this.active = false; this.abortReason = reason; }

  /** Sign the final count and hash-chain head. */
  async finish() {
    if (!this.active) throw new Error('keyboard session not active (' + (this.abortReason || 'finished') + ')');
    const n = this.log.length;
    const sig = await this.signer.sign(finalMessage(this.head, n, this.sid));
    this.active = false; this.finished = true;
    return { n, sig };
  }
}
