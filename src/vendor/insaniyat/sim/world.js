// A self-contained test world: a root authority, a trust store, a challenge
// store, and a factory that makes virtual keyboards with certificates.
// Everything here is TEST TIER.

import { generateSigner } from '../crypto.js';
import { issueCert, TrustStore } from '../cert.js';
import { MemoryChallengeStore } from '../challenge.js';
import { VirtualKeyboard } from './keyboard.js';

export async function createWorld({ now = () => Date.now(), tier = 'test', rootName = 'insaniyat-test-root' } = {}) {
  const rootSigner = await generateSigner();
  const root = { name: rootName, pub: rootSigner.pub, tier };
  const trust = new TrustStore({ roots: [root] });
  const challenges = new MemoryChallengeStore({ now });
  const DAY = 86400000;
  async function newKeyboard({ subject = 'test-keyboard', signer, notBefore = now() - DAY, notAfter = now() + 365 * DAY } = {}) {
    signer = signer || (await generateSigner());
    const cert = await issueCert({ subject, issuer: root.name, kind: 'keyboard', pub: signer.pub, notBefore, notAfter }, rootSigner);
    return new VirtualKeyboard({ signer, chain: [cert] });
  }
  const verifyOpts = (extra = {}) => ({ trust, challenges, acceptTest: true, now: now(), ...extra });
  return { root, rootSigner, trust, challenges, newKeyboard, verifyOpts, now };
}
