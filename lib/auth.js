// Passwordless login. One email carries a link AND a 6-digit code.
//  * Enumeration safe: the answer is the same whether or not the address may sign in.
//  * Throttled per email (one send per minute, a few per hour) and per IP.
//  * The link only SHOWS "Continue as ..." on GET and signs in on POST, so mail scanners that open links do not burn it.
//  * The code works only in the browser that asked for it (attempt cookie), and 5 wrong codes burn the link.
//  * Fresh session on every login.
// State lives in memory here. To run more than one instance, keep the three Maps in a database.
import { createHash, createHmac, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';

export const LINK_MINUTES = 15;
export const RESEND_SECONDS = 60;
export const SESSION_DAYS = 30;
const CODE_MAX_FAILURES = 5;
const LIMITS = { emailPerHour: 5, ipPerHour: 20, codeFailPerHour: 10 };

const sha = (s) => createHash('sha256').update(s).digest('hex');
const token = () => randomBytes(32).toString('base64url');
export const normalizeEmail = (e) => String(e || '').normalize('NFC').trim().toLowerCase();
export const isEmail = (e) => e.length <= 254 && /^[^\s@]{1,64}@[^\s@]{1,253}\.[^\s@]{2,}$/.test(e);
const safeEq = (a, b) => {
  const A = Buffer.from(a), B = Buffer.from(b);
  return A.length === B.length && timingSafeEqual(A, B);
};

export function createAuth({ secret, baseUrl, sendMail, appName = 'My app', isAllowed = () => true, now = () => Date.now() }) {
  if (!secret || secret.length < 16) throw new Error('SESSION_SECRET must be set (at least 16 characters)');
  const links = new Map();      // tokenHash -> { email, codeHash, attemptHash, expires, used, failures }
  const sessions = new Map();   // tokenHash -> { email, expires }
  const counters = new Map();   // key -> { start, hits }
  const lastSent = new Map();   // email -> time of the last email

  const codeHash = (tokenHash, code) => createHmac('sha256', secret).update(`${tokenHash}:${code}`).digest('hex');

  function hit(key, max, windowMs = 3_600_000) {
    const t = now();
    const c = counters.get(key);
    if (!c || t - c.start >= windowMs) { counters.set(key, { start: t, hits: 1 }); return true; }
    c.hits++;
    return c.hits <= max;
  }
  const blocked = (key, max) => (counters.get(key)?.hits ?? 0) >= max;

  /** Always resolves the same way. Returns the cookie value that binds the code to this browser. */
  async function requestLogin(rawEmail, { ip = '', attemptCookie } = {}) {
    const email = normalizeEmail(rawEmail);
    const attempt = attemptCookie || token();
    if (!isEmail(email) || !hit(`ip:${ip}`, LIMITS.ipPerHour)) return { attempt, wait: RESEND_SECONDS };
    const last = lastSent.get(email) ?? 0;
    // Per-email throttle: one email a minute and five an hour. Quietly send nothing more: the UI shows the countdown.
    if (now() - last < RESEND_SECONDS * 1000 || !hit(`email:${email}`, LIMITS.emailPerHour)) return { attempt, wait: RESEND_SECONDS };
    lastSent.set(email, now());
    if (!isAllowed(email)) return { attempt, wait: RESEND_SECONDS };     // same answer as a real send

    const raw = token();
    const tokenHash = sha(raw);
    const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
    // Only the newest code works: older links of this person keep their link but lose their code.
    for (const l of links.values()) if (l.email === email && !l.used) l.codeHash = null;
    links.set(tokenHash, { email, codeHash: codeHash(tokenHash, code), attemptHash: sha(attempt), expires: now() + LINK_MINUTES * 60_000, used: false, failures: 0 });
    await sendMail({
      to: email,
      subject: `Your sign-in link for ${appName}`,
      text: `Open this link to sign in:\n${baseUrl}/auth/${raw}\n\nOr type this code in the browser where you asked for it: ${code}\n\nThe link and code work for ${LINK_MINUTES} minutes. If you did not ask for this, ignore this email.`,
    });
    return { attempt, wait: RESEND_SECONDS };
  }

  /** GET /auth/<token>: who would be signed in? Does not use the link up. */
  function peekLink(raw) {
    const l = links.get(sha(String(raw || '')));
    return l && !l.used && l.expires > now() ? { email: l.email } : null;
  }

  /** POST /auth/<token>: uses the link up and starts a session. */
  function consumeLink(raw) {
    const h = sha(String(raw || ''));
    const l = links.get(h);
    if (!l || l.used || l.expires <= now()) return null;
    l.used = true;
    return startSession(l.email);
  }

  /** The 6-digit code, checked against the link that THIS browser asked for. */
  function verifyCode(code, attemptCookie, ip = '') {
    const failKey = `codefail:${ip}:${sha(attemptCookie || '').slice(0, 24)}`;
    if (blocked(failKey, LIMITS.codeFailPerHour)) return { error: 'rate_limited' };
    const clean = String(code || '').replace(/\D/g, '');
    if (!attemptCookie || clean.length !== 6) { hit(failKey, LIMITS.codeFailPerHour); return { error: 'invalid' }; }
    const aHash = sha(attemptCookie);
    let found = null;
    for (const [h, l] of links) if (l.attemptHash === aHash && !l.used && l.expires > now() && (!found || l.expires > found[1].expires)) found = [h, l];
    if (!found || !found[1].codeHash) { hit(failKey, LIMITS.codeFailPerHour); return { error: 'invalid' }; }
    const [h, l] = found;
    if (!safeEq(l.codeHash, codeHash(h, clean))) {
      l.failures++;
      if (l.failures >= CODE_MAX_FAILURES) l.used = true;               // five wrong codes burn the link
      hit(failKey, LIMITS.codeFailPerHour);
      return { error: 'invalid' };
    }
    l.used = true;
    return startSession(l.email);
  }

  function startSession(email) {
    const raw = token();
    sessions.set(sha(raw), { email, expires: now() + SESSION_DAYS * 86_400_000 });
    return { session: raw, email };
  }
  const currentUser = (raw) => {
    const h = sha(String(raw || ''));
    const s = sessions.get(h);
    if (!s || s.expires <= now()) { sessions.delete(h); return null; }
    s.expires = now() + SESSION_DAYS * 86_400_000;                      // rolling: active people stay signed in
    return { email: s.email };
  };
  const endSession = (raw) => sessions.delete(sha(String(raw || '')));

  // Forget what is expired, so memory does not grow.
  const sweep = setInterval(() => {
    const t = now();
    for (const [h, l] of links) if (l.expires + 3_600_000 < t) links.delete(h);
    for (const [h, s] of sessions) if (s.expires < t) sessions.delete(h);
    for (const [k, c] of counters) if (c.start + 3_600_000 < t) counters.delete(k);
    for (const [e, at] of lastSent) if (at + RESEND_SECONDS * 1000 < t) lastSent.delete(e);
  }, 600_000);
  sweep.unref();

  return { requestLogin, peekLink, consumeLink, verifyCode, currentUser, endSession };
}
