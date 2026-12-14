import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createAuth } from '../lib/auth.js';

function setup(opts = {}) {
  const mails = [];
  let t = 1_700_000_000_000;
  const auth = createAuth({
    secret: 'a-test-secret-long-enough',
    baseUrl: 'https://app.example',
    sendMail: async (m) => mails.push(m),
    now: () => t,
    ...opts,
  });
  return { auth, mails, tick: (ms) => { t += ms; } };
}
const linkOf = (m) => m.text.match(/auth\/([A-Za-z0-9_-]+)/)[1];
const codeOf = (m) => m.text.match(/code[^:]*: (\d{6})/)[1];

test('link: peek does not use it up, consume signs in once', async () => {
  const { auth, mails } = setup();
  await auth.requestLogin('Ada@Example.com', { ip: '1.1.1.1' });
  const link = linkOf(mails[0]);
  assert.equal(auth.peekLink(link).email, 'ada@example.com');
  assert.equal(auth.peekLink(link).email, 'ada@example.com');
  const s = auth.consumeLink(link);
  assert.equal(auth.currentUser(s.session).email, 'ada@example.com');
  assert.equal(auth.consumeLink(link), null);
});

test('code works only with the same browser cookie', async () => {
  const { auth, mails } = setup();
  const { attempt } = await auth.requestLogin('ada@example.com', { ip: '1.1.1.1' });
  const code = codeOf(mails[0]);
  assert.equal(auth.verifyCode(code, 'some-other-browser').error, 'invalid');
  assert.ok(auth.verifyCode(code, attempt).session);
});

test('five wrong codes burn the link', async () => {
  const { auth, mails } = setup();
  const { attempt } = await auth.requestLogin('ada@example.com', { ip: '1.1.1.1' });
  const right = codeOf(mails[0]);
  const wrong = right === '000000' ? '111111' : '000000';
  for (let i = 0; i < 5; i++) auth.verifyCode(wrong, attempt, '1.1.1.1');
  assert.equal(auth.verifyCode(right, attempt, '9.9.9.9').error, 'invalid');
  assert.equal(auth.peekLink(linkOf(mails[0])), null);
});

test('throttle: one email per minute per address, then allowed again', async () => {
  const { auth, mails, tick } = setup();
  await auth.requestLogin('ada@example.com', { ip: '1.1.1.1' });
  await auth.requestLogin('ada@example.com', { ip: '1.1.1.1' });
  assert.equal(mails.length, 1);
  tick(61_000);
  await auth.requestLogin('ada@example.com', { ip: '1.1.1.1' });
  assert.equal(mails.length, 2);
});

test('throttle: at most five a hour per address', async () => {
  const { auth, mails, tick } = setup();
  for (let i = 0; i < 8; i++) { await auth.requestLogin('ada@example.com', { ip: '1.1.1.1' }); tick(61_000); }
  assert.equal(mails.length, 5);
});

test('an address that may not sign in gets the same answer and no email', async () => {
  const { auth, mails } = setup({ isAllowed: (e) => e === 'ada@example.com' });
  const a = await auth.requestLogin('eve@example.com', { ip: '1.1.1.1' });
  assert.equal(a.wait, 60);
  assert.equal(mails.length, 0);
});

test('only the newest code works', async () => {
  const { auth, mails, tick } = setup();
  const first = await auth.requestLogin('ada@example.com', { ip: '1.1.1.1' });
  tick(61_000);
  await auth.requestLogin('ada@example.com', { ip: '1.1.1.1', attemptCookie: first.attempt });
  assert.equal(auth.verifyCode(codeOf(mails[0]), first.attempt).error, 'invalid');
  assert.ok(auth.verifyCode(codeOf(mails[1]), first.attempt).session);
});
