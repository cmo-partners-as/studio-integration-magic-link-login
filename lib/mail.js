// Sends the sign-in email through CMO Studio Mail (POST {CMO_MAIL_URL}/emails with a Bearer key).
// With no key it prints to the log, which is what you want in development.
export async function sendMail({ to, subject, text }) {
  const url = process.env.CMO_MAIL_URL;
  const key = process.env.CMO_MAIL_API_KEY;
  if (!url || !key) {
    console.log(`\n--- email to ${to} (CMO_MAIL_URL or CMO_MAIL_API_KEY is not set, so it is only printed) ---\n${subject}\n\n${text}\n---\n`);
    return;
  }
  const from = process.env.MAIL_FROM;
  if (!from) throw new Error('MAIL_FROM is not set');
  const base = url.replace(/\/+$/, '');
  const endpoint = base.endsWith('/emails') ? base : `${base}/emails`;
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from, to: [to], subject, text }),
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) throw new Error(`mail service answered ${res.status}`);
}
