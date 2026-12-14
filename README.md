# Email magic-link and code login

Passwordless sign-in. The person types an email address and gets one email with a link and a 6-digit code. The link or the code signs them in.
It is throttled per address and per IP, and the page shows a 60 second countdown before "Send again". Plain Node.js 22, no dependencies.

Built by CMO Partners. **Used in:** [CMO Studio](https://studio.cmopartners.co/).

## When to use it

- You want people to sign in without a password and without a third-party login button.
- You want protection against abuse: someone must not be able to flood an inbox, guess a code or find out which addresses have accounts.

## How it behaves

- **Same answer for everyone.** The page says "check your inbox" whether or not the address may sign in, so nobody can test which addresses exist.
- **One email a minute, five an hour** per address, and 20 requests an hour per IP. More is quietly not sent. The page counts down from 60 seconds, so a click never silently does nothing.
- **The link does not sign in on GET.** It shows "Continue as ..." and signs in on the button (POST). Email scanners that open links therefore do not use them up.
- **The code works only in the browser that asked for it** (an HttpOnly cookie ties them together). Five wrong codes burn the link. Only the newest code of a person works.
- **Links and codes last 15 minutes.** Sessions last 30 days and renew while the person keeps coming back. A new login always starts a new session.

## What is in it

| File | What it does |
|---|---|
| `lib/auth.js` | All the rules above, as one function `createAuth(...)`. Testable without a server. |
| `lib/mail.js` | Sends the email through CMO Studio Mail, or prints it in the log when there is no key. |
| `server.js` | Routes and cookies. |
| `public/index.html` | The sign-in page with the resend countdown. |
| `test/auth.test.js` | Tests for links, codes, throttling and the same-answer rule. |

## Setup

1. Copy `.env.example` to `.env`. Set `SESSION_SECRET` to a long random string (`openssl rand -base64 32`).
2. For real email: switch on Studio Mail for the project (your agent calls `create_mail_api_key`, which fills `CMO_MAIL_URL` and `CMO_MAIL_API_KEY`), verify your sending domain and set `MAIL_FROM`. Without a key the link and code are printed in the server log, which is enough to try it.
3. Optional: set `ALLOWED_EMAILS` to restrict who can sign in.

## Run it locally

```
export $(grep -v '^#' .env | xargs)
npm start
```

Open http://localhost:8000, type an address, then read the link and code in the terminal. Run the tests with `npm test`.

## Deploy on CMO Studio

Open the template catalog at https://studio.cmopartners.co/templates/ and deploy from there. If an AI agent is connected to your CMO Studio, you can also ask it to deploy this folder and set the variables for you.

## For AI agents

- **Adapt:** `isAllowed` in `server.js` (who may sign in: a list, a domain, or a lookup in your users table), the email text in `lib/auth.js` (`requestLogin`), `lib/mail.js` if you use another email provider (CMO Studio has its own mail for apps: ask for a mail API key with `create_mail_api_key` and call that API from `sendMail`), and the page in `public/index.html`. What happens after sign in lives in `/me` in `server.js`.
- **Variables to set** with `request_env_values` in CMO Studio: `PUBLIC_URL`, `MAIL_FROM` (call `create_mail_api_key` for `CMO_MAIL_URL` and `CMO_MAIL_API_KEY`). `SESSION_SECRET` is generated at the deploy. Never ask for secrets in chat.
- **Pitfalls:**
  - Links, codes, sessions and counters are in memory. They are lost on restart and do not work across several instances. For production move the maps in `lib/auth.js` to a database table with the same fields and keep the same rules.
  - Do not change the "same answer" behaviour or add messages like "no account for this address".
  - Do not sign in on GET. Mail scanners open links.
  - Behind a proxy, `X-Forwarded-For` decides the IP used for the per-IP limit. Make sure only your proxy can set it.
  - Do not log the link or the code in production. The log fallback in `lib/mail.js` is for development and runs only when no email key is set.
  - Use a sending domain with SPF and DKIM set up, otherwise the email lands in spam.
  - Do not test sign-in against real people's inboxes in production. Use your own address or `ALLOWED_EMAILS`.

## License

MIT, CMO Partners AS.
