# `security-hub probe`: check the deployed site

```bash
npx security-hub probe https://my-app.vercel.app --i-own-this
```

A source scan sees the code; some of the worst holes in vibe-coded apps only show on the running site. `probe` looks at it
from the outside, as a stranger would:

| Check | Reported as |
|---|---|
| Keys in the JavaScript the site ships (Supabase `service_role`, OpenAI, Anthropic, Stripe live, GitHub, AWS...) | `hardcoded-secret` (critical / high) |
| Supabase: the public anon key from the bundle lists the tables, and each is asked for **one** row. A table that answers is readable by anyone | `supabase-rls` (critical when columns look personal: email, phone, address, token...) |
| Firebase Realtime Database readable without sign-in; Storage bucket listable | `firebase-rules` |
| `/.env`, `/.env.local`, `/.env.production`, `/.git/HEAD`, `/.git/config`, `/.DS_Store` served (the content is checked, so a single-page app that answers every path with its index page is not reported) | `exposed-files` |
| Source maps published next to the bundles | `sensitive-data-exposure` |
| Any `Origin` echoed back with `Allow-Credentials: true` | `insecure-cors` |
| No CSP / HSTS / nosniff / frame protection; session cookies without `Secure`, `HttpOnly`, `SameSite` | `missing-security-headers`, `insecure-cookie` |

It exits with 1 when a critical or high finding is found (usable in a deploy pipeline), and `--format json` gives the
report as JSON.

## Rules of engagement

- It **does not start without `--i-own-this`**. Probe only sites you own or have written permission to test.
- GET requests only, at most 80 per run, with a user agent that says what it is. No passwords, ids or paths are guessed
  beyond the fixed list above. Database functions (`/rpc/`) are never called, and scripts from other sites are not fetched.
- **Data is never printed or stored.** For a readable table the report names the table and its columns and says "at least 1
  row"; the row itself is discarded. Secrets are shown redacted.
