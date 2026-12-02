// Cloudflare Pages gatekeeper: asks for a username and password before showing any page.
// The username and password are NOT stored here. Set them in Cloudflare:
//   Settings -> Variables and Secrets -> add BASIC_USER and BASIC_PASS (type: Secret)

export async function onRequest(context) {
  const { request, env } = context;

  // Closed for everyone? (checked before the login, so no password gets in)
  if (isClosed(env)) {
    return new Response(CLOSED_PAGE, {
      status: 503,
      headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow' }
    });
  }

  const accounts = loadAccounts(env);

  // Fail closed: if no credentials have been set up yet, show nothing.
  if (accounts.length === 0) {
    return new Response('Site not configured yet.', { status: 503 });
  }

  const header = request.headers.get('Authorization') || '';
  const [scheme, encoded] = header.split(' ');

  if (scheme === 'Basic' && encoded) {
    let decoded = '';
    try {
      // Decode as UTF-8 so letters like å, ä, ö work.
      const bytes = Uint8Array.from(atob(encoded), c => c.charCodeAt(0));
      decoded = new TextDecoder('utf-8').decode(bytes);
    } catch (e) { decoded = ''; }
    const i = decoded.indexOf(':');
    if (i > -1) {
      const u = decoded.slice(0, i).trim();
      const p = decoded.slice(i + 1).trim();
      let ok = false;
      for (const a of accounts) {
        // Check every account (no early exit) so timing does not reveal which name exists.
        if (safeEqual(u, a.user) & safeEqual(p, a.pass)) ok = true;
      }
      if (ok) {
        const response = await context.next();
        const out = new Response(response.body, response);
        out.headers.set('Cache-Control', 'private, no-store');
        out.headers.set('X-Robots-Tag', 'noindex, nofollow');
        return out;
      }
    }
  }

  return new Response('Please sign in to view the B2B Future Potential Explorer.', {
    status: 401,
    headers: { 'WWW-Authenticate': 'Basic realm="B2B Future Potential Explorer", charset="UTF-8"' }
  });
}

// Closing the site for everyone. Two optional settings in Cloudflare:
//   SITE_CLOSED  = yes                -> closed right away until you remove it
//   CLOSED_FROM  = 2027-01-01         -> closed from this date (Stockholm time) ...
//   CLOSED_UNTIL = 2027-01-31         -> ... up to and including this date, then opens by itself
function isClosed(env) {
  const flag = String(env.SITE_CLOSED || '').trim().toLowerCase();
  if (['yes', 'ja', 'true', '1', 'on'].includes(flag)) return true;
  const from = String(env.CLOSED_FROM || '').trim();
  const until = String(env.CLOSED_UNTIL || '').trim();
  if (!from && !until) return false;
  const today = new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/Stockholm', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date());
  if (from && today < from) return false;
  if (until && today > until) return false;
  return true;
}

const CLOSED_PAGE = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>B2B Future Potential Explorer</title></head>
<body style="margin:0;font-family:'Source Sans 3',Calibri,'Segoe UI',system-ui,sans-serif;background:#F4F6F9;color:#1B2433;display:flex;min-height:100vh;align-items:center;justify-content:center">
<div style="background:#fff;border:1px solid #DDE2E9;border-radius:12px;padding:40px 48px;max-width:480px;text-align:center">
<h1 style="margin:0 0 12px;font-family:Cambria,Georgia,serif;font-size:28px;color:#1F2A44">Temporarily closed</h1>
<p style="margin:0;font-size:17px;line-height:1.5;color:#33425A">The B2B Future Potential Explorer is not available right now. Please check back later.</p>
</div></body></html>`;

// Accounts come from two optional settings in Cloudflare (Settings -> Variables and secrets):
//   BASIC_USER + BASIC_PASS : one shared login
//   BASIC_USERS             : extra personal logins, one per line, written  name:password
//                             e.g.  anna:LongPassword1
//                                   erik:AnotherPassword2
function loadAccounts(env) {
  const list = [];
  const u = (env.BASIC_USER || '').trim();
  const p = (env.BASIC_PASS || '').trim();
  if (u && p) list.push({ user: u, pass: p });
  for (const line of String(env.BASIC_USERS || '').split(/[\r\n,;]+/)) {
    const t = line.trim();
    const i = t.indexOf(':');
    if (i > 0 && i < t.length - 1) list.push({ user: t.slice(0, i).trim(), pass: t.slice(i + 1).trim() });
  }
  return list;
}

// Compares two strings without revealing where they differ.
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
