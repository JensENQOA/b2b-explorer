// Cloudflare Pages gatekeeper: asks for a username and password before showing any page.
// The username and password are NOT stored here. Set them in Cloudflare:
//   Settings -> Variables and Secrets -> add BASIC_USER and BASIC_PASS (type: Secret)

export async function onRequest(context) {
  const { request, env } = context;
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
