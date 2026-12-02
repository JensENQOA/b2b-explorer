// Cloudflare Pages gatekeeper: asks for a username and password before showing any page.
// The username and password are NOT stored here. Set them in Cloudflare:
//   Settings -> Variables and Secrets -> add BASIC_USER and BASIC_PASS (type: Secret)

export async function onRequest(context) {
  const { request, env } = context;
  // Trim stray spaces/line breaks that can sneak in when pasting into the dashboard.
  const user = (env.BASIC_USER || '').trim();
  const pass = (env.BASIC_PASS || '').trim();

  // Fail closed: if the credentials have not been set up yet, show nothing.
  if (!user || !pass) {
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
    if (i > -1 && safeEqual(decoded.slice(0, i).trim(), user) && safeEqual(decoded.slice(i + 1).trim(), pass)) {
      const response = await context.next();
      const out = new Response(response.body, response);
      out.headers.set('Cache-Control', 'private, no-store');
      out.headers.set('X-Robots-Tag', 'noindex, nofollow');
      return out;
    }
  }

  return new Response('Please sign in to view the B2B Future Potential Explorer.', {
    status: 401,
    headers: { 'WWW-Authenticate': 'Basic realm="B2B Future Potential Explorer", charset="UTF-8"' }
  });
}

// Compares two strings without revealing where they differ.
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
