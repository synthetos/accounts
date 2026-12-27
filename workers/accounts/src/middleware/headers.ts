import type { MiddlewareHandler } from 'hono';

const common = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
  'Permissions-Policy': 'serial=(), usb=(), hid=(), bluetooth=(), camera=(), microphone=(), geolocation=(), payment=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'X-Frame-Options': 'DENY',
};

export function secureHeaders(headers: Headers, login = false, form = false) {
  for (const [name, value] of Object.entries(common)) headers.set(name, value);
  // Chromium checks the form's redirect chain. Only the login form can navigate to GitHub.
  headers.set('Content-Security-Policy', "default-src 'none'; script-src 'none'; base-uri 'none'; frame-ancestors 'none'; style-src 'self'; form-action 'self'" + (login ? ' https://github.com' : ''));
  // no-referrer on a form document makes its POST Origin null.
  headers.set('Referrer-Policy', form ? 'same-origin' : 'no-referrer');
}

// Run outside configuration and routing. Preserve the two form-specific policies.
export const responseHeaders: MiddlewareHandler = async (c, next) => {
  await next();
  const res = c.res;
  if (res.headers.has('Content-Security-Policy') && res.headers.has('Referrer-Policy') &&
      Object.entries(common).every(([name, value]) => res.headers.get(name) === value)) return;

  // Response.redirect() has immutable headers. Hono's header setter makes a
  // writable response for a finalized route, so read c.res again afterwards.
  c.header('Cache-Control', common['Cache-Control']);
  const headers = c.res.headers;
  for (const [name, value] of Object.entries(common)) {
    if (headers.get(name) !== value) headers.set(name, value);
  }
  if (!headers.has('Content-Security-Policy')) secureHeaders(headers);
  if (!headers.has('Referrer-Policy')) headers.set('Referrer-Policy', 'no-referrer');
};
