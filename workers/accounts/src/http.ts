import { secureHeaders } from './middleware/headers.ts';

interface ResponseOptions {
  readonly html?: boolean | undefined;
  readonly loginForm?: boolean;
  readonly formHtml?: boolean | undefined;
}

export function response(body: string | null, status = 200, extra: HeadersInit = {}, { html = false, loginForm = false, formHtml = loginForm }: ResponseOptions = {}): Response {
  const headers = new Headers(extra);
  if (!headers.has('Content-Type')) headers.set('Content-Type', html ? 'text/html; charset=utf-8' : 'text/plain; charset=utf-8');
  secureHeaders(headers, loginForm, formHtml);
  return new Response(body, { status, headers });
}
