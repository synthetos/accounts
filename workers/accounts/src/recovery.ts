import { page } from './page.ts';
import { response } from './http.ts';

function browser(request: Request): boolean {
  return request.headers.get('Accept')?.includes('text/html') === true;
}

export function missingPage(request: Request): Response {
  if (request.method !== 'GET' || !browser(request)) return response('Not found.', 404);
  return response(page('<section class="signin"><h2>Page not found</h2><p>Check the address or open your account.</p><a href="/account">Your account</a></section>'), 404, {}, true);
}

// Only fixed, same-origin GET links. Never replay a mutation or echo form values.
export function formProblem(request: Request, path: string, status: number, reason: string): Response | null {
  if (request.method !== 'POST' || !browser(request)) return null;
  const people = path === '/admin/people/add' || path === '/admin/people/change';
  const problem = (body: string) => response(page(`<section class="signin">${body}</section>`), status, {}, true);
  if (people && status === 409 && reason === 'This changed since you loaded the page. Refresh and try again.') {
    return problem('<h2>This row changed</h2><p>Check the current role before making another change.</p><a href="/admin/people">Back to People</a>');
  }
  if (people && status === 403 && reason === 'Access denied.') {
    return problem('<h2>Access denied</h2><p>Check your sign-in and admin access before trying again.</p><a href="/account">Your account</a>');
  }
  if (status !== 403) return null;
  if (path === '/login' && (reason === 'csrf_denied' || reason === 'request_refused')) {
    return problem('<h2>Sign-in did not start</h2><p>This form may have expired. If you started in Run, try again there.</p><a href="/login">Sign in again</a>');
  }
  if (reason !== 'csrf_denied') return null;
  const title = '<h2>Changes not saved</h2><p>This form may have expired. Open a fresh page and try again.</p>';
  if (people) return problem(title + '<a href="/admin/people">Back to People</a>');
  if (path.startsWith('/account/')) return problem(title + '<a href="/account">Your account</a>');
  return null;
}
