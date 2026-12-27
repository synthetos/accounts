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
  if (people && status === 409) {
    const conflicts = [
      'This person already has access, change it in their row.',
      'The last administrator cannot be removed or demoted.',
      'No change made. Refresh the people page and try again.',
    ];
    const message = conflicts.find(text => text === reason);
    if (message) return problem(`<h2>Changes not saved</h2><p>${message}</p><a href="/admin/people">Back to People</a>`);
  }
  if (people && status === 403 && reason === 'Access denied.') {
    return problem('<h2>Access denied</h2><p>Check that you’re signed in as an admin. Then try again.</p><a href="/account">Your account</a>');
  }
  if (status !== 403) return null;
  if (path === '/login' && (reason === 'csrf_denied' || reason === 'request_refused')) {
    return problem('<h2>Sign-in did not start</h2><p>This form may have expired. If you started in Run, try again there.</p><a href="/login">Sign in again</a>');
  }
  if (reason === 'step_up_required' && (path === '/account/identities/link' || path === '/account/identities/unlink')) {
    return problem('<h2>Verify your identity again</h2><p>Open Linked accounts and choose Verify with GitHub. Then try again.</p><a href="/account#settings">Your account</a>');
  }
  if (reason !== 'csrf_denied') return null;
  const title = `<h2>Changes not saved</h2><p>This form may have expired. Return to ${people ? 'People' : 'your account'} and try again.</p>`;
  if (people) return problem(title + '<a href="/admin/people">Back to People</a>');
  if (path.startsWith('/account/')) return problem(title + '<a href="/account">Your account</a>');
  return null;
}

// Keep protocol routes and non-HTML responses on their existing error contracts.
export function browserFallback(request: Request, status: number, reason: string): Response | null {
  if (!browser(request)) return null;
  const { pathname } = new URL(request.url);
  if (!['/', '/login', '/account', '/admin/people', '/auth/github/callback'].includes(pathname) &&
    !pathname.startsWith('/account/') && !pathname.startsWith('/admin/people/') && !pathname.startsWith('/authorize/resume/')) return null;
  let body: string;
  switch (reason) {
    case 'try_again_later': {
      if (status !== 429 || request.method !== 'POST') return null;
      const back = pathname === '/login' ? '<a href="/login">Sign in again</a>' :
        pathname === '/admin/people/add' ? '<a href="/admin/people">Back to People</a>' : '<a href="/account">Your account</a>';
      body = '<h2>Too many attempts</h2><p>Wait 10 minutes. Then try again.</p>' + back;
      break;
    }
    case 'disabled': body = '<h2>Sign-in is turned off.</h2>'; break;
    case 'request_refused': body = '<h2>We couldn’t complete this request.</h2><a href="/account">Your account</a>'; break;
    case 'sign_in_unavailable': body = '<h2>Sign-in is unavailable.</h2><p>Try again later.</p><a href="/login">Sign in again</a>'; break;
    case 'service_unavailable': body = '<h2>Accounts is unavailable.</h2><p>Try again later.</p><a href="/account">Your account</a>'; break;
    default: return null;
  }
  return response(page(`<section class="signin">${body}</section>`), status, {}, true);
}
