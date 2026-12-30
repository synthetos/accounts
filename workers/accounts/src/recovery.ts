import { peopleReturnQuery } from './people-query.ts';
import { notice } from './page.ts';
import { response } from './http.ts';

function browser(request: Request): boolean {
  return request.headers.get('Accept')?.includes('text/html') === true;
}

function problem(status: number, ...content: Parameters<typeof notice>) {
  return response(notice(...content), status, {}, { html: true });
}

export function missingPage(request: Request): Response {
  if (request.method !== 'GET' || !browser(request)) return response('Not found.', 404);
  return problem(404, 'Page not found', 'Check the address or open your account.', 'account');
}

function peopleProblem(status: number, reason: string, query: string) {
  if (status === 409) {
    if (reason === 'This changed since you loaded the page. Refresh and try again.') {
      return problem(status, 'This row changed', 'Check the current role before making another change.', { peopleQuery: query });
    }
    const conflicts = [
      'This person already has access, change it in their row.',
      'The last administrator cannot be removed or demoted.',
      'No change made. Refresh the people page and try again.',
    ];
    const message = conflicts.find(text => text === reason);
    if (message) return problem(status, 'Changes not saved', message, { peopleQuery: query });
  }
  if (status === 403 && reason === 'Access denied.') {
    return problem(status, 'Access denied', 'Check that you’re signed in as an admin. Then try again.', 'account');
  }
  return null;
}

// Only fixed, same-origin GET links. Never replay a mutation or echo form values.
// The sign-in route draws its own refused-form page with Run's stored home; the /login case here is a fallback.
export function formProblem(request: Request, status: number, reason: string): Response | null {
  if (request.method !== 'POST' || !browser(request)) return null;
  const { pathname: path } = new URL(request.url);
  if (['/admin/people/add', '/admin/people/change'].includes(path)) {
    const query = peopleReturnQuery(request);
    if (status === 403 && reason === 'csrf_denied') {
      return problem(status, 'Changes not saved', 'This form may have expired. Return to People and try again.', { peopleQuery: query });
    }
    return peopleProblem(status, reason, query);
  }
  return status === 403 ? refusedForm(path, reason) : null;
}

function refusedForm(path: string, reason: string) {
  const status = 403;
  if (path === '/account/sessions/revoke' && reason === 'action_refused') {
    return problem(status, 'Session unavailable', 'Check your active sessions.', 'account');
  }
  if (path === '/login' && (reason === 'csrf_denied' || reason === 'request_refused')) {
    return problem(status, 'Sign-in did not start', 'This form may have expired. If you started in Run, try again there.', 'login');
  }
  if (reason === 'step_up_required' && (path === '/account/identities/link' || path === '/account/identities/unlink')) {
    return problem(status, 'Verify your identity again', 'Open Linked accounts and choose Verify with GitHub. Then try again.', 'settings');
  }
  if (reason === 'csrf_denied' && path.startsWith('/account/')) {
    return problem(status, 'Changes not saved', 'This form may have expired. Return to your account and try again.', 'account');
  }
  return null;
}

function browserPath(path: string) {
  return ['/', '/login', '/account', '/admin/people', '/auth/github/callback'].includes(path) ||
    path.startsWith('/account/') || path.startsWith('/admin/people/') || path.startsWith('/authorize/resume/');
}

// Keep protocol routes and non-HTML responses on their existing error contracts.
export function browserFallback(request: Request, status: number, reason: string, run: string | null = null): Response | null {
  if (!browser(request)) return null;
  const { pathname } = new URL(request.url);
  if (!browserPath(pathname)) return null;
  switch (reason) {
    case 'try_again_later': {
      if (status !== 429 || request.method !== 'POST') return null;
      const back = pathname === '/login' ? 'login' : pathname === '/admin/people/add' ? 'people' : 'account';
      return problem(status, 'Too many attempts', 'Wait 10 minutes. Then try again.', back, back === 'login' ? run : null);
    }
    case 'disabled': return problem(status, 'Sign-in is turned off.');
    case 'request_refused': return problem(status, 'We couldn’t complete this request.', undefined, 'account');
    case 'sign_in_unavailable': return problem(status, 'Sign-in is unavailable.', 'Try again later.', 'login', run);
    case 'service_unavailable': return problem(status, 'Accounts is unavailable.', 'Try again later.', 'account');
    default: return null;
  }
}
