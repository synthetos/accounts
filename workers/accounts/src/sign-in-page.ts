import { jsx } from 'hono/jsx';

export function loginForm(heading: string, openSignup: boolean, csrf: string, returnTo: string): string {
  const access = openSignup ? '' : ' Accounts are invite-only for now.';
  const section = jsx('section', { class: 'signin' },
    jsx('h2', null, heading),
    jsx('p', null, 'Use your GitHub account.', access),
    jsx('form', { method: 'post', action: '/login' },
      jsx('input', { type: 'hidden', name: 'csrf', value: csrf }),
      jsx('input', { type: 'hidden', name: 'return_to', value: returnTo }),
      jsx('button', { type: 'submit' }, 'Sign in with GitHub')));
  // Hono closes void elements with />. Keep the original HTML spelling of the two inputs.
  return String(section).replaceAll('/>', '>');
}

export function expiredLink(home: string | null): string {
  return String(jsx('section', { class: 'signin' },
    jsx('h2', null, 'This sign-in link is unavailable'),
    jsx('p', null, 'Reopen the app and sign in again.'),
    jsx('a', { href: home || '/account' }, home ? 'Start again at Run' : 'Your account')));
}

export function cancelledSignIn(retry: string): string {
  return String(jsx('section', { class: 'signin' },
    jsx('h2', null, 'Sign-in was cancelled'),
    jsx('a', { href: retry }, 'Try again')));
}
