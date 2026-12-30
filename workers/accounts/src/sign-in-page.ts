import { formHtml } from './form-html.ts';
import { jsx } from 'hono/jsx';

export function loginForm({ heading, action }: { heading: string; action: string }, openSignup: boolean, csrf: string, returnTo: string): string {
  const access = openSignup ? 'Use your GitHub account.' : 'Accounts are invite-only for now. Use the GitHub account we invited.';
  const section = jsx('section', { class: 'signin' },
    jsx('h2', null, heading),
    jsx('p', null, access),
    !openSignup && jsx('p', null, jsx('a', { href: 'https://synthetos.com/contact/' }, 'Ask for an invitation to Synthetos Accounts.')),
    jsx('form', { method: 'post', action },
      jsx('input', { type: 'hidden', name: 'csrf', value: csrf }),
      jsx('input', { type: 'hidden', name: 'return_to', value: returnTo }),
      jsx('button', { type: 'submit' }, 'Sign in with GitHub')));
  return formHtml(section);
}

export function expiredLink(home: string | null): string {
  return String(jsx('section', { class: 'signin' },
    jsx('h2', null, 'This sign-in link is unavailable'),
    jsx('p', null, 'Reopen the app and sign in again.'),
    jsx('a', { href: home || '/account' }, home ? 'Start again at Run' : 'Your account')));
}

// home: Run's home from the stored Run client. A plain new sign-in stays for people who started here.
export function refusedLogin(home: string | null): string {
  const again = jsx('a', { href: '/login', class: home ? 'other' : undefined }, 'Sign in again');
  return String(jsx('section', { class: 'signin' },
    jsx('h2', null, 'Sign-in did not start'),
    jsx('p', null, 'This form may have expired.'),
    home ? jsx('div', { class: 'actions' }, jsx('a', { href: home }, 'Start again at Run'), again) : again));
}

export function cancelledSignIn(retry: string): string {
  return String(jsx('section', { class: 'signin' },
    jsx('h2', null, 'Sign-in was cancelled'),
    jsx('a', { href: retry }, 'Try again')));
}
