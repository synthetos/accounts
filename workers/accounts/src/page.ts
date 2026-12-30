import { fontStyles } from './fonts.ts';
import { jsx } from 'hono/jsx';

/** Shared, script-free account page shell. CSS follows the browser's light/dark preference. */
export function page(content: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Synthetos Accounts</title><link rel="stylesheet" href="/assets/accounts.css"></head><body><main><header><h1>Synthetos <span>Accounts</span></h1></header>${content}</main></body></html>`;
}
const links = {
  account: ['/account', 'Your account'],
  settings: ['/account#settings', 'Your account'],
  people: ['/admin/people', 'Back to People'],
  login: ['/login', 'Sign in again'],
  restart: ['/login', 'Start again'],
} as const;

function retryLink(target: { peopleQuery: string } | { switchUser: string }) {
  if ('peopleQuery' in target) return [links.people[0] + (target.peopleQuery ? target.peopleQuery + '#search' : ''), links.people[1]];
  const query = new URLSearchParams({ switch: '1' });
  if (target.switchUser) query.set('return_to', target.switchUser);
  return ['/login?' + query, 'Try another GitHub account'];
}

type NoticeTarget = keyof typeof links | { peopleQuery: string } | { switchUser: string };

/** run: Run's fixed home (run-home.ts). A sign-in restart also offers it, since /login cannot know where the person came from. */
export function notice(title: string, detail?: string, target?: NoticeTarget, run: string | null = null): string {
  return page(noticeCard(title, detail, target, run));
}

export function noticeCard(title: string, detail?: string, target?: NoticeTarget, run: string | null = null): string {
  const link = typeof target === 'object' ? retryLink(target) : target && links[target];
  const anchor = link && jsx('a', { href: link[0] }, link[1]);
  const restart = run && (target === 'login' || target === 'restart');
  return String(jsx('section', { class: 'signin' },
    jsx('h2', null, title),
    detail && jsx('p', null, detail),
    restart ? jsx('div', { class: 'actions' }, anchor, jsx('a', { class: 'other', href: run }, 'Open Run')) : anchor));
}

function callbackProblem(status: number, message: string, resume: string, run: string | null) {
  if (status === 403 && message === 'access_removed') {
    return notice('Access removed', 'This account no longer has access.', { switchUser: resume });
  }
  if (status === 403 && message === 'verification_refused') {
    return notice('Verification could not finish', 'Open Linked accounts and verify again.', 'account');
  }
  if (status === 400 && message === 'sign_in_refused') {
    return notice('This sign-in link is unavailable', 'Start sign-in again.', 'restart', run);
  }
  if (status === 403 && message === 'This GitHub account has not been invited. Accounts are invite-only for now.') {
    return notice('Invitation required', 'This GitHub account has not been invited. Sign in with the invited GitHub account.', { switchUser: resume });
  }
  return null;
}

export const USERNAME_HINT = 'Use up to 39 letters, numbers or hyphens for the GitHub username or ID.';

/** Browser-only recovery text. Never echo a callback URL, state or provider message. */
export function signInProblem(path: string, status: number, message: string,
  { resume = '', run = null }: { resume?: string; run?: string | null } = {}): string | null {
  if ((path === '/admin/people' || path.startsWith('/admin/people/')) && status === 403 && message === 'Access denied.') {
    return notice('Access denied', 'Only admins and moderators can view People. Check which account you’re using.', 'account');
  }
  if (path === '/admin/people' && status === 400 && message === 'request_refused') {
    return notice('Check your search', 'Check your search, role filter and page number. ' + USERNAME_HINT, 'people');
  }
  if (path === '/auth/github/callback') return callbackProblem(status, message, resume, run);
  if (path.startsWith('/authorize/resume/') && status === 400 && message === 'request_refused') {
    return notice('This sign-in link is unavailable', 'Reopen the app and sign in again.', 'account');
  }
  return null;
}

export const accountStyles = `${fontStyles}
:root{color-scheme:light dark;--bg:#f4f6f7;--panel:#fff;--ink:#202c34;--muted:#536572;--line:#c7d1d8;--stripe:#eef3f6;--accent:#005c83}
@media(prefers-color-scheme:dark){:root{--bg:#151c22;--panel:#1d272f;--ink:#e3edf3;--muted:#a9bdca;--line:#425460;--stripe:#26343e;--accent:#86d3f5}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 "IBM Plex Sans",system-ui,sans-serif}
main{max-width:1420px;margin:auto;padding:32px}header{border-bottom:2px solid var(--accent);margin-bottom:28px}h1{font-size:24px;letter-spacing:-.5px}h1 span{font-weight:400;color:var(--muted)}h2{font-size:30px;letter-spacing:-.6px;margin:16px 0 4px}h3{font-size:20px;margin:0 0 8px}p{margin:8px 0 16px}a{color:var(--accent)}section{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:22px;margin-top:24px}
.secondary{color:var(--muted);font-weight:400}th .secondary{display:block;font-size:13px}.badge{display:inline-block;padding:3px 9px;border:1px solid var(--line);border-radius:5px;font-size:14px;white-space:nowrap}
label{display:flex;flex-direction:column;gap:5px;font-size:13px;font-weight:600}input,select,button{font:inherit;border:1px solid var(--muted);border-radius:5px;padding:9px 11px;background:var(--panel);color:var(--ink);min-height:42px}input,select{width:100%}input::placeholder{color:var(--muted);opacity:1}button{font-size:14px;font-weight:600;cursor:pointer;border-color:var(--accent);color:var(--accent);white-space:nowrap}button:hover{background:var(--stripe)}button:disabled{opacity:.5;cursor:default}.settings button:disabled{opacity:1;color:var(--muted);background:var(--stripe);border-color:var(--line);cursor:not-allowed}:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.add-form,.role-form,.search-form{display:flex;align-items:end;gap:12px;flex-wrap:wrap}.add-form label{flex:1;min-width:150px}.role-form label:first-of-type{width:145px}.role-form label:nth-of-type(2){flex:1;min-width:175px}.search-form{margin:16px 0}.search-form label:first-child{width:320px;max-width:100%}.search-form a{padding:9px 0}.table-scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px;text-align:left}caption{text-align:left;color:var(--muted);font-size:13px;padding:12px 0}th,td{padding:14px 12px;border-bottom:1px solid var(--line);vertical-align:middle}thead{background:var(--stripe)}tbody tr:nth-child(even){background:var(--stripe)}tbody th{font-weight:600}td:last-child{overflow-wrap:anywhere}nav{font-size:14px}
.people-nav{display:flex;align-items:center;flex-wrap:wrap;gap:8px 16px}.people-nav a{padding:10px 0}
@media(max-width:960px){
.people-table table,.people-table tbody,.people-table tr,.people-table caption{display:block}
.people-table thead{position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden}
.people-table tr{padding:12px;border-top:1px solid var(--line);overflow-wrap:anywhere}
.people-table tbody th,.people-table tbody td{display:block;padding:4px 0;border:0}
.people-table th[scope=row]{font-size:16px}
.people-table td[data-label]::before{content:attr(data-label);display:block;font-size:13px;color:var(--muted)}
.people-table .role-form{display:grid;grid-template-columns:minmax(0,1fr);margin-top:8px}
.people-table .role-form label{width:100%;min-width:0}
.people-table :is(input,select),.add-form :is(input,select),.search-form :is(input,select){font-size:16px}
}
@media(max-width:720px){main{padding:16px}section{padding:14px}h2{font-size:26px}.add-form label{min-width:100%}}

.dashboard,.confirm-signout{font-size:15px;overflow-wrap:anywhere}
.profile,.session-head,.actions,.settings li{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px}
.profile{color:var(--muted)}.profile strong{color:var(--ink)}
.sessions{margin-top:16px;padding:22px 24px 16px}
.sessions h2,.confirm-signout h2{margin:0}
.session-head{margin-bottom:20px}.session-head p{margin:3px 0 0;color:var(--muted)}
.all-sessions,.confirm-signout button{display:inline-block;color:var(--panel);background:var(--accent);padding:10px 16px;font-size:14px;font-weight:600;text-decoration:none;border-radius:5px}
.all-sessions:hover,.confirm-signout button:hover{text-decoration:underline}
.sessions .table-scroll{max-height:317px;border:1px solid var(--line);border-radius:6px;scroll-padding-top:44px}
.sessions table{border-collapse:separate;border-spacing:0;white-space:nowrap;font-variant-numeric:tabular-nums}
.sessions th,.sessions td{padding:10px 14px}
.sessions thead th{position:sticky;top:0;background:var(--stripe);color:var(--muted);font-size:13px}
.sessions tbody tr:last-child>*{border-bottom:none}
.sessions tr>:last-child{text-align:right}
.sessions button{min-height:34px;padding:5px 12px}
.current{display:inline-block;color:var(--accent);background:var(--stripe);border-radius:4px;font-size:12px;padding:3px 8px;margin-left:6px}
.sessions>p{font-size:14px;margin:12px 0 0}
.settings{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));align-items:start;gap:16px;margin-top:16px}
.settings details{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:0 20px;max-height:290px;overflow:auto}
.settings summary{cursor:pointer;padding:16px 0;font-size:17px;font-weight:600}
.settings summary::marker{color:var(--accent)}.settings ul{padding:0;margin:0}.settings li{margin-bottom:10px}
.settings li button{white-space:normal;overflow-wrap:anywhere}
.actions{justify-content:flex-start}
.confirm-signout,.signin{max-width:580px;margin:8vh auto;padding:28px}
.signin h2{margin:0;line-height:1.2}.signin p{margin:12px 0 22px}
.signin button,.signin a{display:inline-block;font-size:15px;font-weight:600;color:var(--panel);background:var(--accent);padding:11px 16px;border-radius:5px;text-decoration:none}
.signin button:hover,.signin a:hover{text-decoration:underline}
.signin a.other{color:var(--accent);background:none;border:1px solid var(--accent);padding:10px 15px}
.profile-links{display:flex;flex-wrap:wrap;gap:8px 24px}
.skip-sessions:not(:focus){position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.skip-sessions:focus{display:inline-block;margin-bottom:8px}
.settings summary:focus-visible{outline-offset:-3px}
.sessions button{scroll-margin-block:6px}
.confirm-signout .actions{justify-content:flex-end;gap:24px;margin-top:28px}
@media(min-width:1050px){main:has(.dashboard){padding:16px 32px}main:has(.dashboard) header{margin-bottom:16px}
.dashboard:has(details[open]) .table-scroll{max-height:152px}}
@media(max-width:960px){
.sessions table,.sessions tbody,.sessions tr{display:block;white-space:normal}
.sessions thead{position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden}
.sessions tr{padding:12px 14px}.sessions tbody tr+tr{border-top:1px solid var(--line)}
.sessions tbody th,.sessions tbody td{display:block;padding:3px 0;border:0}
.sessions tbody th{font-size:16px;margin-bottom:4px}
.sessions td[data-label]{display:flex;justify-content:space-between;gap:8px;text-align:right}
.sessions td[data-label]::before{content:attr(data-label);flex:none;color:var(--muted)}
.sessions button{min-height:42px;margin-top:5px}
.sessions .table-scroll{max-height:55vh;scroll-padding-top:0}
.settings details{max-height:none;overflow:visible}
}
@media(max-width:800px){.signin{padding:20px;margin-top:5vh}.settings{grid-template-columns:1fr}.sessions,.confirm-signout{padding:16px}.sessions th,.sessions td{padding:9px}}
`;
