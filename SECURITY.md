# Security

Report vulnerabilities privately to the repository owner. Never post bearer tokens,
OAuth codes, signing keys or personal records in issues or test evidence.

Accounts is live at accounts.synthetos.com and handles real sign-ins. Treat every
change to sign-in, sessions, roles, tokens, migrations or workflows as sensitive:
it needs independent review before merge, and production deploys need the owner's
approval in the protected **production** environment.

In-repository CI cannot protect itself from edits in the same pull request. Branch
protection and environment rules are configured in GitHub settings, not here.
