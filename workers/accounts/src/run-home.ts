// Run's address for each accounts environment. Fixed here, never read from a request or the database.
const RUN_HOMES: Readonly<Record<string, string>> = {
  'https://accounts.synthetos.com': 'https://run.synthetos.com/',
  'https://staging.accounts.synthetos.com': 'https://staging.run.synthetos.com/',
};

/** Run's home page for the configured accounts origin (env.ACCOUNT_ORIGIN), or null outside the two environments. */
export function runHome(accountOrigin: string | undefined): string | null {
  return accountOrigin !== undefined && Object.hasOwn(RUN_HOMES, accountOrigin) ? RUN_HOMES[accountOrigin]! : null;
}
