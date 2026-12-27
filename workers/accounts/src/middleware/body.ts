import { readBody } from '../security.ts';

// A UTF-16 unit can take nine bytes after UTF-8 percent encoding.
// Reserve space for the form token and other bounded fields.
export const REASON_LIMIT = 500;
const limits = { account: 4096, people: 9 * REASON_LIMIT + 512, protocol: 8192, webhook: 65_536 };

// Do not consume a body until the route has authenticated the caller.
export function bodyReader(request: Request) {
  return (kind: keyof typeof limits) => readBody(request, limits[kind]);
}
