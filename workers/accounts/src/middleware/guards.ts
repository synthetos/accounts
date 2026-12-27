import type { bodyReader } from './body.ts';
import type { formGuard } from './csrf.ts';
import type { rateLimits } from './rate.ts';

export interface Guards {
  readonly body: ReturnType<typeof bodyReader>;
  readonly form: ReturnType<typeof formGuard>;
  readonly rate: ReturnType<typeof rateLimits>;
}
