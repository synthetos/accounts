import { assertFormMutation } from '../../../../packages/auth-core/src/index.ts';
import { single } from '../security.ts';

interface FormContext {
  readonly origin: string;
  readonly formKey: CryptoKey;
  readonly now: number;
}

// The handler determines the action and target after rejecting duplicate fields.
export function formGuard(request: Request, { origin, formKey, now }: FormContext) {
  return (subject: string, action: string, body: URLSearchParams) =>
    assertFormMutation(request, origin, formKey, subject, action, single(body, 'csrf'), now);
}
