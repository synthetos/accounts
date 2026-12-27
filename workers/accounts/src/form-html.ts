import type { JSXNode } from 'hono/jsx';

// Keep the original void and boolean attribute spelling after JSX escapes all values.
export function formHtml(content: JSXNode): string {
  return String(content).replace(/ (required|selected|disabled)=""/g, ' $1').replaceAll('/>', '>');
}
