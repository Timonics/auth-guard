import type { ExecutionContext } from '@nestjs/common';
import type { Request } from 'express';

/**
 * The HTTP request behind an execution context, for both transports the
 * guards support:
 *
 *   * `http` — `context.switchToHttp().getRequest()`.
 *   * `graphql` — Nest passes resolver arguments as
 *     `[root, args, context, info]`; the request is `context.req`, which
 *     the consuming app puts there with
 *     `GraphQLModule.forRoot({ context: ({ req }) => ({ req }) })`
 *     (the Apollo/Express convention). Read via `getArgByIndex(2)` — the
 *     same thing `GqlExecutionContext` does — so this package does not
 *     depend on `@nestjs/graphql`.
 *
 * A GraphQL context without `req` is a wiring bug in the consuming app,
 * not a caller error: it throws a plain Error (a 500), never a 401 that
 * would hide the misconfiguration behind "bad token".
 */
export function getRequest(context: ExecutionContext): Request {
  if (context.getType<string>() === 'graphql') {
    const gqlContext = context.getArgByIndex<{ req?: Request } | undefined>(2);
    const req = gqlContext?.req;
    if (!req) {
      throw new Error(
        '@timonics/auth-guard: the GraphQL context has no `req`. Configure ' +
          'GraphQLModule with `context: ({ req }) => ({ req })`.',
      );
    }
    return req;
  }
  return context.switchToHttp().getRequest<Request>();
}
