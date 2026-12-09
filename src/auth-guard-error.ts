export const AUTH_GUARD_ERROR_CODES = {
  TOKEN_INVALID: 'authorization.token.invalid',
  SCOPE_MISSING: 'authorization.scope.missing',
  INTERNAL_ERROR: 'internal.error',
} as const;

export type AuthGuardErrorCode =
  (typeof AUTH_GUARD_ERROR_CODES)[keyof typeof AUTH_GUARD_ERROR_CODES];

/**
 * Error thrown by the auth-guard guards. Carries the machine-readable
 * `code` rendered in the response body and the HTTP `status` it maps
 * to. `GlobalAuthExceptionFilter` turns these into
 * `{ code, message }` responses.
 *
 * GraphQL: the filter leaves non-HTTP errors to the GraphQL layer, and
 * graphql-js copies an original error's `extensions` onto the response
 * error — so a GraphQL client sees `extensions.code` (e.g.
 * `authorization.token.invalid`) and `extensions.status` instead of a
 * generic internal error.
 */
export class AuthGuardError extends Error {
  public readonly extensions: { code: string; status: number };

  public constructor(
    public readonly code: string,
    public readonly status: number,
    message?: string,
  ) {
    super(message ?? code);
    this.extensions = { code, status };
    this.name = 'AuthGuardError';
    Object.setPrototypeOf(this, AuthGuardError.prototype);
  }
}
