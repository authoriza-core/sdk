/**
 * Stable machine-readable error codes exposed by the SDK.
 *
 * These codes are part of the public API and must not change without a major
 * version bump. Applications must branch on `error.code`, never on
 * `error.message`.
 */
export type AuthorizaErrorCode =
  /** The SDK configuration is invalid or contains unsupported values. */
  | 'INVALID_CONFIG'
  /** OIDC discovery metadata could not be fetched or parsed. */
  | 'DISCOVERY_FAILED'
  /** A network error occurred while contacting the OIDC service. */
  | 'NETWORK_ERROR'
  /** Another incompatible authentication flow is already in progress. */
  | 'AUTH_FLOW_IN_PROGRESS'
  /** The `state` parameter in the authorization response did not match the expected value. */
  | 'INVALID_STATE'
  /** The authorization server returned an OAuth/OIDC error. */
  | 'AUTHORIZATION_ERROR'
  /** The authorization code could not be exchanged for tokens. */
  | 'TOKEN_EXCHANGE_FAILED'
  /** Tokens could not be refreshed using the refresh token. */
  | 'TOKEN_REFRESH_FAILED'
  /** An operation requiring authentication was requested, but no session exists. */
  | 'USER_NOT_AUTHENTICATED'
  /** The stored session failed format or content validation. */
  | 'INVALID_SESSION'
  /** The session could not be read, written, or removed. */
  | 'STORAGE_ERROR'
  /** The user cancelled the login flow. */
  | 'USER_CANCELLED'
  /** An unsupported token type was received. */
  | 'UNSUPPORTED_TOKEN_TYPE'
  /** `redirectAfterLoginTo` is not a valid relative path. */
  | 'INVALID_REDIRECT_AFTER_LOGIN'
  /** The `nonce` claim in the ID Token did not match the expected value. */
  | 'INVALID_NONCE';

const DEFAULT_MESSAGES: Record<AuthorizaErrorCode, string> = {
  INVALID_CONFIG: 'Invalid SDK configuration',
  DISCOVERY_FAILED: 'OIDC Discovery failed',
  NETWORK_ERROR: 'Network request failed',
  AUTH_FLOW_IN_PROGRESS: 'An authentication flow is already in progress',
  INVALID_STATE: 'OAuth state mismatch',
  AUTHORIZATION_ERROR: 'Authorization server returned an error',
  TOKEN_EXCHANGE_FAILED: 'Token exchange failed',
  TOKEN_REFRESH_FAILED: 'Token refresh failed',
  USER_NOT_AUTHENTICATED: 'User is not authenticated',
  INVALID_SESSION: 'The session is invalid',
  STORAGE_ERROR: 'Session storage operation failed',
  USER_CANCELLED: 'User cancelled the authorization',
  UNSUPPORTED_TOKEN_TYPE: 'Unsupported token type',
  INVALID_REDIRECT_AFTER_LOGIN: 'Invalid redirectAfterLoginTo value',
  INVALID_NONCE: 'ID Token nonce mismatch',
};

export interface AuthorizaErrorOptions {
  /** Underlying cause of the error, if it occurred within another operation. */
  cause?: unknown;
  /** Additional structured error information for diagnostics. */
  details?: Record<string, unknown>;
}

/**
 * Base class for every controlled error thrown by the SDK.
 *
 * The `code` field is the stable machine-readable identifier. `message` is
 * intended only for diagnostics and may change between versions.
 */
export class AuthorizaError extends Error {
  readonly code: AuthorizaErrorCode;
  readonly details?: Record<string, unknown>;

  constructor(code: AuthorizaErrorCode, message?: string, options?: AuthorizaErrorOptions) {
    super(message ?? DEFAULT_MESSAGES[code], { cause: options?.cause });
    this.name = 'AuthorizaError';
    this.code = code;
    this.details = options?.details;
  }
}

export function isAuthorizaError(value: unknown): value is AuthorizaError {
  return value instanceof AuthorizaError;
}

/**
 * Internal error type representing a standard OAuth 2.0 error response body
 * returned by the authorization or token endpoint. Not exported publicly.
 */
export class OAuthServerError extends Error {
  readonly oauthError: string;
  readonly oauthErrorDescription?: string;

  constructor(oauthError: string, oauthErrorDescription?: string) {
    super(`Authorization server returned error: ${oauthError}`);
    this.name = 'OAuthServerError';
    this.oauthError = oauthError;
    this.oauthErrorDescription = oauthErrorDescription;
  }
}
