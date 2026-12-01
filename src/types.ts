import type { AuthorizaError } from './errors.js';

/**
 * Model of the authenticated user built from ID Token claims.
 *
 * `id` always comes from the `sub` claim. `email` and `name` are optional and
 * are only present when the corresponding claims exist in the ID Token.
 */
export interface User {
  /** Stable user identifier from the OIDC ID Token (`sub` claim). */
  id: string;
  /** Email from the ID Token; omitted if the server did not return this claim. */
  email?: string;
  /** Display name from the ID Token; omitted if the server did not return this claim. */
  name?: string;
}

/**
 * Persistent user session stored through `SessionStorage`.
 *
 * `expiresAt` is an absolute Unix timestamp in milliseconds computed as
 * `receivedAt + expires_in * 1000`.
 */
export interface Session {
  /** Current access token used to authorize API requests. */
  accessToken: string;
  /** Token used to refresh the session, or `null` if refresh is unavailable. */
  refreshToken: string | null;
  /** Access token expiration time as a Unix timestamp in milliseconds. */
  expiresAt: number;
  /** User associated with the session, or `null` if user data is unavailable. */
  user: User | null;
}

/**
 * Public authentication state of a client instance.
 */
export interface AuthState {
  /** Whether the client has an active authenticated session. */
  isAuthenticated: boolean;
  /** Whether initial session restoration or callback processing is in progress. */
  isLoading: boolean;
  /** Current user, or `null` if the user is unknown or unauthenticated. */
  user: User | null;
}

/**
 * Abstraction over the persistent session storage.
 *
 * The SDK never touches the storage mechanism directly in the authentication
 * flow; everything goes through this interface.
 */
export interface SessionStorage {
  /** Reads the stored session, or returns `null` if no session exists. */
  get(): Promise<Session | null>;
  /** Stores a session for subsequent restoration. */
  set(session: Session): Promise<void>;
  /** Removes the stored session. */
  clear(): Promise<void>;
}

export interface LoginOptions {
  /**
   * Relative application path to navigate to after a successful login.
   * Must be a local path (for example, `/dashboard`), not an external URL.
   * If omitted, the SDK uses the application's default post-callback behavior.
   */
  redirectAfterLoginTo?: string;
}

/** Options for opening the user's profile page. */
export interface OpenProfileOptions {
  /** Open the profile in a new tab; defaults to the current tab. */
  target?: 'blank';
}

/** Configuration for connecting an application to Authoriza's OIDC service. */
export interface AuthorizaConfig {
  /** Required identifier of the application's registered OIDC client. */
  clientId: string;
  /**
   * Required absolute HTTP(S) URL of the callback page.
   * Must match a redirect URI registered for the client.
   * This is the technical URL that handles the OIDC response, not the post-login destination.
   */
  redirectUri: string;
  /**
   * Absolute HTTP(S) URL of the OIDC issuer. Trailing `/` characters are removed.
   * Defaults to `https://oidc.authoriza.ru/oidc`.
   */
  issuer?: string;
  /**
   * Absolute HTTP(S) base URL of the Authoriza user interface.
   * Used, among other things, to construct the profile URL; trailing `/` characters are removed.
   * Defaults to `https://authoriza.ru`.
   */
  uiUrl?: string;
  /**
   * OIDC scopes to request. The `openid` scope is always included,
   * and duplicate values are removed. Defaults to `openid`, `profile`,
   * `email`, and `offline_access`.
   */
  scope?: string[];
  /**
   * Custom session storage implementation. Must implement `get`, `set`, and `clear`.
   * By default, the SDK uses the browser's `localStorage`.
   */
  sessionStorage?: SessionStorage;
  /**
   * Error handler for asynchronous SDK operations, such as session restoration,
   * OIDC callback processing, and background synchronization. Receives an `AuthorizaError`.
   * Errors thrown directly by called methods should also be handled with `try`/`catch`.
   */
  onError?: (error: AuthorizaError) => void;
}

/**
 * Public client surface returned by {@link createAuthoriza}.
 */
export interface Authoriza {
  /** Starts OIDC login and redirects the browser to the authorization page. */
  login(options?: LoginOptions): Promise<void>;
  /** Removes the local session and synchronizes logout across tabs. */
  logout(): Promise<void>;
  /** Returns the profile page URL, constructed using `uiUrl`. */
  getProfileUrl(): string;
  /** Opens the profile page in the current tab or, with `target: 'blank'`, a new tab. */
  openProfile(options?: OpenProfileOptions): void;
  /** Returns the current user after initial loading has completed. */
  getUser(): Promise<User | null>;
  /**
   * Returns an access token for API requests, refreshing it when necessary.
   * Rejects with `AuthorizaError` (`USER_NOT_AUTHENTICATED`) if there is no session.
   */
  getAccessToken(): Promise<string>;
  /** Synchronously returns a snapshot of the current authentication state. */
  getAuthState(): AuthState;
  /** Whether the client has an active authenticated session. */
  readonly isAuthenticated: boolean;
  /** Whether initial session restoration or callback processing is in progress. */
  readonly isLoading: boolean;
  /** Current user or `null`; returns a copy of the user object. */
  readonly user: User | null;
  /**
   * Subscribes to authentication state changes. The handler is called when
   * the state changes; returns a function that unsubscribes the handler.
   */
  onAuthStateChanged(handler: (state: AuthState) => void): () => void;
  /** Typed event-based form of subscribing to `authStateChanged`. */
  on(event: 'authStateChanged', handler: (state: AuthState) => void): () => void;
}
