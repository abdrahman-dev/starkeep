// Framework-agnostic HTTP types. Nothing in this file may import Express or any
// other framework: thin wrappers (Express today, fetch-based frameworks later)
// translate their native request/response objects to and from these shapes.
//
// These types are not exported from the package entry points yet and nothing in
// the library consumes them. They exist so handlers can be moved behind wrappers
// in a later step without changing their signatures again.

/** Request headers, with lower-cased names. */
export type HttpHeaders = Record<string, string | undefined>;

/**
 * A framework-neutral inbound request.
 *
 * The wrapper is responsible for parsing the raw request: it decodes the body,
 * parses cookies and headers, and resolves the client IP (including any proxy
 * handling) before calling the handler.
 */
export interface AuthRequest {
  /** HTTP method, upper-cased (for example "POST"). */
  method: string;
  /** Path relative to the mount point, for example "/login". */
  path: string;
  /** Parsed query string; repeated keys are represented as arrays. */
  query: Record<string, string | string[] | undefined>;
  /** Request headers keyed by lower-cased name. */
  headers: HttpHeaders;
  /** Parsed cookies keyed by cookie name. */
  cookies: Record<string, string | undefined>;
  /**
   * Raw, already-parsed body. The wrapper parses it; the handler validates it
   * (the concrete shape is handler-specific).
   */
  body: unknown;
  /**
   * Client IP resolved by the wrapper, including proxy handling. Optional
   * because not every deployment or transport exposes one.
   */
  ip?: string;
}

/**
 * Cookie attributes understood by the wrappers.
 *
 * `maxAge` is in **seconds**, matching the HTTP `Max-Age` cookie attribute.
 * Wrappers that expect another unit (Express uses milliseconds) convert it
 * themselves.
 */
export interface CookieOptions {
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: 'lax' | 'strict' | 'none';
  path?: string;
  domain?: string;
  maxAge?: number; // seconds
}

/**
 * A cookie to set on the response.
 *
 * Clearing a cookie means an empty `value` with `maxAge: 0`.
 */
export interface CookieSet {
  name: string;
  value: string;
  options?: CookieOptions;
}

/**
 * A framework-neutral outbound response.
 *
 * A handler returns this shape; the wrapper turns it into the framework's
 * native response (status, headers, cookies, body).
 */
export interface AuthResponse {
  status: number;
  /** Response body, serialized by the wrapper. */
  body?: unknown;
  /** Extra response headers. */
  headers?: HttpHeaders;
  /** Cookies to set; an empty value with `maxAge: 0` clears a cookie. */
  cookies?: CookieSet[];
  /**
   * Redirect target. Treated as a 302 unless `status` is already 3xx, in which
   * case `status` is used as-is.
   */
  redirect?: string;
}

/** A handler that turns an AuthRequest into an AuthResponse. */
export type AuthHandler = (req: AuthRequest) => Promise<AuthResponse>;
