/**
 * @justfixit/sdk error types
 *
 * Custom error classes for specific API failure modes.
 */

export class JustFixItError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "JustFixItError";
  }
}

export class AuthError extends JustFixItError {
  public readonly statusCode = 401;

  constructor(message = "Authentication failed. Check your API key.") {
    super(message);
    this.name = "AuthError";
  }
}

export class ValidationError extends JustFixItError {
  public readonly statusCode = 400;
  public readonly details: Record<string, unknown>;

  constructor(
    message = "Request validation failed.",
    details: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = "ValidationError";
    this.details = details;
  }
}

export class NetworkError extends JustFixItError {
  public readonly cause?: Error | undefined;

  constructor(message = "Network request failed.", cause?: Error) {
    super(message);
    this.name = "NetworkError";
    this.cause = cause;
  }
}

export class RateLimitError extends JustFixItError {
  public readonly statusCode = 429;
  public readonly retryAfterMs: number;

  constructor(retryAfterMs = 1000) {
    super(
      `Rate limit exceeded. Retry after ${retryAfterMs}ms.`,
    );
    this.name = "RateLimitError";
    this.retryAfterMs = retryAfterMs;
  }
}

export class TimeoutError extends JustFixItError {
  public readonly timeoutMs: number;

  constructor(timeoutMs: number) {
    super(`Request timed out after ${timeoutMs}ms.`);
    this.name = "TimeoutError";
    this.timeoutMs = timeoutMs;
  }
}
