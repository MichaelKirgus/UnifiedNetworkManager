/**
 * Error types for the WinRM client.
 *
 * Kept in a leaf module so every other winrm module can throw/catch
 * without import cycles.
 */

/** Transport- or protocol-level failure (connection, HTTP status, parse). */
export class WinrmError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WinrmError';
  }
}

/**
 * The server hit its WS-Man OperationTimeout while processing a Receive.
 * Not fatal: the caller should keep polling (mirrors pywinrm's behavior).
 */
export class WinrmOpTimeout extends Error {
  constructor(message = 'WS-Man operation timed out') {
    super(message);
    this.name = 'WinrmOpTimeout';
  }
}

/**
 * The TCP connection broke mid-request. The caller must re-establish the
 * connection and redo the NTLM handshake before the next request.
 */
export class TransportBroken extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TransportBroken';
  }
}

/** NTLM message construction / session-security validation failure. */
export class NtlmError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NtlmError';
  }
}