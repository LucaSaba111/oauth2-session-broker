// Structured logger that refuses to print credentials, even if a caller passes them by mistake.

export type LogFields = Record<string, string | number | boolean | undefined>;

export interface Logger {
  info(event: string, fields?: LogFields): void;
  warn(event: string, fields?: LogFields): void;
}

/** Field names that can carry credentials: their values are always replaced. */
const SENSITIVE = /token|secret|code|authorization|password|verifier|nonce|cookie|key/i;

export function redact(fields: LogFields = {}): LogFields {
  const out: LogFields = {};
  for (const [name, value] of Object.entries(fields)) {
    out[name] = SENSITIVE.test(name) ? "[redacted]" : value;
  }
  return out;
}

export function jsonLogger(write: (line: string) => void = (line) => { console.log(line); }): Logger {
  const emit = (level: string, event: string, fields?: LogFields) => {
    write(JSON.stringify({ time: new Date().toISOString(), level, event, ...redact(fields) }));
  };
  return {
    info: (event, fields) => { emit("info", event, fields); },
    warn: (event, fields) => { emit("warn", event, fields); },
  };
}

export const silentLogger: Logger = { info: () => undefined, warn: () => undefined };
