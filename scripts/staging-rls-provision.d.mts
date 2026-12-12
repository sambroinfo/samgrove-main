export function buildPgScramSha256Verifier(
  password: string,
  saltBytes?: Buffer,
  iterations?: number
): string;

export function isCliEntrypoint(
  metaUrl: string,
  argvPath: string | undefined
): boolean;
