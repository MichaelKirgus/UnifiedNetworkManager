/**
 * Minimal type surface for `unzipper` (no @types package is published that
 * matches the API we use). Only what src/utils/geoIp.ts touches.
 */
declare module 'unzipper' {
  export interface ZipFileEntry {
    path: string;
    /** Present in some versions only ('File'/'Directory') — undefined in 0.12.x; don't rely on it. */
    type?: string;
    size?: number;
    /** Reads the full (decompressed) entry into memory — fine for GeoIP CSV members (<100 MiB). */
    buffer(): Promise<Buffer>;
  }

  export namespace Open {
    function file(path: string): Promise<{ files: ZipFileEntry[] }>;
  }
}
