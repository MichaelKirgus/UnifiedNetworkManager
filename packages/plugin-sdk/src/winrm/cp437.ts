/**
 * CP437 (IBM PC code page) decoding for WinRM stream payloads.
 *
 * Windows shells may emit output in the console code page (default 437 on
 * en-US/Windows Server; 850/858 on others) instead of UTF-8. Node's Buffer
 * has no built-in cp437 decoder, so the high-half mapping (0x80-0xFF) is
 * embedded below.
 *
 * The table was generated from CPython's authoritative `cp437` codec
 * (`bytes([b]).decode('cp437')` for b in 0x80..0xFF) on 2026-12-19 — not
 * hand-transcribed. Low half (0x00-0x7F) is identical to ASCII.
 *
 * NOTE: the UNM plugin default is code page 65001 (UTF-8) everywhere —
 * see the spike design doc §4.2. cp437 decoding exists for parity with
 * pywinrm's default and for targets where `chcp 65001` cannot be assumed.
 */

/** Unicode code points for cp437 bytes 0x80..0xFF (index = byte - 0x80). */
const CP437_HIGH = [
  199, 252, 233, 226, 228, 224, 229, 231, 234, 235, 232, 239, 238, 236, 196, 197,
  201, 230, 198, 244, 246, 242, 251, 249, 255, 214, 220, 162, 163, 165, 8359, 402,
  225, 237, 243, 250, 241, 209, 170, 186, 191, 8976, 172, 189, 188, 161, 171, 187,
  9617, 9618, 9619, 9474, 9508, 9569, 9570, 9558, 9557, 9571, 9553, 9559, 9565, 9564,
  9563, 9488, 9492, 9524, 9516, 9500, 9472, 9532, 9566, 9567, 9562, 9556, 9577, 9574,
  9568, 9552, 9580, 9575, 9576, 9572, 9573, 9561, 9560, 9554, 9555, 9579, 9578, 9496,
  9484, 9608, 9604, 9612, 9616, 9600, 945, 223, 915, 960, 931, 963, 181, 964, 934,
  920, 937, 948, 8734, 966, 949, 8745, 8801, 177, 8805, 8804, 8992, 8993, 247, 8776,
  176, 8729, 183, 8730, 8319, 178, 9632, 160,
];

/**
 * Decode a raw byte stream from the given Windows code page.
 *
 * @param data      raw stdout/stderr bytes from a WinRM stream
 * @param codepage Windows code page number (437, 850, 65001, ...)
 */
export function decodeCp(data: Buffer, codepage: number): string {
  if (codepage === 65001) return data.toString('utf8');
  if (codepage === 437) {
    let out = '';
    for (let i = 0; i < data.length; i++) {
      const b = data[i];
      out += b < 0x80 ? String.fromCharCode(b) : String.fromCodePoint(CP437_HIGH[b - 0x80]);
    }
    return out;
  }
  // Unknown code page (850, 858, ...): fall back to UTF-8 with replacement
  // characters. The plugin sets WINRS_CODEPAGE=65001 on every shell, so this
  // path is only hit by hand-crafted requests.
  return data.toString('utf8');
}