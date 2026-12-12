/**
 * CA.exe CRC & Checksum primitives (verified against 0x668DE0..0x668F90 & 0x658610):
 * - CCRC32: MSB-first (non-reflected), poly 0x04C11DB7, init = key, NO final XOR
 * - CCRC8:  MSB-first, poly 0x07 (0x107), init = key & 0xFF
 * - Adler32: standard zlib Adler-32 starting from initial value (0 for ssi1/SmartStream)
 */

const CRC32_TABLE = new Uint32Array(256);
for (let c = 0; c < 256; c++) {
  let a = (c << 24) >>> 0;
  for (let i = 0; i < 8; i++) {
    a = (a & 0x80000000) !== 0 ? (((a << 1) ^ 0x04c11db7) >>> 0) : ((a << 1) >>> 0);
  }
  CRC32_TABLE[c] = a;
}

const CRC8_TABLE = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  let a = c;
  for (let i = 0; i < 8; i++) {
    a = (a & 0x80) !== 0 ? (((a << 1) ^ 0x107) & 0xff) : ((a << 1) & 0xff);
  }
  CRC8_TABLE[c] = a;
}

export function ccrc32(init: number, data: Uint8Array): number {
  let crc = init >>> 0;
  for (let i = 0; i < data.length; i++) {
    const b = data[i]!;
    crc = ((crc << 8) ^ CRC32_TABLE[((crc >>> 24) ^ b) & 0xff]!) >>> 0;
  }
  return crc >>> 0;
}

export function ccrc8(init: number, data: Uint8Array, start = 0, end = data.length): number {
  let crc = init & 0xff;
  for (let i = start; i < end; i++) {
    crc = CRC8_TABLE[crc ^ data[i]!]!;
  }
  return crc;
}

export function adler32(data: Uint8Array, init = 0): number {
  let s1 = init & 0xffff;
  let s2 = (init >>> 16) & 0xffff;
  const MOD = 65521;
  for (let i = 0; i < data.length; i++) {
    s1 = (s1 + data[i]!) % MOD;
    s2 = (s2 + s1) % MOD;
  }
  return ((s2 << 16) | s1) >>> 0;
}
