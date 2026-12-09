import { validBytes } from "../bytes/array";
import { bigEndianBytes, bigEndianWord, paddedMessage } from "./sha-padding";

const constants = [0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6];

function rotateLeft(value: number, count: number): number {
  return (value << count) | (value >>> (32 - count));
}

/** Compatibility digest for protocols that specifically require SHA-1. */
export function digestSha1(input: number[]): number[] | undefined {
  if (!validBytes(input)) {
    return undefined;
  }
  const bytes = paddedMessage(input, 64, 8);
  const hash = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
  const schedule: number[] = [];
  for (let at = 0; at < 80; at++) {
    schedule.push(0);
  }
  for (let at = 0; at < bytes.length; at += 64) {
    for (let i = 0; i < 16; i++) {
      schedule[i] = bigEndianWord(bytes, at + i * 4);
    }
    for (let i = 16; i < 80; i++) {
      schedule[i] = rotateLeft(
        schedule[i - 3] ^ schedule[i - 8] ^ schedule[i - 14] ^ schedule[i - 16],
        1
      );
    }
    let a = hash[0],
      b = hash[1],
      c = hash[2],
      d = hash[3],
      e = hash[4];
    for (let i = 0; i < 80; i++) {
      const section = Math.floor(i / 20);
      let mix = b ^ c ^ d;
      if (section === 0) {
        mix = (b & c) | (~b & d);
      } else if (section === 2) {
        mix = (b & c) | (b & d) | (c & d);
      }
      const next =
        (rotateLeft(a, 5) + mix + e + constants[section] + schedule[i]) >>> 0;
      e = d;
      d = c;
      c = rotateLeft(b, 30);
      b = a;
      a = next;
    }
    hash[0] = (hash[0] + a) >>> 0;
    hash[1] = (hash[1] + b) >>> 0;
    hash[2] = (hash[2] + c) >>> 0;
    hash[3] = (hash[3] + d) >>> 0;
    hash[4] = (hash[4] + e) >>> 0;
  }
  return bigEndianBytes(hash);
}
