import { validBytes } from "../bytes/array";
import { bigEndianBytes, bigEndianWord, paddedMessage } from "./sha-padding";

// SHA-512 round constants from RFC 6234, high limb then low limb.
const constants = [
  0x428a2f98, 0xd728ae22, 0x71374491, 0x23ef65cd, 0xb5c0fbcf, 0xec4d3b2f, 0xe9b5dba5,
  0x8189dbbc, 0x3956c25b, 0xf348b538, 0x59f111f1, 0xb605d019, 0x923f82a4, 0xaf194f9b,
  0xab1c5ed5, 0xda6d8118, 0xd807aa98, 0xa3030242, 0x12835b01, 0x45706fbe, 0x243185be,
  0x4ee4b28c, 0x550c7dc3, 0xd5ffb4e2, 0x72be5d74, 0xf27b896f, 0x80deb1fe, 0x3b1696b1,
  0x9bdc06a7, 0x25c71235, 0xc19bf174, 0xcf692694, 0xe49b69c1, 0x9ef14ad2, 0xefbe4786,
  0x384f25e3, 0x0fc19dc6, 0x8b8cd5b5, 0x240ca1cc, 0x77ac9c65, 0x2de92c6f, 0x592b0275,
  0x4a7484aa, 0x6ea6e483, 0x5cb0a9dc, 0xbd41fbd4, 0x76f988da, 0x831153b5, 0x983e5152,
  0xee66dfab, 0xa831c66d, 0x2db43210, 0xb00327c8, 0x98fb213f, 0xbf597fc7, 0xbeef0ee4,
  0xc6e00bf3, 0x3da88fc2, 0xd5a79147, 0x930aa725, 0x06ca6351, 0xe003826f, 0x14292967,
  0x0a0e6e70, 0x27b70a85, 0x46d22ffc, 0x2e1b2138, 0x5c26c926, 0x4d2c6dfc, 0x5ac42aed,
  0x53380d13, 0x9d95b3df, 0x650a7354, 0x8baf63de, 0x766a0abb, 0x3c77b2a8, 0x81c2c92e,
  0x47edaee6, 0x92722c85, 0x1482353b, 0xa2bfe8a1, 0x4cf10364, 0xa81a664b, 0xbc423001,
  0xc24b8b70, 0xd0f89791, 0xc76c51a3, 0x0654be30, 0xd192e819, 0xd6ef5218, 0xd6990624,
  0x5565a910, 0xf40e3585, 0x5771202a, 0x106aa070, 0x32bbd1b8, 0x19a4c116, 0xb8d2d0c8,
  0x1e376c08, 0x5141ab53, 0x2748774c, 0xdf8eeb99, 0x34b0bcb5, 0xe19b48a8, 0x391c0cb3,
  0xc5c95a63, 0x4ed8aa4a, 0xe3418acb, 0x5b9cca4f, 0x7763e373, 0x682e6ff3, 0xd6b2b8a3,
  0x748f82ee, 0x5defb2fc, 0x78a5636f, 0x43172f60, 0x84c87814, 0xa1f0ab72, 0x8cc70208,
  0x1a6439ec, 0x90befffa, 0x23631e28, 0xa4506ceb, 0xde82bde9, 0xbef9a3f7, 0xb2c67915,
  0xc67178f2, 0xe372532b, 0xca273ece, 0xea26619c, 0xd186b8c7, 0x21c0c207, 0xeada7dd6,
  0xcde0eb1e, 0xf57d4f7f, 0xee6ed178, 0x06f067aa, 0x72176fba, 0x0a637dc5, 0xa2c898a6,
  0x113f9804, 0xbef90dae, 0x1b710b35, 0x131c471b, 0x28db77f5, 0x23047d84, 0x32caab7b,
  0x40c72493, 0x3c9ebe0a, 0x15c9bebc, 0x431d67c4, 0x9c100d4c, 0x4cc5d4be, 0xcb3e42b6,
  0x597f299c, 0xfc657e2a, 0x5fcb6fab, 0x3ad6faec, 0x6c44198c, 0x4a475817
];

const initial = [
  0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b, 0x3c6ef372, 0xfe94f82b, 0xa54ff53a,
  0x5f1d36f1, 0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f, 0x1f83d9ab, 0xfb41bd6b,
  0x5be0cd19, 0x137e2179
];
const limbSize = 0x100000000;

function rotate(first: number, second: number, count: number): number {
  return (first >>> count) | (second << (32 - count));
}

function scheduleBlock(schedule: number[], bytes: number[], offset: number): void {
  for (let at = 0; at < 32; at++) {
    schedule[at] = bigEndianWord(bytes, offset + at * 4);
  }
  for (let at = 32; at < 160; at += 2) {
    const aHigh = schedule[at - 30];
    const aLow = schedule[at - 29];
    const bHigh = schedule[at - 4];
    const bLow = schedule[at - 3];
    const s0High = rotate(aHigh, aLow, 1) ^ rotate(aHigh, aLow, 8) ^ (aHigh >>> 7);
    const s0Low =
      rotate(aLow, aHigh, 1) ^ rotate(aLow, aHigh, 8) ^ rotate(aLow, aHigh, 7);
    const s1High = rotate(bHigh, bLow, 19) ^ rotate(bLow, bHigh, 29) ^ (bHigh >>> 6);
    const s1Low =
      rotate(bLow, bHigh, 19) ^ rotate(bHigh, bLow, 29) ^ rotate(bLow, bHigh, 6);
    const low = schedule[at - 31] + (s0Low >>> 0) + schedule[at - 13] + (s1Low >>> 0);
    schedule[at] =
      (schedule[at - 32] +
        s0High +
        schedule[at - 14] +
        s1High +
        Math.floor(low / limbSize)) >>>
      0;
    schedule[at + 1] = low >>> 0;
  }
}

function compress(hash: number[], schedule: number[]): void {
  const v = hash.map((word) => word);
  for (let at = 0; at < 160; at += 2) {
    const aHigh = v[0],
      aLow = v[1],
      bHigh = v[2],
      bLow = v[3];
    const cHigh = v[4],
      cLow = v[5],
      dHigh = v[6],
      dLow = v[7];
    const eHigh = v[8],
      eLow = v[9],
      fHigh = v[10],
      fLow = v[11];
    const gHigh = v[12],
      gLow = v[13],
      hHigh = v[14],
      hLow = v[15];
    const chooseHigh = (eHigh & fHigh) ^ (~eHigh & gHigh);
    const chooseLow = (eLow & fLow) ^ (~eLow & gLow);
    const majorityHigh = (aHigh & bHigh) ^ (aHigh & cHigh) ^ (bHigh & cHigh);
    const majorityLow = (aLow & bLow) ^ (aLow & cLow) ^ (bLow & cLow);
    const s0High =
      rotate(aHigh, aLow, 28) ^ rotate(aLow, aHigh, 2) ^ rotate(aLow, aHigh, 7);
    const s0Low =
      rotate(aLow, aHigh, 28) ^ rotate(aHigh, aLow, 2) ^ rotate(aHigh, aLow, 7);
    const s1High =
      rotate(eHigh, eLow, 14) ^ rotate(eHigh, eLow, 18) ^ rotate(eLow, eHigh, 9);
    const s1Low =
      rotate(eLow, eHigh, 14) ^ rotate(eLow, eHigh, 18) ^ rotate(eHigh, eLow, 9);
    const firstLow =
      hLow + (s1Low >>> 0) + (chooseLow >>> 0) + constants[at + 1] + schedule[at + 1];
    const firstHigh =
      hHigh +
      s1High +
      chooseHigh +
      constants[at] +
      schedule[at] +
      Math.floor(firstLow / limbSize);
    for (let word = 15; word >= 2; word--) {
      v[word] = v[word - 2];
    }
    const e = dLow + (firstLow >>> 0);
    v[8] = (dHigh + firstHigh + Math.floor(e / limbSize)) >>> 0;
    v[9] = e >>> 0;
    const a = (firstLow >>> 0) + (s0Low >>> 0) + (majorityLow >>> 0);
    v[0] = (firstHigh + s0High + majorityHigh + Math.floor(a / limbSize)) >>> 0;
    v[1] = a >>> 0;
  }
  for (let at = 0; at < hash.length; at += 2) {
    const low = hash[at + 1] + v[at + 1];
    hash[at] = (hash[at] + v[at] + Math.floor(low / limbSize)) >>> 0;
    hash[at + 1] = low >>> 0;
  }
}

export function digestSha512(input: number[]): number[] | undefined {
  if (!validBytes(input)) {
    return undefined;
  }
  const bytes = paddedMessage(input, 128, 16);
  const hash = initial.map((word) => word);
  const schedule: number[] = [];
  for (let at = 0; at < 160; at++) {
    schedule.push(0);
  }
  for (let offset = 0; offset < bytes.length; offset += 128) {
    scheduleBlock(schedule, bytes, offset);
    compress(hash, schedule);
  }
  return bigEndianBytes(hash);
}
