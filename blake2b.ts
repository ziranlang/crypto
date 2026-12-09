import { validBytes } from "../bytes/array";

// RFC 7693. Each 64-bit word occupies a low and high 32-bit limb.
const seed = [
  0xf3bcc908, 0x6a09e667, 0x84caa73b, 0xbb67ae85, 0xfe94f82b, 0x3c6ef372, 0x5f1d36f1,
  0xa54ff53a, 0xade682d1, 0x510e527f, 0x2b3e6c1f, 0x9b05688c, 0xfb41bd6b, 0x1f83d9ab,
  0x137e2179, 0x5be0cd19
];
const permutations = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]
];
const rotations = [
  [0, 4, 8, 12],
  [1, 5, 9, 13],
  [2, 6, 10, 14],
  [3, 7, 11, 15],
  [0, 5, 10, 15],
  [1, 6, 11, 12],
  [2, 7, 8, 13],
  [3, 4, 9, 14]
];
const limbSize = 4294967296;

function add(v: number[], at: number, low: number, high: number) {
  const sum = v[at] + low;
  v[at] = sum >>> 0;
  v[at + 1] = (v[at + 1] + high + Math.floor(sum / limbSize)) >>> 0;
}

function rotateXor(v: number[], at: number, other: number, count: number) {
  let low = v[at] ^ v[other],
    high = v[at + 1] ^ v[other + 1];
  if (count === 32) {
    v[at] = high >>> 0;
    v[at + 1] = low >>> 0;
    return;
  }
  if (count > 32) {
    const next = low;
    low = high;
    high = next;
    count -= 32;
  }
  v[at] = ((low >>> count) | (high << (32 - count))) >>> 0;
  v[at + 1] = ((high >>> count) | (low << (32 - count))) >>> 0;
}

function mix(v: number[], lanes: number[], block: number[], x: number, y: number) {
  const a = 2 * lanes[0],
    b = 2 * lanes[1],
    c = 2 * lanes[2],
    d = 2 * lanes[3];
  add(v, a, v[b] + block[x], v[b + 1] + block[x + 1]);
  rotateXor(v, d, a, 32);
  add(v, c, v[d], v[d + 1]);
  rotateXor(v, b, c, 24);
  add(v, a, v[b] + block[y], v[b + 1] + block[y + 1]);
  rotateXor(v, d, a, 16);
  add(v, c, v[d], v[d + 1]);
  rotateXor(v, b, c, 63);
}

function compress(hash: number[], block: number[], bytes: number, last: boolean) {
  const v = hash.map((word) => word);
  for (let at = 0; at < seed.length; at++) {
    v.push(seed[at]);
  }
  v[24] = (v[24] ^ (bytes >>> 0)) >>> 0;
  v[25] = (v[25] ^ Math.floor(bytes / limbSize)) >>> 0;
  if (last) {
    v[28] = ~v[28] >>> 0;
    v[29] = ~v[29] >>> 0;
  }
  for (let round = 0; round < 12; round++) {
    const order = permutations[round % 10];
    for (let at = 0; at < rotations.length; at++) {
      mix(v, rotations[at], block, 2 * order[2 * at], 2 * order[2 * at + 1]);
    }
  }
  for (let at = 0; at < hash.length; at++) {
    hash[at] = (hash[at] ^ v[at] ^ v[at + hash.length]) >>> 0;
  }
}

export function blake2b(
  input: number[],
  size: number,
  key: number[] = []
): number[] | undefined {
  if (
    size < 1 ||
    size > 64 ||
    Math.floor(size) !== size ||
    key.length > 64 ||
    !validBytes(input) ||
    !validBytes(key)
  ) {
    return undefined;
  }
  const hash = seed.map((word) => word);
  hash[0] = (hash[0] ^ (0x01010000 | (key.length << 8) | size)) >>> 0;
  const prefix = key.length === 0 ? 0 : 128;
  const length = prefix + input.length;
  const block: number[] = [];
  for (let at = 0; at < 32; at++) {
    block.push(0);
  }
  let offset = 0;
  while (true) {
    for (let word = 0; word < 32; word++) {
      let limb = 0;
      for (let byte = 0; byte < 4; byte++) {
        const index = offset + word * 4 + byte;
        let value = 0;
        if (index < prefix) {
          value = index < key.length ? key[index] : 0;
        } else if (index < length) {
          value = input[index - prefix];
        }
        limb |= value << (8 * byte);
      }
      block[word] = limb >>> 0;
    }
    const end = Math.min(offset + 128, length);
    compress(hash, block, end, end === length);
    if (end === length) {
      break;
    }
    offset = end;
  }
  const output: number[] = [];
  for (let at = 0; at < size; at++) {
    output.push((hash[Math.floor(at / 4)] >>> (8 * (at % 4))) & 255);
  }
  return output;
}
