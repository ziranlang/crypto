import { validBytes } from "../bytes/array";
import { digestSha1 } from "./sha1";
import { digestSha256 } from "./sha256";
import { digestSha512 } from "./sha512";

type Digest = (input: number[]) => number[] | undefined;

function hmac(
  key: number[],
  message: number[],
  block: number,
  digest: Digest
): number[] | undefined {
  if (!validBytes(key) || !validBytes(message)) {
    return undefined;
  }
  const shortened = key.length > block ? digest(key) : key;
  if (shortened === undefined) {
    return undefined;
  }
  const inner: number[] = [],
    outer: number[] = [];
  for (let i = 0; i < block; i++) {
    const byte = i < shortened.length ? shortened[i] : 0;
    inner.push(byte ^ 0x36);
    outer.push(byte ^ 0x5c);
  }
  for (let i = 0; i < message.length; i++) {
    inner.push(message[i]);
  }
  const hash = digest(inner);
  if (hash === undefined) {
    return undefined;
  }
  for (let i = 0; i < hash.length; i++) {
    outer.push(hash[i]);
  }
  return digest(outer);
}

export function hmacSha1(key: number[], message: number[]): number[] | undefined {
  return hmac(key, message, 64, digestSha1);
}

export function hmacSha256(key: number[], message: number[]): number[] | undefined {
  return hmac(key, message, 64, digestSha256);
}

export function hmacSha512(key: number[], message: number[]): number[] | undefined {
  return hmac(key, message, 128, digestSha512);
}
