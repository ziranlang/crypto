import { native } from "ziran/host";

export const chacha20Block: (
  key: number[],
  nonce: number[],
  counter: number
) => number[] | undefined = native("crypto.chacha20Block");

// RFC 8439 IETF ChaCha20: 32-byte key, 12-byte nonce, 32-bit block counter.
export const chacha20: (
  key: number[],
  nonce: number[],
  counter: number,
  input: number[]
) => number[] | undefined = native("crypto.chacha20");

// HChaCha20 subkey derivation for XChaCha20: no feed-forward addition.
export const hchacha20: (key: number[], nonce: number[]) => number[] | undefined =
  native("crypto.hchacha20");
