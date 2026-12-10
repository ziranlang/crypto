import { native } from "ziran/host";

// The caller supplies a fresh 24-byte nonce. Ciphertext includes its 16-byte tag.
export const seal: (
  key: number[],
  nonce: number[],
  plain: number[],
  aad: number[]
) => number[] | undefined = native("crypto.sealXchacha20");

export const open: (
  key: number[],
  nonce: number[],
  sealed: number[],
  aad: number[]
) => number[] | undefined = native("crypto.openXchacha20");
