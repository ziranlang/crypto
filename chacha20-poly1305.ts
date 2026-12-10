import { native } from "ziran/host";

// RFC 8439 ciphertext followed by its 16-byte tag. The caller supplies a unique
// nonce for each message under a key. No random generator or host is imported.
export const seal: (
  key: number[],
  nonce: number[],
  plain: number[],
  aad: number[]
) => number[] | undefined = native("crypto.sealChacha20");

export const open: (
  key: number[],
  nonce: number[],
  sealed: number[],
  aad: number[]
) => number[] | undefined = native("crypto.openChacha20");
