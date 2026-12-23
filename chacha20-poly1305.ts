import { native } from "ziran";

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

/** Decrypts what `seal` made from the file `source` into `target`, or onto its end: up to
    64 MiB. False, with `target` as it was, for a message that was changed. */
export const openFile: (
  key: number[],
  nonce: number[],
  aad: number[],
  source: string,
  target: string,
  append?: boolean
) => boolean = native("crypto.openChacha20File");
