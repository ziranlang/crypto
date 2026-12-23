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

/** What `seal` made, in a file of at most 64 MiB. */
export interface SealedFile {
  key: number[];
  nonce: number[];
  aad: number[];
  source: string;
}

/** Decrypts the parts one after the other into the file `target`. False, with `target` as
    it was, when a part was changed or cut, or the disk is full. */
export const openFiles: (parts: SealedFile[], target: string) => boolean = native(
  "crypto.openChacha20Files"
);
