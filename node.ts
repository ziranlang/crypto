import { native, randomId } from "ziran";
import type { Buffer, BufferEncoding } from "../bytes/buffer";
import { zx_crypto_node } from "./node.c";

export interface Hash {
  update(data: string | Uint8Array, inputEncoding?: BufferEncoding): Hash;
  digest: {
    (): Buffer;
    (encoding: BufferEncoding): string;
  };
}

interface Crypto {
  randomBytes(size: number): Buffer;
  randomUUID(): string;
  createHash(algorithm: string): Hash;
}

const crypto = zx_crypto_node({
  random: randomId,
  digests: {
    sha1: native("crypto.digestSha1"),
    sha256: native("crypto.digestSha256"),
    sha512: native("crypto.digestSha512")
  }
}) as Crypto;

export const randomBytes = crypto.randomBytes;
export const randomUUID = crypto.randomUUID;
export const createHash = crypto.createHash;
