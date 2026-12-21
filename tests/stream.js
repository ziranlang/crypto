import { createSha256 } from "../stream.c";
import { encodeHex } from "ziran/bytes/hex";

export function main() {
  const hash = createSha256();
  hash.update([97]);
  hash.update([98, 99]);
  if (
    encodeHex(hash.finish()) !==
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  ) {
    throw new Error("SHA-256 stream");
  }
  hash.close();
  print("PASS: JavaScript SHA-256 stream");
}
