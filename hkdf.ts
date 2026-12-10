import { native } from "ziran/host";

// RFC 5869 extract and expand. All buffers belong to the caller; no host binds.
export const hkdfSha256: (
  inputKey: number[],
  salt: number[],
  info: number[],
  length: number
) => number[] | undefined = native("crypto.hkdfSha256");
