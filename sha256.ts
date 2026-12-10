import { native } from "ziran/host";

export const digestSha256: (bytes: number[]) => number[] | undefined =
  native("crypto.digestSha256");

export const sha256: (text: string) => string = native("crypto.sha256");
