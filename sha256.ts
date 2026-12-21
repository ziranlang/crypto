import { native } from "ziran";

export { createSha256 } from "./stream.c";
export type { Sha256Stream } from "./stream.c";

export const digestSha256: (bytes: number[]) => number[] | undefined =
  native("crypto.digestSha256");

export const sha256: (text: string) => string = native("crypto.sha256");
