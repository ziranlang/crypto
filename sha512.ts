import { native } from "ziran/host";

export const digestSha512: (input: number[]) => number[] | undefined =
  native("crypto.digestSha512");
