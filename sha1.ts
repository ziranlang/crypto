import { native } from "ziran/host";

export const digestSha1: (input: number[]) => number[] | undefined =
  native("crypto.digestSha1");
