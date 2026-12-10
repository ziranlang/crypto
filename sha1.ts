import { native } from "ziran";

export const digestSha1: (input: number[]) => number[] | undefined =
  native("crypto.digestSha1");
