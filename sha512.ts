import { native } from "ziran";

export const digestSha512: (input: number[]) => number[] | undefined =
  native("crypto.digestSha512");
