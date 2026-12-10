import { native } from "ziran";

export const blake2b: (
  input: number[],
  size: number,
  key?: number[]
) => number[] | undefined = native("crypto.blake2b");
