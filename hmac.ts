import { native } from "ziran/host";

export const hmacSha1: (key: number[], message: number[]) => number[] | undefined =
  native("crypto.hmacSha1");

export const hmacSha256: (key: number[], message: number[]) => number[] | undefined =
  native("crypto.hmacSha256");

export const hmacSha512: (key: number[], message: number[]) => number[] | undefined =
  native("crypto.hmacSha512");
