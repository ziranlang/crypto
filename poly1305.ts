import { native } from "ziran/host";

// One-time authenticator. Use a fresh key for every message, as AEAD does.
export const poly1305: (key: number[], message: number[]) => number[] | undefined =
  native("crypto.poly1305");
