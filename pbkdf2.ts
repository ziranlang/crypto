import { native } from "ziran/host";

export type Result =
  | { state: "started"; id: number }
  | { state: "pending" }
  | { state: "done"; bytes: number[] }
  | { state: "cancelled" }
  | { state: "error"; error: string };

const create: () => {
  start: (
    password: number[],
    salt: number[],
    iterations: number,
    length: number
  ) => Result;
  poll: (id: number) => Result;
  cancel: (id: number) => Result;
} = native("crypto.pbkdf2");

const methods = create();
export const start = methods.start;
export const poll = methods.poll;
export const cancel = methods.cancel;
