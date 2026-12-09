import { service } from "ziran/host";
import { parseJson } from "ziran";
import { isObject } from "../json/json";
import { validBytes } from "../bytes/array";
import { encodeHex, decodeHex, isHex } from "../bytes/hex";

export type Result =
  | { state: "started"; id: number }
  | { state: "pending" }
  | { state: "done"; bytes: number[] }
  | { state: "cancelled" }
  | { state: "error"; error: string };
const provider = service("crypto");

function integer(value: number, min: number, max: number): boolean {
  return value >= min && value <= max && Math.floor(value) === value;
}

function invoke(request: Record<string, unknown>): Result {
  const response = provider(JSON.stringify(request));
  if (response === undefined) {
    return { state: "error", error: "unavailable" };
  }
  if (response.length > 512) {
    return { state: "error", error: "protocol" };
  }
  const parsed = parseJson(response);
  if (parsed.ok && isObject(parsed.value)) {
    const v = parsed.value;
    if (
      v.state === "started" &&
      typeof v.id === "number" &&
      integer(v.id, 1, 2147483647)
    ) {
      return { state: "started", id: v.id };
    }
    if (v.state === "pending") {
      return { state: "pending" };
    }
    if (v.state === "cancelled") {
      return { state: "cancelled" };
    }
    if (v.state === "error" && typeof v.error === "string") {
      return { state: "error", error: v.error };
    }
    if (
      v.state === "done" &&
      typeof v.hex === "string" &&
      integer(v.hex.length / 2, 1, 64) &&
      isHex(v.hex, v.hex.length)
    ) {
      const bytes = decodeHex(v.hex);
      if (bytes !== undefined) {
        return { state: "done", bytes };
      }
    }
  }
  return { state: "error", error: "protocol" };
}
// PBKDF2-HMAC-SHA256. The host owns one asynchronous job at a time.
export function start(
  password: number[],
  salt: number[],
  iterations: number,
  length: number
): Result {
  if (
    password.length > 1024 ||
    salt.length > 4096 ||
    !validBytes(password) ||
    !validBytes(salt) ||
    !integer(iterations, 1, 1000000) ||
    !integer(length, 1, 64)
  ) {
    return { state: "error", error: "request" };
  }
  return invoke({
    op: "start",
    password: encodeHex(password),
    salt: encodeHex(salt),
    iterations,
    length
  });
}

export function poll(id: number): Result {
  return integer(id, 1, 2147483647)
    ? invoke({ op: "poll", id })
    : { state: "error", error: "request" };
}

export function cancel(id: number): Result {
  return integer(id, 1, 2147483647)
    ? invoke({ op: "cancel", id })
    : { state: "error", error: "request" };
}
