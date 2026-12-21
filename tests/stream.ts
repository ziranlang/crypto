import { createSha256 } from "../stream.c";

function check(ok: boolean, message: string): void {
  if (!ok) {
    throw new Error(message);
  }
}

function hex(bytes: number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, "0")).join("");
}

function rejected(body: () => void): boolean {
  try {
    body();
    return false;
  } catch {
    return true;
  }
}

export function main(): void {
  const empty = createSha256();
  check(
    hex(empty.finish()) ===
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "empty"
  );
  check(
    rejected(() => empty.finish()) && rejected(() => empty.update([])),
    "finished stream"
  );
  empty.close();
  empty.close();
  const first = createSha256(),
    second = createSha256();
  const a = [97];
  first.update(a);
  a[0] = 0;
  check(
    rejected(() => first.update([98, -1])),
    "invalid byte"
  );
  check(
    rejected(() => first.update([256])),
    "oversized byte"
  );
  check(
    rejected(() => first.update([NaN])),
    "NaN byte"
  );
  check(
    rejected(() => first.update([1.5])),
    "fractional byte"
  );
  first.update([98]);
  second.update([97, 98, 99]);
  first.update([]);
  first.update([99]);
  const abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
  check(
    hex(first.finish()) === abc && hex(second.finish()) === abc,
    "independent/copied/invalid update"
  );
  const closed = createSha256();
  closed.update([1, 2]);
  closed.close();
  check(
    rejected(() => closed.update([3])) && rejected(() => closed.finish()),
    "explicit close"
  );
  print("PASS: SHA-256 stream ownership and standard vectors");
}
