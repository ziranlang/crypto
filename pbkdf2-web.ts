type Response =
  | { state: "started"; id: number }
  | { state: "pending" | "cancelled" }
  | { state: "done"; hex: string }
  | { state: "error"; error: string };

interface Job {
  id: number;
  cancelled: boolean;
  finished: boolean;
  response?: Response;
}

function error(error: string): Response {
  return { state: "error", error };
}

function integer(value: unknown, min: number, max: number): value is number {
  return (
    typeof value === "number" && Number.isInteger(value) && value >= min && value <= max
  );
}

function bytes(value: unknown, maximum: number): Uint8Array<ArrayBuffer> | undefined {
  if (
    typeof value !== "string" ||
    !integer(value.length / 2, 0, maximum) ||
    !/^[a-f0-9]*$/i.test(value)
  ) {
    return undefined;
  }
  const output = new Uint8Array(value.length / 2);
  for (let at = 0; at < output.length; at++) {
    output[at] = Number.parseInt(value.slice(2 * at, 2 * at + 2), 16);
  }
  return output;
}

async function derive(
  job: Job,
  password: Uint8Array<ArrayBuffer>,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number,
  length: number
) {
  let output: Uint8Array | undefined;
  try {
    const key = await crypto.subtle.importKey("raw", password, "PBKDF2", false, [
      "deriveBits"
    ]);
    password.fill(0);
    if (job.cancelled) {
      return;
    }
    output = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
        key,
        length * 8
      )
    );
    if (!job.cancelled) {
      let hex = "";
      for (const byte of output) {
        hex += byte.toString(16).padStart(2, "0");
      }
      job.response = { state: "done", hex };
    }
  } catch {
    if (!job.cancelled) {
      job.response = error("crypto");
    }
  } finally {
    password.fill(0);
    salt.fill(0);
    output?.fill(0);
    job.finished = true;
  }
}

export function prepare() {
  let job: Job | undefined;
  let next = 0;
  let disposed = false;
  function request(text: string): Response {
    if (disposed || !globalThis.crypto?.subtle) {
      return error("unavailable");
    }
    if (typeof text !== "string" || text.length > 10400) {
      return error("request");
    }
    let query: Record<string, unknown>;
    try {
      const decoded: unknown = JSON.parse(text);
      if (!decoded || typeof decoded !== "object" || Array.isArray(decoded)) {
        return error("request");
      }
      query = decoded as Record<string, unknown>;
    } catch {
      return error("request");
    }
    if (query.op === "start") {
      if (!integer(query.iterations, 1, 1_000_000) || !integer(query.length, 1, 64)) {
        return error("request");
      }
      if (job?.cancelled && job.finished) {
        job = undefined;
      }
      if (job || next >= 2147483647) {
        return error("busy");
      }
      const password = bytes(query.password, 1024);
      const salt = bytes(query.salt, 4096);
      if (!password || !salt) {
        password?.fill(0);
        salt?.fill(0);
        return error("request");
      }
      job = { id: ++next, cancelled: false, finished: false };
      void derive(job, password, salt, query.iterations, query.length);
      return { state: "started", id: job.id };
    }
    if (
      (query.op !== "poll" && query.op !== "cancel") ||
      !integer(query.id, 1, 2147483647)
    ) {
      return error("request");
    }
    if (!job || job.cancelled || job.id !== query.id) {
      return error("unknown");
    }
    if (query.op === "cancel") {
      job.cancelled = true;
      job.response = undefined;
      return { state: "cancelled" };
    }
    if (!job.finished) {
      return { state: "pending" };
    }
    const result = job.response ?? error("crypto");
    job = undefined;
    return result;
  }
  return {
    call: (text: string) => JSON.stringify(request(text)),
    dispose: () => {
      disposed = true;
      if (job) {
        job.cancelled = true;
        job.response = undefined;
      }
    }
  };
}
