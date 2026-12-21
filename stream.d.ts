// Generated from the ZX01 image descriptor table.
export interface Sha256Stream {
  update: (arg0: number[]) => void;
  finish: () => number[];
  close: () => void;
}

export declare function createSha256(): Sha256Stream;
