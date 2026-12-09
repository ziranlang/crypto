// SHA-1 and SHA-2 encode the message length as a big-endian bit count.
export function paddedMessage(input: number[], block: number, lengthBytes: number) {
  const bytes: number[] = [];
  for (let at = 0; at < input.length; at++) {
    bytes.push(input[at]);
  }
  bytes.push(0x80);
  while (bytes.length % block !== block - lengthBytes) {
    bytes.push(0);
  }
  for (let at = 8; at < lengthBytes; at++) {
    bytes.push(0);
  }
  const high = Math.floor(input.length / 0x20000000);
  const low = (input.length * 8) >>> 0;
  for (let shift = 24; shift >= 0; shift -= 8) {
    bytes.push((high >>> shift) & 0xff);
  }
  for (let shift = 24; shift >= 0; shift -= 8) {
    bytes.push((low >>> shift) & 0xff);
  }
  return bytes;
}

export function bigEndianWord(bytes: number[], offset: number): number {
  return (
    ((bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3]) >>>
    0
  );
}

export function bigEndianBytes(words: number[]): number[] {
  const bytes: number[] = [];
  for (let at = 0; at < words.length; at++) {
    for (let shift = 24; shift >= 0; shift -= 8) {
      bytes.push((words[at] >>> shift) & 0xff);
    }
  }
  return bytes;
}
