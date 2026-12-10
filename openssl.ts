import { native } from "ziran";

export const openSslDecrypt: (
  text: string,
  passphrase: string,
  iterations: number
) => string | undefined = native("crypto.openSslDecrypt");
