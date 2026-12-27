// Node-side Argon2id helper for mock server / test expectations (real WASM runs in the widget).
import crypto from "node:crypto";

export const TEST_SALT = Buffer.from("0123456789abcdef").toString("base64url");

export function pqAnswer({ password, salt, m_kib = 64, time = 1, threads = 1 }) {
  const out = crypto.argon2Sync("argon2id", {
    message: Buffer.from(String(password), "utf8"),
    nonce: Buffer.from(String(salt), "base64url"),
    parallelism: Number(threads),
    tagLength: 32,
    memory: Number(m_kib),
    passes: Number(time),
  });
  return out.readBigUInt64BE(0).toString(10);
}

export function powPassword(payload) {
  return `verity-pow-v3:${payload.challenge}:${payload.session}:${payload.expires_at}`;
}

export function ticketNonce(payload, ticket) {
  return pqAnswer({ password: "verity-ticket-v3:" + ticket, salt: payload.salt, m_kib: payload.m_kib, time: payload.time, threads: payload.threads });
}
