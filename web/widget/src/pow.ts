/**
 * Memory-bound proof-of-work (Argon2id via widget-pq.wasm).
 *
 * Protocol v3:
 *   ticket: password = "verity-ticket-v3:" + ticket
 *   pow:    password = "verity-pow-v3:" + challenge + ":" + session + ":" + expires_at
 * salt is base64url; m_kib/time/threads come from the server payload; output is
 * 32 bytes, and the decimal big-endian uint64 of the first 8 bytes is the answer.
 *
 * The worker source is kept as a plain JS string so it can be loaded from a
 * Blob URL; it only runs the Argon2id wasm solver. The main-thread path caches the
 * compiled WebAssembly module per wasm URL and instantiates per solve.
 */
export interface PqParams {
  password: string;
  salt: string;
  m_kib: number;
  time: number;
  threads: number;
}

const WASM_PAGE = 65536;
const WASM_HEADROOM = 2 * 1024 * 1024;

const moduleCache = new Map<string, Promise<WebAssembly.Module>>();

export class PqUnavailableError extends Error {
  constructor() {
    super("WebAssembly unavailable");
  }
}

function utf8Bytes(s: string): Uint8Array {
  if (typeof TextEncoder !== "undefined") return new TextEncoder().encode(s);
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    let c = s.charCodeAt(i);
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      const c2 = s.charCodeAt(++i);
      const cp = 0x10000 + ((c & 0x3ff) << 10) + (c2 & 0x3ff);
      out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
    } else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return new Uint8Array(out);
}

export function decodeSalt(s: string): Uint8Array | null {
  if (typeof s !== "string" || !s || s.length > 128 || !/^[A-Za-z0-9_-]+={0,2}$/.test(s)) return null;
  try {
    let b = s.replace(/-/g, "+").replace(/_/g, "/");
    const pad = b.length % 4;
    if (pad === 1) return null;
    if (pad) b += pad === 2 ? "==" : "=";
    const bin = typeof atob === "function" ? atob(b) : "";
    if (!bin) return null;
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/** Validate salt + Argon2 cost parameters from a ticket or pow payload. */
export function normalizePqParams(
  salt: unknown,
  mKib: unknown,
  time: unknown,
  threads: unknown
): { salt: string; m_kib: number; time: number; threads: number } | null {
  if (typeof salt !== "string") return null;
  const s = salt.trim();
  const bytes = decodeSalt(s);
  if (!bytes || bytes.length < 8 || bytes.length > 64) return null;
  const m = Number(mKib);
  const t = Number(time);
  const p = Number(threads);
  if (!Number.isInteger(m) || !Number.isInteger(t) || !Number.isInteger(p)) return null;
  if (m < 8 || m > 1024 * 1024 || t < 1 || t > 64 || p < 1 || p > 32) return null;
  if (m < 8 * p) return null;
  return { salt: s, m_kib: m, time: t, threads: p };
}

/** Resolve the wasm URL relative to the actual widget script URL; fall back to apiBase. */
export function resolvePqWasmUrl(scriptUrl: string, apiRoot: string): string {
  if (scriptUrl) {
    try {
      return new URL("widget-pq.wasm", scriptUrl).href;
    } catch {
      /* ignore */
    }
  }
  const base = (apiRoot || "").replace(/\/+$/, "");
  return base + "/widget-pq.wasm";
}

export function loadPqModule(wasmUrl: string): Promise<WebAssembly.Module> {
  if (typeof WebAssembly === "undefined" || typeof WebAssembly.compile !== "function") {
    return Promise.reject(new PqUnavailableError());
  }
  let p = moduleCache.get(wasmUrl);
  if (!p) {
    p = fetch(wasmUrl, { method: "GET", credentials: "omit", mode: "cors", cache: "force-cache" })
      .then((res) => {
        if (!res || !res.ok) throw new Error("wasm fetch failed");
        return res.arrayBuffer();
      })
      .then((buf) => WebAssembly.compile(buf));
    moduleCache.set(wasmUrl, p);
    p.catch(() => {
      if (moduleCache.get(wasmUrl) === p) moduleCache.delete(wasmUrl);
    });
  }
  return p;
}

function decimalFirst8(bytes: Uint8Array): string {
  let v = BigInt(0);
  for (let i = 0; i < 8; i++) v = (v << BigInt(8)) | BigInt(bytes[i]);
  return v.toString(10);
}

function runPqInstance(exports: any, params: PqParams): string {
  const salt = decodeSalt(params.salt);
  if (!salt) throw new Error("invalid salt");
  const needBytes = params.m_kib * 1024 + WASM_HEADROOM;
  const curPages = Math.floor(exports.memory.buffer.byteLength / WASM_PAGE);
  const needPages = Math.ceil(needBytes / WASM_PAGE);
  if (needPages > curPages) exports.memory.grow(needPages - curPages);
  const password = utf8Bytes(params.password);
  exports.pq_reset();
  const pwPtr = exports.pq_alloc(password.length);
  const saltPtr = exports.pq_alloc(salt.length);
  const outPtr = exports.pq_alloc(32);
  const mem = new Uint8Array(exports.memory.buffer);
  mem.set(password, pwPtr);
  mem.set(salt, saltPtr);
  const rc = exports.pq_argon2id(pwPtr, password.length, saltPtr, salt.length, params.m_kib, params.time, params.threads, outPtr, 32);
  if (rc !== 0) throw new Error("argon2id failed: " + rc);
  return decimalFirst8(new Uint8Array(exports.memory.buffer, outPtr, 32));
}

/** Solve on the main thread with the shared compiled module cache. */
export async function solvePq(params: PqParams, wasmUrl: string): Promise<string> {
  const mod = await loadPqModule(wasmUrl);
  const inst = new WebAssembly.Instance(mod);
  return runPqInstance((inst as any).exports, params);
}

/** Blob-Worker source; Argon2id wasm solver only. */
export const POW_WORKER_SRC = `(function(){
var MODULES={};
function b64url(s){
  try{
    var b=s.replace(/-/g,"+").replace(/_/g,"/");
    var pad=b.length%4; if(pad===1)return null; if(pad)b+=pad===2?"==":"=";
    var bin=atob(b); var out=new Uint8Array(bin.length);
    for(var i=0;i<bin.length;i++)out[i]=bin.charCodeAt(i);
    return out;
  }catch(e){return null;}
}
function utf8(s){
  if(typeof TextEncoder!=="undefined")return new TextEncoder().encode(s);
  var out=[],i,c;
  for(i=0;i<s.length;i++){c=s.charCodeAt(i);if(c<128)out.push(c);else if(c<2048)out.push(192|(c>>6),128|(c&63));else out.push(224|(c>>12),128|((c>>6)&63),128|(c&63));}
  return new Uint8Array(out);
}
function decimal(bytes){
  var v=BigInt(0);for(var i=0;i<8;i++)v=(v<<BigInt(8))|BigInt(bytes[i]);
  return v.toString(10);
}
function solve(ex,d){
  var salt=b64url(String(d.salt||"")); if(!salt||!salt.length)throw new Error("salt");
  var pages=Math.floor(ex.memory.buffer.byteLength/65536);
  var need=Math.ceil((d.m_kib*1024+2097152)/65536);
  if(need>pages)ex.memory.grow(need-pages);
  var pw=utf8(String(d.password||""));
  ex.pq_reset();
  var pp=ex.pq_alloc(pw.length), sp=ex.pq_alloc(salt.length), op=ex.pq_alloc(32);
  var mem=new Uint8Array(ex.memory.buffer);
  mem.set(pw,pp);mem.set(salt,sp);
  var rc=ex.pq_argon2id(pp,pw.length,sp,salt.length,d.m_kib,d.time,d.threads,op,32);
  if(rc!==0)throw new Error("argon2");
  return decimal(new Uint8Array(ex.memory.buffer,op,32));
}
self.onmessage=function(ev){
  var d=ev.data||{};
  if(typeof WebAssembly==="undefined"||typeof WebAssembly.compile!=="function"||typeof WebAssembly.instantiate!=="function"){
    self.postMessage({error:"unavailable"});return;
  }
  var p=MODULES[d.wasmUrl];
  if(!p){
    p=fetch(d.wasmUrl,{credentials:"omit",mode:"cors"}).then(function(r){if(!r||!r.ok)throw new Error("wasm fetch");return r.arrayBuffer();}).then(function(b){return WebAssembly.compile(b);});
    MODULES[d.wasmUrl]=p;
  }
  p.then(function(mod){return WebAssembly.instantiate(mod);}).then(function(res){
    var ex=(res&&res.exports)||res;
    self.postMessage({answer:solve(ex,d)});
  }).catch(function(){
    delete MODULES[d.wasmUrl];
    if(typeof WebAssembly==="undefined"||typeof WebAssembly.compile!=="function"||typeof WebAssembly.instantiate!=="function")self.postMessage({error:"unavailable"});
    else self.postMessage({error:"failed"});
  });
};
})();`;
