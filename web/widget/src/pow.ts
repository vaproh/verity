/**
 * Proof-of-work worker source. Kept as a plain JS string so it can be turned
 * into a Blob URL without a separate build artifact. Pure-JS SHA-256 is much
 * faster than WebCrypto's async digest for millions of small hashes.
 * Message in: {challenge, session, expires_at, difficulty}
 * Messages out: {progress, attempts} and then {nonce} or {error}.
 */
export const POW_WORKER_SRC = `(function(){
var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
function rotr(x,n){return (x>>>n)|(x<<(32-n));}
function digest(str){
  var bytes=[],i,l=str.length;
  for(i=0;i<l;i++)bytes.push(str.charCodeAt(i)&255);
  bytes.push(128);
  while(bytes.length%64!==56)bytes.push(0);
  var bits=l*8,hi=Math.floor(bits/4294967296),lo=bits>>>0;
  bytes.push((hi>>>24)&255,(hi>>>16)&255,(hi>>>8)&255,hi&255,(lo>>>24)&255,(lo>>>16)&255,(lo>>>8)&255,lo&255);
  var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  var W=new Array(64);
  for(var off=0;off<bytes.length;off+=64){
    for(i=0;i<16;i++){var j=off+i*4;W[i]=((bytes[j]<<24)|(bytes[j+1]<<16)|(bytes[j+2]<<8)|bytes[j+3])|0;}
    for(i=16;i<64;i++){
      var x=W[i-15],y=W[i-2];
      var s0=rotr(x,7)^rotr(x,18)^(x>>>3);
      var s1=rotr(y,17)^rotr(y,19)^(y>>>10);
      W[i]=(W[i-16]+s0+W[i-7]+s1)|0;
    }
    var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
    for(i=0;i<64;i++){
      var S1=rotr(e,6)^rotr(e,11)^rotr(e,25);
      var ch=(e&f)^(~e&g);
      var t1=(h+S1+ch+K[i]+W[i])|0;
      var S0=rotr(a,2)^rotr(a,13)^rotr(a,22);
      var maj=(a&b)^(a&c)^(b&c);
      var t2=(S0+maj)|0;
      h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;
    }
    H[0]=(H[0]+a)|0;H[1]=(H[1]+b)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+d)|0;
    H[4]=(H[4]+e)|0;H[5]=(H[5]+f)|0;H[6]=(H[6]+g)|0;H[7]=(H[7]+h)|0;
  }
  return H;
}
self.onmessage=function(ev){
  var d=ev.data||{};
  var diff,prefix;
  if(d.mode==="ticket"){
    diff=Math.max(0,Math.min(26,Math.floor(Number(d.difficulty)||0)));
    prefix="verity-ticket-v1:"+String(d.ticket||"")+":";
  }else{
    var ch=String(d.challenge||""),ses=String(d.session||""),exp=String(d.expires_at||"");
    diff=Math.max(0,Math.min(64,Math.floor(Number(d.difficulty)||0)));
    prefix="verity-pow-v1:"+ch+":"+ses+":"+exp+":";
  }
  var full=Math.floor(diff/32),rem=diff%32,mask=rem?((0xffffffff<<(32-rem))|0):0;
  var n=0,chunk=4096;
  var total=Math.pow(2,diff);
  function ok(H){
    for(var k=0;k<full;k++)if(H[k]!==0)return false;
    if(rem&&((H[full]&mask)!==0))return false;
    return true;
  }
  function step(){
    var end=Math.min(n+chunk,4294967296);
    for(;n<end;n++){
      if(ok(digest(prefix+n))){self.postMessage({nonce:n});return;}
    }
    if(n>=4294967296){self.postMessage({error:"exhausted"});return;}
    var p=n/total;if(p>0.99)p=0.99;
    self.postMessage({progress:p,attempts:n});
    setTimeout(step,0);
  }
  step();
};
})();`;

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

/** Pure-JS SHA-256 for the main-thread ticket fallback. Returns the eight 32-bit digest words. */
export function sha256Words(input: string): number[] {
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i++) bytes.push(input.charCodeAt(i) & 255);
  bytes.push(128);
  while (bytes.length % 64 !== 56) bytes.push(0);
  const bits = input.length * 8;
  const hi = Math.floor(bits / 4294967296);
  const lo = bits >>> 0;
  bytes.push((hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255, (lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255);
  const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const W = new Array<number>(64);
  for (let off = 0; off < bytes.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      W[i] = ((bytes[j] << 24) | (bytes[j + 1] << 16) | (bytes[j + 2] << 8) | bytes[j + 3]) | 0;
    }
    for (let i = 16; i < 64; i++) {
      const x = W[i - 15];
      const y = W[i - 2];
      const s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3);
      const s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
    }
    let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + W[i]) | 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  return H;
}

export function hasLeadingZeroBits(words: number[], difficulty: number): boolean {
  const d = Math.max(0, Math.min(32, Math.floor(difficulty)));
  if (d <= 0) return true;
  return (words[0] >>> (32 - d)) === 0;
}
