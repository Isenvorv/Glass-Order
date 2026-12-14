// Vendored zero-dependency pure-JS RFC 8032 Ed25519 strict verifier (Flaw #8 fallback engine).
// Used automatically whenever WebCrypto `Ed25519` is unavailable (older phones / WebViews).

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n; // -121665/121666 mod P
const D2 = (D * 2n) % P;
const I_SQRT_M1 = 19681161376707505956807079304988542015446066515923890162744021073123829784752n; // 2^((P-1)/4) mod P
const GX = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
const GY = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;
const G = [GX, GY, 1n, (GX * GY) % P];
const ID = [0n, 1n, 1n, 0n];

const mod = (a, m = P) => {
  const r = a % m;
  return r >= 0n ? r : r + m;
};

function powMod(base, exp, m = P) {
  let res = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return res;
}

function pointAdd(p, q) {
  const [X1, Y1, Z1, T1] = p;
  const [X2, Y2, Z2, T2] = q;
  const A = mod((Y1 - X1) * (Y2 - X2));
  const B = mod((Y1 + X1) * (Y2 + X2));
  const C = mod(T1 * D2 * T2);
  const D_ = mod(Z1 * 2n * Z2);
  const E = mod(B - A);
  const F = mod(D_ - C);
  const G_ = mod(D_ + C);
  const H = mod(B + A);
  return [mod(E * F), mod(G_ * H), mod(F * G_), mod(E * H)];
}

function pointDouble(p) {
  const [X1, Y1, Z1] = p;
  const A = mod(X1 * X1);
  const B = mod(Y1 * Y1);
  const C = mod(2n * Z1 * Z1);
  const D_ = mod(-A); // a = -1 on Ed25519
  const E = mod((X1 + Y1) * (X1 + Y1) - A - B);
  const G_ = mod(D_ + B);
  const F = mod(G_ - C);
  const H = mod(D_ - B);
  return [mod(E * F), mod(G_ * H), mod(F * G_), mod(E * H)];
}

function scalarMul(pt, k) {
  let acc = ID;
  let cur = pt;
  let n = k;
  while (n > 0n) {
    if (n & 1n) acc = pointAdd(acc, cur);
    cur = pointDouble(cur);
    n >>= 1n;
  }
  return acc;
}

function leBytesToBigInt(bytes, start, len) {
  let v = 0n;
  for (let i = start + len - 1; i >= start; i--) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

function decodePoint(bytes32) {
  if (bytes32.length !== 32) return null;
  let y = 0n;
  for (let i = 30; i >= 0; i--) y = (y << 8n) | BigInt(bytes32[i]);
  const last = bytes32[31];
  const sign = (last >> 7) & 1;
  y |= BigInt(last & 0x7f) << 248n;
  if (y >= P) return null;

  const y2 = mod(y * y);
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  const v3 = mod(v * v * v);
  const v7 = mod(v3 * v3 * v);
  const uv7 = mod(u * v7);
  let x = mod(u * v3 * powMod(uv7, (P - 5n) >> 3n));
  const check = mod(v * x * x);
  if (check !== u) {
    if (check === mod(-u)) x = mod(x * I_SQRT_M1);
    else return null;
  }
  if (x === 0n && sign === 1) return null; // RFC 8032 non-canonical x=0
  if (Number(x & 1n) !== sign) x = mod(P - x);
  return [x, y, 1n, mod(x * y)];
}

function pointsEqual(p, q) {
  return mod(p[0] * q[2]) === mod(q[0] * p[2]) && mod(p[1] * q[2]) === mod(q[1] * p[2]);
}

function rotr64(x, n) {
  return ((x >> n) | (x << (64n - n))) & 0xffffffffffffffffn;
}

// Pure-JS SHA-512 fallback when WebCrypto SHA-512 is unavailable (e.g. insecure non-localhost HTTP).
const SHA512_K = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
];

function sha512Pure(bytes) {
  const H = [
    0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
    0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
  ];
  const bitLen = BigInt(bytes.length) * 8n;
  const rem = (bytes.length + 17) % 128;
  const padLen = rem === 0 ? 0 : 128 - rem;
  const buf = new Uint8Array(bytes.length + 1 + padLen + 16);
  buf.set(bytes, 0);
  buf[bytes.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setBigUint64(buf.length - 8, bitLen, false);
  const w = new Array(80);
  const mask = 0xffffffffffffffffn;
  for (let off = 0; off < buf.length; off += 128) {
    for (let i = 0; i < 16; i++) w[i] = dv.getBigUint64(off + i * 8, false);
    for (let i = 16; i < 80; i++) {
      const s0 = rotr64(w[i - 15], 1n) ^ rotr64(w[i - 15], 8n) ^ (w[i - 15] >> 7n);
      const s1 = rotr64(w[i - 2], 19n) ^ rotr64(w[i - 2], 61n) ^ (w[i - 2] >> 6n);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & mask;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 80; i++) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
      const ch = (e & f) ^ ((~e & mask) & g);
      const temp1 = (h + S1 + ch + SHA512_K[i] + w[i]) & mask;
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) & mask;
      h = g; g = f; f = e; e = (d + temp1) & mask;
      d = c; c = b; b = a; a = (temp1 + temp2) & mask;
    }
    H[0] = (H[0] + a) & mask; H[1] = (H[1] + b) & mask; H[2] = (H[2] + c) & mask; H[3] = (H[3] + d) & mask;
    H[4] = (H[4] + e) & mask; H[5] = (H[5] + f) & mask; H[6] = (H[6] + g) & mask; H[7] = (H[7] + h) & mask;
  }
  const out = new Uint8Array(64);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) odv.setBigUint64(i * 8, H[i], false);
  return out;
}

async function sha512(bytes) {
  if (globalThis.crypto?.subtle) {
    try {
      return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-512', bytes));
    } catch {}
  }
  return sha512Pure(bytes);
}

export async function verifyEd25519PureStrict(pubkeyBytes, messageBytes, sigBytes) {
  if (pubkeyBytes.length !== 32 || sigBytes.length !== 64) return false;
  const rBytes = sigBytes.subarray(0, 32);
  const A = decodePoint(pubkeyBytes);
  const R = decodePoint(rBytes);
  if (!A || !R) return false;
  const S = leBytesToBigInt(sigBytes, 32, 32);
  if (S >= L) return false;

  const pre = new Uint8Array(64 + messageBytes.length);
  pre.set(rBytes, 0);
  pre.set(pubkeyBytes, 32);
  pre.set(messageBytes, 64);
  const hBytes = await sha512(pre);
  const k = leBytesToBigInt(hBytes, 0, 64) % L;

  const lhs = scalarMul(G, S);
  const rhs = pointAdd(R, scalarMul(A, k));
  return pointsEqual(lhs, rhs);
}

function encodePoint(pt) {
  const zInv = powMod(pt[2], P - 2n);
  const x = mod(pt[0] * zInv);
  const y = mod(pt[1] * zInv);
  const out = new Uint8Array(32);
  let t = y;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(t & 0xffn);
    t >>= 8n;
  }
  if (x & 1n) out[31] |= 0x80;
  return out;
}

function clampScalar(h32) {
  const b = new Uint8Array(h32);
  b[0] &= 248;
  b[31] &= 127;
  b[31] |= 64;
  return leBytesToBigInt(b, 0, 32);
}

export async function deriveEd25519PublicPure(seed32) {
  const h = await sha512(seed32);
  const s = clampScalar(h.subarray(0, 32));
  return encodePoint(scalarMul(G, s));
}

export async function signEd25519Pure(seed32, messageBytes) {
  const h = await sha512(seed32);
  const s = clampScalar(h.subarray(0, 32));
  const prefix = h.subarray(32, 64);
  const Abytes = encodePoint(scalarMul(G, s));

  const rIn = new Uint8Array(32 + messageBytes.length);
  rIn.set(prefix, 0);
  rIn.set(messageBytes, 32);
  const r = leBytesToBigInt(await sha512(rIn), 0, 64) % L;
  const Rbytes = encodePoint(scalarMul(G, r));

  const kIn = new Uint8Array(64 + messageBytes.length);
  kIn.set(Rbytes, 0);
  kIn.set(Abytes, 32);
  kIn.set(messageBytes, 64);
  const k = leBytesToBigInt(await sha512(kIn), 0, 64) % L;
  const S = (r + k * s) % L;

  const sig = new Uint8Array(64);
  sig.set(Rbytes, 0);
  let t = S;
  for (let i = 32; i < 64; i++) {
    sig[i] = Number(t & 0xffn);
    t >>= 8n;
  }
  return sig;
}
