// Minimal QR code maker for short addresses: version 2 (25 x 25), error level L, up to 32 bytes.
const N = 25, DATA = 34, ECC = 10;

export function qr(text) {
  const bytes = [...Buffer.from(text)];
  if (bytes.length > 32) throw new Error('Too long for this QR code: ' + text);

  // header, text, then padding
  let bits = '0100' + bytes.length.toString(2).padStart(8, '0') + bytes.map(b => b.toString(2).padStart(8, '0')).join('') + '0000';
  const words = bits.match(/.{8}/g).map(b => parseInt(b, 2));
  for (let i = 0; words.length < DATA; i++) words.push(i % 2 ? 0x11 : 0xEC);

  // Reed-Solomon error correction
  const mul = (a, b) => { let r = 0; for (; b; b >>= 1) { if (b & 1) r ^= a; a = a << 1 ^ (a & 128 ? 0x11D : 0); } return r; };
  let gen = [1];
  for (let i = 0, root = 1; i < ECC; i++, root = mul(root, 2)) gen = [...gen, 0].map((v, k) => v ^ (k ? mul(gen[k - 1], root) : 0));
  const rest = [...words, ...Array(ECC).fill(0)];
  for (let i = 0; i < DATA; i++) { const f = rest[i]; gen.forEach((g, k) => { rest[i + k] ^= mul(g, f); }); }
  bits = [...words, ...rest.slice(DATA)].map(b => b.toString(2).padStart(8, '0')).join('');

  // fixed patterns
  const m = Array.from({ length: N }, () => Array(N).fill(null)), set = (r, c, v) => { if (r >= 0 && c >= 0 && r < N && c < N) m[r][c] = v ? 1 : 0; };
  for (const [r0, c0] of [[3, 3], [3, N - 4], [N - 4, 3]])
    for (let r = -4; r <= 4; r++) for (let c = -4; c <= 4; c++) { const d = Math.max(Math.abs(r), Math.abs(c)); set(r0 + r, c0 + c, d !== 2 && d !== 4); }
  for (let r = -2; r <= 2; r++) for (let c = -2; c <= 2; c++) set(18 + r, 18 + c, Math.max(Math.abs(r), Math.abs(c)) !== 1);
  for (let i = 8; i < N - 8; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  [...'111011111000100'].forEach((b, i) => {           // format: level L, mask 0
    const v = b === '1';
    if (i < 6) set(8, i, v); else if (i === 6) set(8, 7, v); else if (i === 7) set(8, 8, v); else if (i === 8) set(7, 8, v); else set(14 - i, 8, v);
    if (i < 7) set(N - 1 - i, 8, v); else set(8, N - 15 + i, v);
  });
  set(N - 8, 8, 1);

  // data, in the usual zigzag, with mask 0
  let k = 0, up = true;
  for (let c = N - 1; c > 0; c -= 2, up = !up) {
    if (c === 6) c--;
    for (let i = 0; i < N; i++) for (const x of [c, c - 1]) { const r = up ? N - 1 - i : i; if (m[r][x] === null) m[r][x] = (bits[k++] === '1') ^ ((r + x) % 2 === 0); }
  }
  return m;
}

export function qrSvg(text) {
  const path = qr(text).flatMap((row, r) => row.map((v, c) => v ? `M${c + 4} ${r + 4}h1v1h-1z` : '')).join('');
  return `<svg viewBox="0 0 33 33" shape-rendering="crispEdges" role="img" aria-label="QR code"><path fill="#fff" d="M0 0h33v33H0z"/><path d="${path}"/></svg>`;
}

export function qrTerminal(text) {                      // two rows per line; colours set, so it works on any theme
  const m = qr(text), at = (r, c) => m[r]?.[c] || 0, out = [];
  for (let r = -2; r < N + 2; r += 2) {
    let line = '';
    for (let c = -2; c < N + 2; c++) line += ' \u2580\u2584\u2588'[at(r, c) + 2 * at(r + 1, c)];
    out.push('\x1b[30;107m' + line + '\x1b[0m');
  }
  return out.join('\n');
}
