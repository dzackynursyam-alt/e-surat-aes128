/**
 * AES-128 Core Engine (Pure JavaScript - FIPS-197 Compliant)
 * ----------------------------------------------------------
 * Implementasi murni algoritma AES-128 (128-bit key, 10 rounds):
 * - S-Box & Inverse S-Box standar FIPS-197
 * - Rcon & Key Expansion (44 word -> K.0 s.d. K.10)
 * - Perkalian Galois Field GF(2^8) akurat untuk MixColumns & InvMixColumns
 * - Matriks 4x4 konsisten (Column-Major Order: s[row][col] = bytes[row + 4*col])
 * - Padding PKCS#7 konsisten untuk enkripsi & dekripsi
 * - Digital Seal Token (AES-128 CBC-MAC) untuk verifikasi integritas surat
 *
 * Kompatibel di Browser (window.AES128) dan Node.js (module.exports).
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.AES128 = factory();
  }
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // =========================================================================
  // 1. KONSTANTA STANDAR FIPS-197 (S-BOX, INVERSE S-BOX, RCON)
  // =========================================================================

  const SBOX = new Uint8Array([
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
  ]);

  const INV_SBOX = new Uint8Array([
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
  ]);

  const RCON = new Uint8Array([
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
  ]);

  // =========================================================================
  // 2. UTILITAS KONVERSI BYTE, HEX, UTF-8, & MATRIKS 4x4 (COLUMN-MAJOR)
  // =========================================================================

  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder('utf-8', { fatal: false });

  function byteToHex(b) {
    return (b & 0xff).toString(16).padStart(2, '0').toUpperCase();
  }

  function bytesToHex(bytes, separator = '') {
    return Array.from(bytes, byteToHex).join(separator);
  }

  function hexToBytes(hexStr) {
    const cleaned = String(hexStr || '').replace(/[\s:,-]+/g, '');
    if (cleaned.length === 0) {
      throw new Error('Ciphertext hex kosong.');
    }
    if (!/^[0-9a-fA-F]+$/.test(cleaned)) {
      throw new Error('Format Hexadecimal tidak valid.');
    }
    if (cleaned.length % 2 !== 0) {
      throw new Error('Panjang Hexadecimal harus genap.');
    }
    const out = new Uint8Array(cleaned.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(cleaned.substr(i * 2, 2), 16);
    }
    return out;
  }

  function stringToBytes(str) {
    return textEncoder.encode(String(str));
  }

  function bytesToString(bytes) {
    return textDecoder.decode(bytes);
  }

  function bytesToMatrix(bytes16) {
    if (bytes16.length !== 16) {
      throw new Error('Blok state AES harus tepat 16 byte.');
    }
    const matrix = [
      [0, 0, 0, 0],
      [0, 0, 0, 0],
      [0, 0, 0, 0],
      [0, 0, 0, 0]
    ];
    for (let col = 0; col < 4; col++) {
      for (let row = 0; row < 4; row++) {
        matrix[row][col] = bytes16[row + 4 * col];
      }
    }
    return matrix;
  }

  function matrixToBytes(matrix) {
    const out = new Uint8Array(16);
    for (let col = 0; col < 4; col++) {
      for (let row = 0; row < 4; row++) {
        out[row + 4 * col] = matrix[row][col] & 0xff;
      }
    }
    return out;
  }

  function cloneMatrix(matrix) {
    return matrix.map(row => row.slice());
  }

  // =========================================================================
  // 3. ARITMATIKA GALOIS FIELD GF(2^8)
  // =========================================================================

  function gfMul(a, b) {
    let p = 0;
    let x = a & 0xff;
    let y = b & 0xff;
    for (let i = 0; i < 8; i++) {
      if ((y & 1) !== 0) {
        p ^= x;
      }
      const hiBitSet = (x & 0x80) !== 0;
      x = (x << 1) & 0xff;
      if (hiBitSet) {
        x ^= 0x1b;
      }
      y >>= 1;
    }
    return p & 0xff;
  }

  // =========================================================================
  // 4. KEY NORMALIZATION & KEY EXPANSION (FIPS-197 Section 5.2)
  // =========================================================================

  function normalizeKey(keyString) {
    if (typeof keyString !== 'string' || keyString.length === 0) {
      throw new Error('Kode rahasia (Key AES-128) tidak boleh kosong.');
    }
    const rawBytes = stringToBytes(keyString);
    const keyBytes = new Uint8Array(16);
    const copyLen = Math.min(rawBytes.length, 16);
    for (let i = 0; i < copyLen; i++) {
      keyBytes[i] = rawBytes[i];
    }

    return {
      originalText: keyString,
      originalByteLength: rawBytes.length,
      wasPadded: rawBytes.length < 16,
      wasTruncated: rawBytes.length > 16,
      paddedByteCount: rawBytes.length < 16 ? 16 - rawBytes.length : 0,
      truncatedByteCount: rawBytes.length > 16 ? rawBytes.length - 16 : 0,
      bytes: keyBytes,
      hex: bytesToHex(keyBytes, ' '),
      matrix: bytesToMatrix(keyBytes)
    };
  }

  function keyExpansion(keyBytes) {
    if (keyBytes.length !== 16) {
      throw new Error('Key AES-128 harus tepat 16 byte.');
    }

    const words = [];
    const expansionSteps = [];

    for (let i = 0; i < 4; i++) {
      words[i] = [
        keyBytes[4 * i],
        keyBytes[4 * i + 1],
        keyBytes[4 * i + 2],
        keyBytes[4 * i + 3]
      ];
    }

    for (let i = 4; i < 44; i++) {
      let temp = words[i - 1].slice();
      let stepDetail = null;

      if (i % 4 === 0) {
        const rconIndex = i / 4;
        const afterRotWord = [temp[1], temp[2], temp[3], temp[0]];
        const afterSubWord = afterRotWord.map(b => SBOX[b]);
        const rconVal = RCON[rconIndex];
        const afterRcon = [
          afterSubWord[0] ^ rconVal,
          afterSubWord[1],
          afterSubWord[2],
          afterSubWord[3]
        ];
        temp = afterRcon;
        stepDetail = {
          round: rconIndex,
          wordIndex: i,
          rcon: rconVal,
          rotWord: afterRotWord,
          subWord: afterSubWord,
          afterRcon
        };
      }

      const prevWord = words[i - 4];
      words[i] = [
        prevWord[0] ^ temp[0],
        prevWord[1] ^ temp[1],
        prevWord[2] ^ temp[2],
        prevWord[3] ^ temp[3]
      ];

      if (stepDetail) {
        stepDetail.resultWord = words[i].slice();
        expansionSteps.push(stepDetail);
      }
    }

    const roundKeys = [];
    for (let r = 0; r <= 10; r++) {
      const rkBytes = new Uint8Array(16);
      for (let c = 0; c < 4; c++) {
        const w = words[r * 4 + c];
        rkBytes[4 * c] = w[0];
        rkBytes[4 * c + 1] = w[1];
        rkBytes[4 * c + 2] = w[2];
        rkBytes[4 * c + 3] = w[3];
      }
      roundKeys.push({
        round: r,
        label: 'K.' + r,
        bytes: rkBytes,
        hex: bytesToHex(rkBytes, ' '),
        matrix: bytesToMatrix(rkBytes),
        words: [
          words[r * 4].slice(),
          words[r * 4 + 1].slice(),
          words[r * 4 + 2].slice(),
          words[r * 4 + 3].slice()
        ],
        rcon: r === 0 ? null : RCON[r],
        gDetail: r === 0 ? null : expansionSteps[r - 1]
      });
    }

    return roundKeys;
  }

  // =========================================================================
  // 5. TRANSFORMASI ROUND AES-128
  // =========================================================================

  function addRoundKey(state, roundKeyMatrix) {
    const out = cloneMatrix(state);
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) {
        out[r][c] = state[r][c] ^ roundKeyMatrix[r][c];
      }
    }
    return out;
  }

  function subBytes(state) {
    const out = cloneMatrix(state);
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) {
        out[r][c] = SBOX[state[r][c]];
      }
    }
    return out;
  }

  function invSubBytes(state) {
    const out = cloneMatrix(state);
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) {
        out[r][c] = INV_SBOX[state[r][c]];
      }
    }
    return out;
  }

  function shiftRows(state) {
    const out = cloneMatrix(state);
    out[1] = [state[1][1], state[1][2], state[1][3], state[1][0]];
    out[2] = [state[2][2], state[2][3], state[2][0], state[2][1]];
    out[3] = [state[3][3], state[3][0], state[3][1], state[3][2]];
    return out;
  }

  function invShiftRows(state) {
    const out = cloneMatrix(state);
    out[1] = [state[1][3], state[1][0], state[1][1], state[1][2]];
    out[2] = [state[2][2], state[2][3], state[2][0], state[2][1]];
    out[3] = [state[3][1], state[3][2], state[3][3], state[3][0]];
    return out;
  }

  function mixColumns(state) {
    const out = cloneMatrix(state);
    for (let c = 0; c < 4; c++) {
      const s0 = state[0][c];
      const s1 = state[1][c];
      const s2 = state[2][c];
      const s3 = state[3][c];

      out[0][c] = gfMul(0x02, s0) ^ gfMul(0x03, s1) ^ s2 ^ s3;
      out[1][c] = s0 ^ gfMul(0x02, s1) ^ gfMul(0x03, s2) ^ s3;
      out[2][c] = s0 ^ s1 ^ gfMul(0x02, s2) ^ gfMul(0x03, s3);
      out[3][c] = gfMul(0x03, s0) ^ s1 ^ s2 ^ gfMul(0x02, s3);
    }
    return out;
  }

  function invMixColumns(state) {
    const out = cloneMatrix(state);
    for (let c = 0; c < 4; c++) {
      const s0 = state[0][c];
      const s1 = state[1][c];
      const s2 = state[2][c];
      const s3 = state[3][c];

      out[0][c] = gfMul(0x0e, s0) ^ gfMul(0x0b, s1) ^ gfMul(0x0d, s2) ^ gfMul(0x09, s3);
      out[1][c] = gfMul(0x09, s0) ^ gfMul(0x0e, s1) ^ gfMul(0x0b, s2) ^ gfMul(0x0d, s3);
      out[2][c] = gfMul(0x0d, s0) ^ gfMul(0x09, s1) ^ gfMul(0x0e, s2) ^ gfMul(0x0b, s3);
      out[3][c] = gfMul(0x0b, s0) ^ gfMul(0x0d, s1) ^ gfMul(0x09, s2) ^ gfMul(0x0e, s3);
    }
    return out;
  }

  // =========================================================================
  // 6. PADDING PKCS#7
  // =========================================================================

  function padPKCS7(bytes) {
    const blockSize = 16;
    const padLen = blockSize - (bytes.length % blockSize);
    const out = new Uint8Array(bytes.length + padLen);
    out.set(bytes, 0);
    out.fill(padLen, bytes.length);
    return { paddedBytes: out, padLength: padLen };
  }

  function unpadPKCS7(bytes) {
    if (bytes.length === 0 || bytes.length % 16 !== 0) {
      throw new Error('Panjang data dekripsi tidak valid.');
    }
    const padLen = bytes[bytes.length - 1];
    if (padLen < 1 || padLen > 16) {
      throw new Error('Kode rahasia salah atau data telah dimanipulasi (PKCS#7 invalid).');
    }
    for (let i = bytes.length - padLen; i < bytes.length; i++) {
      if (bytes[i] !== padLen) {
        throw new Error('Kode rahasia salah atau data telah dimanipulasi (PKCS#7 mismatch).');
      }
    }
    return {
      unpaddedBytes: bytes.slice(0, bytes.length - padLen),
      padLength: padLen
    };
  }

  // =========================================================================
  // 7. ENKRIPSI & DEKRIPSI PER BLOK (16 BYTE) DENGAN TRACE OPSIONAL
  // =========================================================================

  function encryptBlock(block16, roundKeys, captureTrace = false) {
    const inputMatrix = bytesToMatrix(block16);
    let state = addRoundKey(inputMatrix, roundKeys[0].matrix);

    const trace = captureTrace
      ? {
          mode: 'encrypt',
          inputBytes: new Uint8Array(block16),
          inputMatrix: cloneMatrix(inputMatrix),
          initialRound: {
            round: 0,
            roundKeyLabel: 'K.0',
            roundKeyMatrix: cloneMatrix(roundKeys[0].matrix),
            afterAddRoundKey: cloneMatrix(state)
          },
          rounds: [],
          finalRound: null,
          outputMatrix: null,
          outputBytes: null
        }
      : null;

    for (let r = 1; r <= 9; r++) {
      const afterSubBytes = subBytes(state);
      const afterShiftRows = shiftRows(afterSubBytes);
      const afterMixColumns = mixColumns(afterShiftRows);
      const afterAddRoundKey = addRoundKey(afterMixColumns, roundKeys[r].matrix);

      if (trace) {
        trace.rounds.push({
          round: r,
          roundKeyLabel: 'K.' + r,
          roundKeyMatrix: cloneMatrix(roundKeys[r].matrix),
          afterSubBytes: cloneMatrix(afterSubBytes),
          afterShiftRows: cloneMatrix(afterShiftRows),
          afterMixColumns: cloneMatrix(afterMixColumns),
          afterAddRoundKey: cloneMatrix(afterAddRoundKey)
        });
      }
      state = afterAddRoundKey;
    }

    const finalSubBytes = subBytes(state);
    const finalShiftRows = shiftRows(finalSubBytes);
    const finalAddRoundKey = addRoundKey(finalShiftRows, roundKeys[10].matrix);

    const outputBytes = matrixToBytes(finalAddRoundKey);
    if (trace) {
      trace.finalRound = {
        round: 10,
        roundKeyLabel: 'K.10',
        roundKeyMatrix: cloneMatrix(roundKeys[10].matrix),
        afterSubBytes: cloneMatrix(finalSubBytes),
        afterShiftRows: cloneMatrix(finalShiftRows),
        afterAddRoundKey: cloneMatrix(finalAddRoundKey)
      };
      trace.outputMatrix = cloneMatrix(finalAddRoundKey);
      trace.outputBytes = outputBytes;
    }

    return { cipherBytes: outputBytes, trace };
  }

  function decryptBlock(block16, roundKeys, captureTrace = false) {
    const inputMatrix = bytesToMatrix(block16);
    let state = addRoundKey(inputMatrix, roundKeys[10].matrix);

    const trace = captureTrace
      ? {
          mode: 'decrypt',
          inputBytes: new Uint8Array(block16),
          inputMatrix: cloneMatrix(inputMatrix),
          initialRound: {
            round: 10,
            roundKeyLabel: 'K.10',
            roundKeyMatrix: cloneMatrix(roundKeys[10].matrix),
            afterAddRoundKey: cloneMatrix(state)
          },
          rounds: [],
          finalRound: null,
          outputMatrix: null,
          outputBytes: null
        }
      : null;

    for (let r = 9; r >= 1; r--) {
      const afterInvShiftRows = invShiftRows(state);
      const afterInvSubBytes = invSubBytes(afterInvShiftRows);
      const afterAddRoundKey = addRoundKey(afterInvSubBytes, roundKeys[r].matrix);
      const afterInvMixColumns = invMixColumns(afterAddRoundKey);

      if (trace) {
        trace.rounds.push({
          round: r,
          roundKeyLabel: 'K.' + r,
          roundKeyMatrix: cloneMatrix(roundKeys[r].matrix),
          afterInvShiftRows: cloneMatrix(afterInvShiftRows),
          afterInvSubBytes: cloneMatrix(afterInvSubBytes),
          afterAddRoundKey: cloneMatrix(afterAddRoundKey),
          afterInvMixColumns: cloneMatrix(afterInvMixColumns)
        });
      }
      state = afterInvMixColumns;
    }

    const finalInvShiftRows = invShiftRows(state);
    const finalInvSubBytes = invSubBytes(finalInvShiftRows);
    const finalAddRoundKey = addRoundKey(finalInvSubBytes, roundKeys[0].matrix);

    const outputBytes = matrixToBytes(finalAddRoundKey);
    if (trace) {
      trace.finalRound = {
        round: 0,
        roundKeyLabel: 'K.0',
        roundKeyMatrix: cloneMatrix(roundKeys[0].matrix),
        afterInvShiftRows: cloneMatrix(finalInvShiftRows),
        afterInvSubBytes: cloneMatrix(finalInvSubBytes),
        afterAddRoundKey: cloneMatrix(finalAddRoundKey)
      };
      trace.outputMatrix = cloneMatrix(finalAddRoundKey);
      trace.outputBytes = outputBytes;
    }

    return { plainBytes: outputBytes, trace };
  }

  // =========================================================================
  // 8. API TINGKAT TINGGI (ENCRYPT, DECRYPT, DIGITAL SEAL, & VISUALIZE BLOCK)
  // =========================================================================

  /**
   * Enkripsi teks (termasuk JSON payload / Base64 file) ke Hexadecimal AES-128.
   * Opsi maxTraceBlocks membatasi penyimpanan trace agar pesan besar/lampiran tetap ringan.
   */
  function encrypt(plaintext, keyString, options = {}) {
    if (typeof plaintext !== 'string' || plaintext.length === 0) {
      throw new Error('Plaintext tidak boleh kosong.');
    }
    const maxTraceBlocks = options.maxTraceBlocks !== undefined ? options.maxTraceBlocks : 2;

    const keyInfo = normalizeKey(keyString);
    const roundKeys = keyExpansion(keyInfo.bytes);

    const rawPlainBytes = stringToBytes(plaintext);
    const { paddedBytes, padLength } = padPKCS7(rawPlainBytes);
    const numBlocks = paddedBytes.length / 16;

    const allCipherBytes = new Uint8Array(paddedBytes.length);
    const tracedBlocks = [];

    for (let b = 0; b < numBlocks; b++) {
      const slice = paddedBytes.slice(b * 16, (b + 1) * 16);
      const shouldTrace = b < maxTraceBlocks;
      const { cipherBytes, trace } = encryptBlock(slice, roundKeys, shouldTrace);
      allCipherBytes.set(cipherBytes, b * 16);

      if (shouldTrace) {
        const dataBytesInBlock = Math.max(0, Math.min(16, rawPlainBytes.length - b * 16));
        tracedBlocks.push({
          blockIndex: b,
          dataBytesInBlock,
          inputBytes: slice,
          outputBytes: cipherBytes,
          trace
        });
      }
    }

    return {
      ciphertextHex: bytesToHex(allCipherBytes, ''),
      ciphertextHexSpaced: bytesToHex(allCipherBytes, ' '),
      numBlocks,
      padLength,
      plaintextByteLength: rawPlainBytes.length,
      keyInfo,
      roundKeys,
      tracedBlocks
    };
  }

  function decrypt(ciphertextHex, keyString, options = {}) {
    if (typeof ciphertextHex !== 'string' || ciphertextHex.trim().length === 0) {
      throw new Error('Ciphertext kosong.');
    }
    const maxTraceBlocks = options.maxTraceBlocks !== undefined ? options.maxTraceBlocks : 0;

    const keyInfo = normalizeKey(keyString);
    const roundKeys = keyExpansion(keyInfo.bytes);
    const cipherBytes = hexToBytes(ciphertextHex);

    if (cipherBytes.length % 16 !== 0) {
      throw new Error('Panjang ciphertext bukan kelipatan 16 byte.');
    }

    const numBlocks = cipherBytes.length / 16;
    const allPlainPadded = new Uint8Array(cipherBytes.length);
    const tracedBlocks = [];

    for (let b = 0; b < numBlocks; b++) {
      const slice = cipherBytes.slice(b * 16, (b + 1) * 16);
      const shouldTrace = b < maxTraceBlocks;
      const { plainBytes, trace } = decryptBlock(slice, roundKeys, shouldTrace);
      allPlainPadded.set(plainBytes, b * 16);

      if (shouldTrace) {
        tracedBlocks.push({
          blockIndex: b,
          inputBytes: slice,
          outputBytes: plainBytes,
          trace
        });
      }
    }

    const { unpaddedBytes, padLength } = unpadPKCS7(allPlainPadded);
    const plaintext = bytesToString(unpaddedBytes);

    return {
      plaintext,
      numBlocks,
      padLength,
      keyInfo,
      roundKeys,
      tracedBlocks
    };
  }

  /**
   * Menghitung Token Segel Digital AES-128 (CBC-MAC berbasis AES-128 murni)
   * untuk menjamin integritas seluruh isi surat & metadata.
   */
  function computeSealToken(payloadString, keyString) {
    const keyInfo = normalizeKey(keyString);
    const roundKeys = keyExpansion(keyInfo.bytes);
    const rawBytes = stringToBytes(String(payloadString));
    const { paddedBytes } = padPKCS7(rawBytes);

    let chain = new Uint8Array(16);
    for (let offset = 0; offset < paddedBytes.length; offset += 16) {
      const xored = new Uint8Array(16);
      for (let i = 0; i < 16; i++) {
        xored[i] = paddedBytes[offset + i] ^ chain[i];
      }
      const { cipherBytes } = encryptBlock(xored, roundKeys, false);
      chain = cipherBytes;
    }

    return bytesToHex(chain, '');
  }

  /**
   * Menghasilkan trace lengkap 1 blok (16 byte pertama dari teks) untuk panel
   * "Lihat Proses AES-128" pada surat yang dipilih.
   */
  function inspectFirstBlock(samplePlaintext, keyString) {
    const keyInfo = normalizeKey(keyString);
    const roundKeys = keyExpansion(keyInfo.bytes);
    const rawBytes = stringToBytes(samplePlaintext);
    const { paddedBytes } = padPKCS7(rawBytes);
    const firstBlock = paddedBytes.slice(0, 16);
    const dataBytesInBlock = Math.min(16, rawBytes.length);
    const { cipherBytes, trace } = encryptBlock(firstBlock, roundKeys, true);

    return {
      keyInfo,
      roundKeys,
      dataBytesInBlock,
      inputBytes: firstBlock,
      outputBytes: cipherBytes,
      outputHexSpaced: bytesToHex(cipherBytes, ' '),
      trace
    };
  }

  // =========================================================================
  // 9. SELF-TEST OTOMATIS (FIPS-197 + MULTI-UKURAN + SEAL INTEGRITY)
  // =========================================================================

  function runSelfTests() {
    const results = [];
    function check(name, passed, detail = '') {
      results.push({ name, passed: Boolean(passed), detail });
    }

    // 1. NIST FIPS-197 Appendix B
    {
      const pt = hexToBytes('3243f6a8885a308d313198a2e0370734');
      const key = hexToBytes('2b7e151628aed2a6abf7158809cf4f3c');
      const rks = keyExpansion(key);
      const { cipherBytes } = encryptBlock(pt, rks);
      const { plainBytes } = decryptBlock(cipherBytes, rks);
      check(
        'NIST FIPS-197 Appendix B',
        bytesToHex(cipherBytes) === '3925841D02DC09FBDC118597196A0B32' &&
          bytesToHex(plainBytes) === bytesToHex(pt)
      );
    }

    // 2. Teks < 16 byte
    {
      const t = 'Halo UNIBA';
      const k = 'Kunci123';
      const e = encrypt(t, k);
      const d = decrypt(e.ciphertextHex, k);
      check('Round-trip < 16 byte', d.plaintext === t, `Len=${t.length}`);
    }

    // 3. Teks tepat 16 byte
    {
      const t = 'Bina Bangsa 2024';
      const k = 'Kelas 5-DKOMPUTE';
      const e = encrypt(t, k);
      const d = decrypt(e.ciphertextHex, k);
      check('Round-trip tepat 16 byte', d.plaintext === t, `Len=${t.length}`);
    }

    // 4. Teks > 16 byte (multi-blok)
    {
      const t = 'Surat Resmi Kampus Nomor 001/UNIBA/XII/2026 — Perihal Undangan Rapat Senat Akademik.';
      const k = 'RahasiaKampus26';
      const e = encrypt(t, k);
      const d = decrypt(e.ciphertextHex, k);
      check('Round-trip > 16 byte (multi-blok)', d.plaintext === t && e.numBlocks > 1, `Blocks=${e.numBlocks}`);
    }

    // 5. Integritas Segel Digital AES-128 (ubah 1 huruf -> token berbeda)
    {
      const s1 = computeSealToken('001/UNIBA/XII/2026|Undangan Rapat', 'Rahasia2026');
      const s2 = computeSealToken('001/UNIBA/XII/2026|Undangan Rapas', 'Rahasia2026');
      check('Digital Seal AES-128 sensitivity (1-char change)', s1 !== s2 && s1.length === 32);
    }

    const allPassed = results.every(r => r.passed);
    return { allPassed, results };
  }

  return {
    SBOX,
    INV_SBOX,
    RCON,
    byteToHex,
    bytesToHex,
    hexToBytes,
    stringToBytes,
    bytesToString,
    bytesToMatrix,
    matrixToBytes,
    gfMul,
    normalizeKey,
    keyExpansion,
    addRoundKey,
    subBytes,
    invSubBytes,
    shiftRows,
    invShiftRows,
    mixColumns,
    invMixColumns,
    padPKCS7,
    unpadPKCS7,
    encryptBlock,
    decryptBlock,
    encrypt,
    decrypt,
    computeSealToken,
    inspectFirstBlock,
    runSelfTests
  };
}));
