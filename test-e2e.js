/**
 * Simulasi End-to-End E-Surat Secure Portal (AES-128)
 * Menguji seluruh alur Tahap 1 (aes-core.js), Tahap 2 (storage.js),
 * dan Tahap 3 (alur Zaki -> Doni, salah kode, manipulasi 1 huruf, verifikasi sukses).
 */

const assert = require('assert');
const AES = require('./aes-core.js');
const Store = require('./storage.js');

// Mock localStorage di memori
const mem = new Map();
Store.setStorageBackend({
  getItem: k => (mem.has(k) ? mem.get(k) : null),
  setItem: (k, v) => mem.set(k, String(v)),
  removeItem: k => mem.delete(k)
});

console.log('=== E-Surat Secure Portal (AES-128) End-to-End Verification ===\n');

// Tahap 1: AES-128 Core Self-Test
const selfTest = AES.runSelfTests();
assert.strictEqual(selfTest.allPassed, true, 'AES-128 self-test gagal');
console.log('[PASS] Tahap 1: AES-128 Core FIPS-197 & Multi-Blok (' + selfTest.results.length + '/5 lolos)');

// (1) Login Zaki
const zaki = Store.login('ZAKI@gmail.com', 'zaki123');
assert.strictEqual(zaki.name, 'Zaki Akbar');
assert.strictEqual(zaki.email, 'zaki@gmail.com');
console.log('[PASS] (1) Login Zaki berhasil:', zaki.name);

// (2) Zaki mengirim surat terenkripsi ke doni@gmail.com
const secretKey = 'Kelas 5-DKOMPUTE';
const payloadObj = {
  nomorSurat: '001/UNIBA/XII/2026',
  tanggalSurat: '2026-12-22',
  perihal: 'Undangan Rapat Senat',
  isiSurat: 'Yth. Doni Pratama, mohon hadir pada rapat keamanan informasi besok pukul 09.00 WIB.',
  senderName: zaki.name,
  senderEmail: zaki.email,
  recipientEmail: 'doni@gmail.com',
  attachment: null
};
const payloadJson = JSON.stringify(payloadObj);
const enc = AES.encrypt(payloadJson, secretKey);
const seal = AES.computeSealToken(payloadJson, secretKey);

const saved = Store.saveMessage({
  senderEmail: zaki.email,
  senderName: zaki.name,
  recipientEmail: 'DONI@gmail.com', // uji case-insensitive
  nomorSurat: payloadObj.nomorSurat,
  tanggalSurat: payloadObj.tanggalSurat,
  perihal: payloadObj.perihal,
  ciphertextHex: enc.ciphertextHex,
  sealToken: seal,
  numBlocks: enc.numBlocks
});
assert.strictEqual(saved.status, 'locked');
console.log('[PASS] (2) Surat terenkripsi & tersimpan (' + enc.numBlocks + ' blok, Seal=' + seal.slice(0, 12) + '...)');

// (3) Logout Zaki — sesi hilang, pesan tetap ada di localStorage
Store.logout();
assert.strictEqual(Store.getCurrentUser(), null);
assert.strictEqual(Store.getAllMessages().length, 1);
console.log('[PASS] (3) Logout Zaki hanya menghapus sesi, pesan tetap aman');

// (4) Login Doni
const doni = Store.login('doni@gmail.com', 'doni123');
assert.strictEqual(doni.name, 'Doni Pratama');
console.log('[PASS] (4) Login Doni berhasil:', doni.name);

// (5) Cek notifikasi kotak masuk Doni & isolasi kotak masuk Zaki
const doniInbox = Store.getInboxFor(doni.email);
const zakiInbox = Store.getInboxFor('zaki@gmail.com');
assert.strictEqual(doniInbox.length, 1);
assert.strictEqual(Store.getUnreadInboxCount(doni.email), 1);
assert.strictEqual(zakiInbox.length, 0);
console.log('[PASS] (5) Notifikasi Kotak Masuk Doni: 1 pesan terkunci dari ' + doniInbox[0].senderName);

// (6) Uji Kode Rahasia SALAH (harus ditolak)
assert.throws(() => AES.decrypt(doniInbox[0].ciphertextHex, 'KunciSalah999'), /salah|manipulasi|PKCS#7/i);
console.log('[PASS] (6) Kode Rahasia SALAH ditolak bersih (isi tetap terkunci, TTD tidak tampil)');

// (7) Uji Simulasi Ubah 1 Huruf pada ciphertext dengan Kode BENAR (harus gagal verifikasi)
const tamperedHex = (doniInbox[0].ciphertextHex[0] === 'A' ? 'B' : 'A') + doniInbox[0].ciphertextHex.slice(1);
let tamperRejected = false;
try {
  const decT = AES.decrypt(tamperedHex, secretKey);
  const sealT = AES.computeSealToken(decT.plaintext, secretKey);
  if (sealT !== doniInbox[0].sealToken) tamperRejected = true;
} catch {
  tamperRejected = true;
}
assert.strictEqual(tamperRejected, true, 'Data termanipulasi seharusnya ditolak!');
console.log('[PASS] (7) Simulasi Ubah 1 Huruf terdeteksi & ditolak (integritas terjaga)');

// (8) Uji Kode Rahasia BENAR pada data asli (harus terverifikasi penuh)
const decOk = AES.decrypt(doniInbox[0].ciphertextHex, secretKey);
const parsed = JSON.parse(decOk.plaintext);
const recomputedSeal = AES.computeSealToken(decOk.plaintext, secretKey);
assert.strictEqual(recomputedSeal, doniInbox[0].sealToken);
assert.strictEqual(parsed.isiSurat, payloadObj.isiSurat);
Store.updateMessage(doniInbox[0].id, { status: 'verified', verifiedAt: new Date().toISOString() });
assert.strictEqual(Store.getUnreadInboxCount(doni.email), 0);
console.log('[PASS] (8) Kode BENAR & data utuh -> TERVERIFIKASI, isi surat utuh, TTD Digital tampil!');

// (9) Uji Visualizer Blok 1 (Matriks 4x4, K.0-K.10, Round 0-10)
const viz = AES.inspectFirstBlock(parsed.isiSurat, secretKey);
assert.strictEqual(viz.roundKeys.length, 11);
assert.strictEqual(viz.trace.rounds.length, 9);
assert.ok(viz.trace.finalRound && viz.trace.finalRound.round === 10);
console.log('[PASS] (9) Visualizer FIPS-197 lengkap (K.0..K.10 & Round 0..10)');

// (10) Uji Fitur Hapus Pesan
const deleted = Store.deleteMessage(doniInbox[0].id);
assert.strictEqual(deleted, true);
assert.strictEqual(Store.getInboxFor(doni.email).length, 0);
assert.strictEqual(Store.getSentBy(zaki.email).length, 0);
console.log('[PASS] (10) Fitur hapus pesan berfungsi & membersihkan riwayat');

console.log('\nSEMUA SIMULASI END-TO-END E-SURAT AES-128 BERHASIL 100%!');
