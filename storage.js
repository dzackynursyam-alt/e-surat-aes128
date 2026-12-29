/**
 * Storage Manager — E-Surat Secure Portal (AES-128)
 * -------------------------------------------------
 * - Akun & Sesi Login disimpan di localStorage (ringan).
 * - Surat & Lampiran Terenkripsi disimpan di IndexedDB (kapasitas ratusan MB - GB!)
 *   dengan in-memory cache sehingga pembacaan tetap instan, serta fallback aman
 *   ke storageBackend saat dijalankan di Node.js test.
 * - Mendukung hapus per pesan (deleteMessage) dan hapus semua riwayat (clearMessages).
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.SecureStorage = factory();
  }
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const KEYS = {
    ACCOUNTS: 'esurat_aes128_accounts_v1',
    ACCOUNTS_CLEANED_FLAG: 'esurat_aes128_accounts_cleaned_v2',
    SESSION: 'esurat_aes128_session_v1',
    LEGACY_MESSAGES: 'esurat_aes128_messages_v1',
    CLOUD_DB_URL: 'esurat_aes128_firebase_url_v1'
  };

  // URL Firebase Realtime Database default (otomatis terhubung di semua HP/laptop)
  const DEFAULT_CLOUD_DB_URL = 'https://e-surat-aes128-default-rtdb.asia-southeast1.firebasedatabase.app';

  const IDB_NAME = 'esurat_aes128_db_v2';
  const IDB_VERSION = 1;
  const IDB_STORE = 'messages';

  const DEFAULT_ACCOUNTS = [
    {
      email: 'zaki@gmail.com',
      password: 'zaki123',
      name: 'Zaki Akbar',
      role: 'Staf Tata Usaha Akademik'
    },
    {
      email: 'doni@gmail.com',
      password: 'doni123',
      name: 'Doni Pratama',
      role: 'Kepala Bagian Kemahasiswaan'
    }
  ];

  let storageBackend = (typeof localStorage !== 'undefined') ? localStorage : null;
  let dbInstance = null;
  let useIndexedDB = false;
  let messagesCache = [];
  let cloudConnected = false;
  let disableCloudSync = false;
  let lastCloudWritePromise = null;

  // =========================================================================
  // 0. KONFIGURASI & HELPER CLOUD DATABASE (FIREBASE REALTIME DATABASE REST)
  // =========================================================================

  function sanitizeCloudUrl(url) {
    return String(url || '').trim().replace(/\/+$/, '');
  }

  function getCloudUrl() {
    if (!storageBackend) return sanitizeCloudUrl(DEFAULT_CLOUD_DB_URL);
    try {
      const saved = sanitizeCloudUrl(storageBackend.getItem(KEYS.CLOUD_DB_URL));
      return saved || sanitizeCloudUrl(DEFAULT_CLOUD_DB_URL);
    } catch {
      return sanitizeCloudUrl(DEFAULT_CLOUD_DB_URL);
    }
  }

  function saveCloudUrl(url) {
    const clean = sanitizeCloudUrl(url);
    if (clean && !/^https:\/\/.+\.(firebaseio\.com|firebasedatabase\.app)$/i.test(clean)) {
      throw new Error('URL Firebase harus berawalan https:// dan berakhiran .firebasedatabase.app atau .firebaseio.com');
    }
    if (storageBackend) {
      if (!clean) {
        storageBackend.removeItem(KEYS.CLOUD_DB_URL);
      } else {
        storageBackend.setItem(KEYS.CLOUD_DB_URL, clean);
      }
    }
    cloudConnected = Boolean(clean);
    return clean;
  }

  function isCloudEnabled() {
    return !disableCloudSync && Boolean(getCloudUrl()) && typeof fetch === 'function';
  }

  function encodeEmailKey(email) {
    return normalizeEmail(email).replace(/[.#$\[\]\/]/g, '_');
  }

  async function cloudFetch(path, options = {}) {
    const base = getCloudUrl();
    if (!base || typeof fetch !== 'function') return null;
    const res = await fetch(`${base}/${path}.json`, {
      headers: { 'Content-Type': 'application/json' },
      ...options
    });
    if (!res.ok) {
      throw new Error(`Cloud DB error (HTTP ${res.status})`);
    }
    return await res.json();
  }

  async function syncFromCloud() {
    if (!isCloudEnabled()) {
      cloudConnected = false;
      return { synced: false, count: messagesCache.length };
    }
    try {
      // 1. Sinkronkan daftar surat dari Cloud
      const remoteMsgs = await cloudFetch('messages');
      const list = remoteMsgs && typeof remoteMsgs === 'object'
        ? Object.values(remoteMsgs).filter(m => m && m.id)
        : [];
      list.sort((a, b) => String(b.sentAt || '').localeCompare(String(a.sentAt || '')));
      messagesCache = list;

      // Perbarui cache IndexedDB lokal
      if (useIndexedDB && dbInstance) {
        await idbClear(dbInstance);
        for (const rec of list) {
          await idbPut(dbInstance, rec);
        }
      }

      // 2. Sinkronkan daftar akun dari Cloud (gabung dengan akun demo bawaan)
      const remoteAccs = await cloudFetch('accounts');
      if (remoteAccs && typeof remoteAccs === 'object') {
        const merged = DEFAULT_ACCOUNTS.map(a => ({ ...a }));
        for (const acc of Object.values(remoteAccs)) {
          if (acc && acc.email && !merged.some(m => normalizeEmail(m.email) === normalizeEmail(acc.email))) {
            merged.push(acc);
          }
        }
        safeSetJSON(KEYS.ACCOUNTS, merged);
      }

      cloudConnected = true;
      return { synced: true, count: messagesCache.length };
    } catch (err) {
      cloudConnected = false;
      console.warn('[SecureStorage] Gagal sinkronisasi Cloud DB:', err.message);
      throw err;
    }
  }

  function setStorageBackend(customBackend) {
    storageBackend = customBackend;
    useIndexedDB = false;
    dbInstance = null;
    disableCloudSync = true;
    messagesCache = safeGetJSON(KEYS.LEGACY_MESSAGES, []);
    if (!Array.isArray(messagesCache)) messagesCache = [];
  }

  function normalizeEmail(email) {
    return String(email || '').trim().toLowerCase();
  }

  function isValidEmail(email) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || '').trim());
  }

  function safeGetJSON(key, fallback) {
    if (!storageBackend) return fallback;
    try {
      const raw = storageBackend.getItem(key);
      if (raw === null || raw === undefined || raw === '') return fallback;
      return JSON.parse(raw);
    } catch (err) {
      console.warn(`[SecureStorage] JSON rusak pada key "${key}", menggunakan fallback.`, err);
      return fallback;
    }
  }

  function safeSetJSON(key, value) {
    if (!storageBackend) {
      throw new Error('Penyimpanan lokal tidak tersedia.');
    }
    try {
      storageBackend.setItem(key, JSON.stringify(value));
      return true;
    } catch (err) {
      if (
        err &&
        (err.name === 'QuotaExceededError' ||
          err.name === 'NS_ERROR_DOM_QUOTA_REACHED' ||
          err.code === 22)
      ) {
        throw new Error('Kuota penyimpanan browser penuh! Hapus sebagian pesan lama.');
      }
      throw new Error('Gagal menyimpan data: ' + (err.message || err));
    }
  }

  // =========================================================================
  // 1. INISIALISASI INDEXEDDB (KAPASITAS BESAR) + BERSIHKAN DATA LAMA
  // =========================================================================

  function openIDB() {
    return new Promise((resolve, reject) => {
      if (typeof indexedDB === 'undefined') {
        reject(new Error('IndexedDB tidak tersedia'));
        return;
      }
      const req = indexedDB.open(IDB_NAME, IDB_VERSION);
      req.onupgradeneeded = event => {
        const db = event.target.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE, { keyPath: 'id' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error('Gagal membuka IndexedDB'));
    });
  }

  function idbGetAll(db) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const store = tx.objectStore(IDB_STORE);
      const req = store.getAll();
      req.onsuccess = () => {
        const rows = Array.isArray(req.result) ? req.result : [];
        rows.sort((a, b) => String(b.sentAt || '').localeCompare(String(a.sentAt || '')));
        resolve(rows);
      };
      req.onerror = () => reject(req.error);
    });
  }

  function idbPut(db, record) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(record);
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => reject(tx.error || new Error('Gagal menulis ke IndexedDB'));
    });
  }

  function idbDelete(db, id) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).delete(id);
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => reject(tx.error || new Error('Gagal menghapus dari IndexedDB'));
    });
  }

  function idbClear(db) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).clear();
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => reject(tx.error || new Error('Gagal mengosongkan IndexedDB'));
    });
  }

  /**
   * Memulai storage: membuka IndexedDB berkapasitas besar dan membersihkan
   * data pesan lama yang menumpuk di localStorage agar kuota browser lega kembali.
   */
  async function init() {
    // Pembersihan satu kali akun-akun uji lama agar kembali bersih ke 2 akun demo bawaan
    if (storageBackend && typeof indexedDB !== 'undefined') {
      try {
        if (!storageBackend.getItem(KEYS.ACCOUNTS_CLEANED_FLAG)) {
          resetAccountsToDefault();
          storageBackend.setItem(KEYS.ACCOUNTS_CLEANED_FLAG, '1');
        }
      } catch (e) {
        // abaikan
      }
    }

    ensureDefaultAccounts();

    // Bersihkan key pesan lama di localStorage yang menyebabkan kuota penuh
    if (storageBackend && typeof indexedDB !== 'undefined') {
      try {
        storageBackend.removeItem(KEYS.LEGACY_MESSAGES);
      } catch (e) {
        // abaikan jika tidak bisa dihapus
      }
    }

    try {
      dbInstance = await openIDB();
      useIndexedDB = true;
      messagesCache = await idbGetAll(dbInstance);
    } catch (err) {
      console.warn('[SecureStorage] Fallback ke localStorage:', err.message);
      useIndexedDB = false;
      const legacy = safeGetJSON(KEYS.LEGACY_MESSAGES, []);
      messagesCache = Array.isArray(legacy) ? legacy : [];
    }

    // Jika Firebase Cloud DB sudah dikonfigurasi, tarik data terbaru dari Cloud
    if (isCloudEnabled()) {
      try {
        await syncFromCloud();
      } catch {
        // tetap jalan dengan cache lokal jika offline sementara
      }
    }

    return {
      engine: getStorageEngineName(),
      count: messagesCache.length
    };
  }

  function getStorageEngineName() {
    if (isCloudEnabled() && cloudConnected) return 'Firebase Cloud + IndexedDB';
    return useIndexedDB ? 'IndexedDB (Lokal)' : 'localStorage';
  }

  // =========================================================================
  // 2. MANAJEMEN AKUN & AUTENTIKASI
  // =========================================================================

  function ensureDefaultAccounts() {
    let accounts = safeGetJSON(KEYS.ACCOUNTS, null);
    if (!Array.isArray(accounts) || accounts.length === 0) {
      accounts = DEFAULT_ACCOUNTS.map(a => ({ ...a }));
      safeSetJSON(KEYS.ACCOUNTS, accounts);
      return accounts;
    }

    let updated = false;
    for (const def of DEFAULT_ACCOUNTS) {
      const exists = accounts.some(a => normalizeEmail(a.email) === normalizeEmail(def.email));
      if (!exists) {
        accounts.push({ ...def });
        updated = true;
      }
    }
    if (updated) {
      safeSetJSON(KEYS.ACCOUNTS, accounts);
    }
    return accounts;
  }

  function getAccounts() {
    return ensureDefaultAccounts();
  }

  function isDefaultAccount(email) {
    const target = normalizeEmail(email);
    return DEFAULT_ACCOUNTS.some(a => normalizeEmail(a.email) === target);
  }

  function deleteAccount(email) {
    const target = normalizeEmail(email);
    if (isDefaultAccount(target)) {
      throw new Error('Akun demo bawaan (Zaki & Doni) tidak dapat dihapus.');
    }
    const accounts = ensureDefaultAccounts();
    const filtered = accounts.filter(a => normalizeEmail(a.email) !== target);
    if (filtered.length === accounts.length) return false;
    safeSetJSON(KEYS.ACCOUNTS, filtered);

    // Jika akun yang dihapus sedang login, keluar dari sesi
    const current = getCurrentUser();
    if (current && normalizeEmail(current.email) === target) {
      logout();
    }
    return true;
  }

  function resetAccountsToDefault() {
    const fresh = DEFAULT_ACCOUNTS.map(a => ({ ...a }));
    safeSetJSON(KEYS.ACCOUNTS, fresh);
    const current = getCurrentUser();
    if (current && !isDefaultAccount(current.email)) {
      logout();
    }
    return fresh;
  }

  function registerAccount({ name, email, password, role }) {
    const cleanName = String(name || '').trim();
    const cleanEmail = normalizeEmail(email);
    const cleanPass = String(password || '');
    const cleanRole = String(role || 'Pengguna Portal Kampus').trim();

    if (cleanName.length < 2) throw new Error('Nama lengkap minimal 2 karakter.');
    if (!isValidEmail(cleanEmail)) throw new Error('Format email tidak valid.');
    if (cleanPass.length < 4) throw new Error('Password minimal 4 karakter.');

    const accounts = ensureDefaultAccounts();
    if (accounts.some(a => normalizeEmail(a.email) === cleanEmail)) {
      throw new Error(`Email ${cleanEmail} sudah terdaftar. Silakan gunakan email lain atau langsung login.`);
    }

    const newAcc = {
      email: cleanEmail,
      password: cleanPass,
      name: cleanName,
      role: cleanRole || 'Pengguna Portal Kampus'
    };
    accounts.push(newAcc);
    safeSetJSON(KEYS.ACCOUNTS, accounts);
    if (isCloudEnabled()) {
      cloudFetch(`accounts/${encodeEmailKey(cleanEmail)}`, {
        method: 'PUT',
        body: JSON.stringify(newAcc)
      }).catch(err => console.warn('[Cloud] Gagal simpan akun:', err));
    }
    return { email: newAcc.email, name: newAcc.name, role: newAcc.role };
  }

  function login(email, password) {
    const cleanEmail = normalizeEmail(email);
    const cleanPass = String(password || '');
    if (!cleanEmail || !cleanPass) {
      throw new Error('Email dan password wajib diisi.');
    }

    const accounts = ensureDefaultAccounts();
    const found = accounts.find(
      a => normalizeEmail(a.email) === cleanEmail && a.password === cleanPass
    );
    if (!found) {
      throw new Error('Email atau password tidak sesuai. Periksa kembali kredensial Anda.');
    }

    const sessionUser = {
      email: normalizeEmail(found.email),
      name: found.name,
      role: found.role || 'Pengguna Portal Kampus',
      loginAt: new Date().toISOString()
    };
    safeSetJSON(KEYS.SESSION, sessionUser);
    return sessionUser;
  }

  function loginWithGoogleProfile({ email, name, picture }) {
    const cleanEmail = normalizeEmail(email);
    if (!isValidEmail(cleanEmail)) {
      throw new Error('Email akun Google tidak valid.');
    }

    const accounts = ensureDefaultAccounts();
    let existing = accounts.find(a => normalizeEmail(a.email) === cleanEmail);
    if (!existing) {
      existing = {
        email: cleanEmail,
        password: '',
        name: String(name || cleanEmail).trim(),
        role: 'Akun Google (Gmail Terhubung)',
        authProvider: 'google',
        picture: picture || ''
      };
      accounts.push(existing);
      safeSetJSON(KEYS.ACCOUNTS, accounts);
      if (isCloudEnabled()) {
        cloudFetch(`accounts/${encodeEmailKey(cleanEmail)}`, {
          method: 'PUT',
          body: JSON.stringify(existing)
        }).catch(err => console.warn('[Cloud] Gagal simpan profil Google:', err));
      }
    }

    const sessionUser = {
      email: cleanEmail,
      name: String(name || existing.name).trim(),
      role: existing.role || 'Akun Google (Gmail Terhubung)',
      authProvider: 'google',
      picture: picture || existing.picture || '',
      loginAt: new Date().toISOString()
    };
    safeSetJSON(KEYS.SESSION, sessionUser);
    return sessionUser;
  }

  function getCurrentUser() {
    const session = safeGetJSON(KEYS.SESSION, null);
    if (!session || !session.email) return null;
    return session;
  }

  function logout() {
    if (!storageBackend) return;
    try {
      storageBackend.removeItem(KEYS.SESSION);
    } catch (err) {
      console.warn('[SecureStorage] Gagal menghapus sesi:', err);
    }
  }

  // =========================================================================
  // 3. MANAJEMEN SURAT / PESAN TERENKRIPSI (SIMPAN, BACA, UPDATE, HAPUS)
  // =========================================================================

  function syncLegacyFallback() {
    if (!useIndexedDB) {
      safeSetJSON(KEYS.LEGACY_MESSAGES, messagesCache);
    }
  }

  function getAllMessages() {
    return messagesCache.slice();
  }

  function saveMessage(messageObj) {
    const record = {
      id: messageObj.id || ('MSG-' + Date.now() + '-' + Math.random().toString(36).slice(2, 7).toUpperCase()),
      senderEmail: normalizeEmail(messageObj.senderEmail),
      senderName: String(messageObj.senderName || ''),
      senderRole: String(messageObj.senderRole || ''),
      recipientEmail: normalizeEmail(messageObj.recipientEmail),
      nomorSurat: String(messageObj.nomorSurat || ''),
      tanggalSurat: String(messageObj.tanggalSurat || ''),
      perihal: String(messageObj.perihal || ''),
      sentAt: messageObj.sentAt || new Date().toISOString(),
      status: messageObj.status || 'locked',
      verifiedAt: messageObj.verifiedAt || null,
      hasAttachment: Boolean(messageObj.hasAttachment),
      attachmentMeta: messageObj.attachmentMeta || null,
      ciphertextHex: String(messageObj.ciphertextHex || ''),
      sealToken: String(messageObj.sealToken || ''),
      numBlocks: Number(messageObj.numBlocks || 0),
      tampered: false,
      originalCiphertextHex: null,
      // Status lepas enkripsi permanen (setelah berhasil diverifikasi dengan kunci benar)
      isUnlocked: Boolean(messageObj.isUnlocked),
      unlockedAt: messageObj.unlockedAt || null,
      decryptedPayload: messageObj.decryptedPayload || null
    };

    messagesCache.unshift(record);

    if (useIndexedDB && dbInstance) {
      idbPut(dbInstance, record).catch(err => {
        console.error('[SecureStorage] Gagal simpan ke IndexedDB:', err);
      });
    } else {
      syncLegacyFallback();
    }

    if (isCloudEnabled()) {
      lastCloudWritePromise = cloudFetch(`messages/${record.id}`, {
        method: 'PUT',
        body: JSON.stringify(record)
      });
      lastCloudWritePromise.catch(err => console.error('[Cloud] Gagal upload surat ke Cloud:', err));
    } else {
      lastCloudWritePromise = null;
    }
    return record;
  }

  function getInboxFor(email) {
    const target = normalizeEmail(email);
    return messagesCache.filter(m => normalizeEmail(m.recipientEmail) === target);
  }

  function getUnreadInboxCount(email) {
    return getInboxFor(email).filter(m => m.status !== 'verified').length;
  }

  function getSentBy(email) {
    const sender = normalizeEmail(email);
    return messagesCache.filter(m => normalizeEmail(m.senderEmail) === sender);
  }

  async function fetchSingleMessageFromCloud(id) {
    if (!id) return null;
    const local = getMessageById(id);
    if (local) return local;
    if (!isCloudEnabled()) return null;
    try {
      const rec = await cloudFetch(`messages/${encodeURIComponent(id)}`);
      if (rec && rec.id) {
        messagesCache.unshift(rec);
        if (useIndexedDB && dbInstance) {
          idbPut(dbInstance, rec).catch(() => {});
        }
        return rec;
      }
      return null;
    } catch {
      return null;
    }
  }

  function getMessageById(id) {
    return messagesCache.find(m => m.id === id) || null;
  }

  function updateMessage(id, patch) {
    const idx = messagesCache.findIndex(m => m.id === id);
    if (idx === -1) return null;
    const updated = { ...messagesCache[idx], ...patch };
    messagesCache[idx] = updated;

    if (useIndexedDB && dbInstance) {
      idbPut(dbInstance, updated).catch(err => {
        console.error('[SecureStorage] Gagal update di IndexedDB:', err);
      });
    } else {
      syncLegacyFallback();
    }

    if (isCloudEnabled()) {
      cloudFetch(`messages/${id}`, {
        method: 'PUT',
        body: JSON.stringify(updated)
      }).catch(err => console.error('[Cloud] Gagal update surat di Cloud:', err));
    }
    return updated;
  }

  function deleteMessage(id) {
    const before = messagesCache.length;
    messagesCache = messagesCache.filter(m => m.id !== id);
    const removed = messagesCache.length < before;

    if (removed) {
      if (useIndexedDB && dbInstance) {
        idbDelete(dbInstance, id).catch(err => {
          console.error('[SecureStorage] Gagal hapus di IndexedDB:', err);
        });
      } else {
        syncLegacyFallback();
      }
      if (isCloudEnabled()) {
        cloudFetch(`messages/${id}`, { method: 'DELETE' }).catch(err =>
          console.error('[Cloud] Gagal hapus surat di Cloud:', err)
        );
      }
    }
    return removed;
  }

  function deleteMessagesByIds(ids) {
    const idSet = new Set(ids);
    const toDelete = messagesCache.filter(m => idSet.has(m.id)).map(m => m.id);
    messagesCache = messagesCache.filter(m => !idSet.has(m.id));

    if (useIndexedDB && dbInstance) {
      toDelete.forEach(id => {
        idbDelete(dbInstance, id).catch(err => {
          console.error('[SecureStorage] Gagal hapus batch di IndexedDB:', err);
        });
      });
    } else {
      syncLegacyFallback();
    }
    if (isCloudEnabled()) {
      toDelete.forEach(id => {
        cloudFetch(`messages/${id}`, { method: 'DELETE' }).catch(err =>
          console.error('[Cloud] Gagal hapus batch di Cloud:', err)
        );
      });
    }
    return toDelete.length;
  }

  function clearAllMessages() {
    messagesCache = [];
    if (useIndexedDB && dbInstance) {
      idbClear(dbInstance).catch(err => {
        console.error('[SecureStorage] Gagal kosongkan IndexedDB:', err);
      });
    } else {
      syncLegacyFallback();
    }
  }

  return {
    KEYS,
    DEFAULT_ACCOUNTS,
    init,
    getStorageEngineName,
    getCloudUrl,
    saveCloudUrl,
    isCloudEnabled,
    syncFromCloud,
    getLastCloudWritePromise: () => lastCloudWritePromise,
    setStorageBackend,
    normalizeEmail,
    isValidEmail,
    getAccounts,
    isDefaultAccount,
    deleteAccount,
    resetAccountsToDefault,
    registerAccount,
    login,
    loginWithGoogleProfile,
    getCurrentUser,
    logout,
    getAllMessages,
    saveMessage,
    getInboxFor,
    getUnreadInboxCount,
    getSentBy,
    getMessageById,
    fetchSingleMessageFromCloud,
    updateMessage,
    deleteMessage,
    deleteMessagesByIds,
    clearAllMessages
  };
}));
