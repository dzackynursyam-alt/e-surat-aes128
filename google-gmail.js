/**
 * Google Sign-In (GIS OAuth 2.0) & Gmail API Notification Module
 * --------------------------------------------------------------
 * Menghubungkan E-Surat Secure Portal dengan Akun Google asli & Gmail API
 * secara 100% client-side (cocok untuk localhost maupun deploy ke Netlify).
 *
 * Scope yang diminta:
 * - openid email profile (mengambil nama, email, & foto profil Google)
 * - https://www.googleapis.com/auth/gmail.send (mengirim notifikasi email asli via Gmail)
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.GoogleGmail = factory();
  }
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const CLIENT_ID_KEY = 'esurat_aes128_google_client_id_v1';
  const DEFAULT_CLIENT_ID = '367363856333-q2um4vcasgidad6bs02711m7r7lpm3sb.apps.googleusercontent.com';
  const GMAIL_SCOPES = 'openid email profile https://www.googleapis.com/auth/gmail.send';

  // Access token disimpan hanya di memori sesi tab (lebih aman daripada localStorage)
  let accessToken = null;
  let tokenExpiresAt = 0;

  function getClientId() {
    try {
      const saved = (localStorage.getItem(CLIENT_ID_KEY) || '').trim();
      return saved || DEFAULT_CLIENT_ID;
    } catch {
      return DEFAULT_CLIENT_ID;
    }
  }

  function saveClientId(clientId) {
    const clean = String(clientId || '').trim();
    try {
      if (!clean) {
        localStorage.removeItem(CLIENT_ID_KEY);
      } else {
        localStorage.setItem(CLIENT_ID_KEY, clean);
      }
    } catch (err) {
      throw new Error('Gagal menyimpan Google Client ID: ' + err.message);
    }
    return clean;
  }

  function isTokenActive() {
    return Boolean(accessToken && Date.now() < tokenExpiresAt - 15000);
  }

  function clearToken() {
    if (accessToken && typeof google !== 'undefined' && google.accounts && google.accounts.oauth2) {
      try {
        google.accounts.oauth2.revoke(accessToken, () => {});
      } catch {
        // abaikan
      }
    }
    accessToken = null;
    tokenExpiresAt = 0;
  }

  function isFileProtocol() {
    return typeof window !== 'undefined' && window.location && window.location.protocol === 'file:';
  }

  /**
   * Memulai login OAuth 2.0 Google dan mengambil profil akun + izin kirim Gmail.
   */
  function signInWithGoogle() {
    return new Promise((resolve, reject) => {
      if (isFileProtocol()) {
        reject(
          new Error(
            'Google Sign-In membutuhkan server HTTP/HTTPS (misal http://localhost atau Netlify), tidak bisa dijalankan langsung dari file:///. Jalankan dengan Live Server / npx serve atau deploy ke Netlify.'
          )
        );
        return;
      }

      const clientId = getClientId();
      if (!clientId) {
        reject(
          new Error(
            'Google OAuth Client ID belum diisi. Klik "⚙️ Pengaturan Google Client ID" di bawah tombol Google untuk memasukkannya.'
          )
        );
        return;
      }

      if (typeof google === 'undefined' || !google.accounts || !google.accounts.oauth2) {
        reject(
          new Error(
            'Skrip Google Identity Services belum termuat. Pastikan perangkat terhubung ke internet lalu refresh halaman.'
          )
        );
        return;
      }

      try {
        const tokenClient = google.accounts.oauth2.initTokenClient({
          client_id: clientId,
          scope: GMAIL_SCOPES,
          callback: async tokenResponse => {
            if (tokenResponse.error) {
              reject(new Error('Login Google dibatalkan atau gagal: ' + tokenResponse.error));
              return;
            }
            accessToken = tokenResponse.access_token;
            const expiresInSec = Number(tokenResponse.expires_in || 3500);
            tokenExpiresAt = Date.now() + expiresInSec * 1000;

            try {
              const res = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
                headers: { Authorization: 'Bearer ' + accessToken }
              });
              if (!res.ok) {
                throw new Error('Gagal mengambil profil akun Google.');
              }
              const profile = await res.json();
              resolve({
                email: String(profile.email || '').toLowerCase(),
                name: profile.name || profile.email,
                picture: profile.picture || '',
                gmailConnected: true
              });
            } catch (err) {
              reject(err);
            }
          }
        });

        tokenClient.requestAccessToken({ prompt: 'select_account consent' });
      } catch (err) {
        reject(new Error('Gagal memulai Google OAuth: ' + (err.message || err)));
      }
    });
  }

  /**
   * Encode string UTF-8 menjadi Base64URL sesuai spesifikasi Gmail API (RFC 2822).
   */
  function encodeBase64Url(str) {
    const bytes = new TextEncoder().encode(str);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function encodeMimeHeader(text) {
    return '=?UTF-8?B?' + btoa(unescape(encodeURIComponent(text))) + '?=';
  }

  /**
   * Mengirim notifikasi email NYATA ke kotak masuk Gmail penerima via Gmail API.
   * Catatan keamanan: Kode Rahasia AES-128 TIDAK ikut dikirim di email notifikasi.
   */
  async function sendGmailNotification({
    messageId,
    toEmail,
    senderName,
    senderEmail,
    nomorSurat,
    tanggalSurat,
    perihal,
    sealToken,
    hasAttachment,
    abstractSnippet,
    portalUrl
  }) {
    if (!isTokenActive()) {
      throw new Error('Sesi Gmail belum terhubung atau sudah kedaluwarsa. Silakan hubungkan ulang akun Google Anda.');
    }

    const subject = `[E-Surat AES-128] Surat Baru dari ${senderName} — ${nomorSurat}`;
    const rawOrigin = portalUrl || (typeof window !== 'undefined' ? window.location.origin + window.location.pathname : 'https://e-surat-aes128.netlify.app/');
    const baseUrl = rawOrigin.split('?')[0];
    const isHttp = baseUrl.startsWith('http://') || baseUrl.startsWith('https://');
    const verifyLink = isHttp && messageId ? `${baseUrl}?surat=${encodeURIComponent(messageId)}&mode=verify` : baseUrl;
    const abstractLink = isHttp && messageId ? `${baseUrl}?surat=${encodeURIComponent(messageId)}&mode=abstract` : baseUrl;

    const htmlBody = `
      <div style="font-family: Arial, sans-serif; max-width: 620px; margin: 0 auto; border: 1px solid #cbd5e1; border-radius: 14px; overflow: hidden; background: #ffffff;">
        <div style="background: #0f172a; color: #ffffff; padding: 20px 24px;">
          <h2 style="margin: 0; font-size: 18px;">E-Surat Secure Portal (AES-128)</h2>
          <p style="margin: 4px 0 0; font-size: 12px; color: #94a3b8;">Surat Elektronik Terenkripsi Standar FIPS-197 • Tanpa Perlu Login Portal</p>
        </div>

        <div style="padding: 22px 24px; color: #1e293b; font-size: 14px; line-height: 1.6;">
          <p style="margin-top: 0;">Halo,</p>
          <p>Anda menerima <strong>1 surat${hasAttachment ? ' &amp; lampiran file' : ''} terenkripsi AES-128</strong> dari <strong>${senderName}</strong>:</p>

          <table style="width: 100%; border-collapse: collapse; background: #f8fafc; border: 1px solid #e2e8f0; margin: 14px 0; font-size: 13px;">
            <tr><td style="padding: 8px 12px; color: #64748b; width: 130px;">Pengirim</td><td style="padding: 8px 12px; font-weight: bold;">${senderName} (${senderEmail})</td></tr>
            <tr><td style="padding: 8px 12px; color: #64748b;">Nomor Surat</td><td style="padding: 8px 12px; font-family: monospace; font-weight: bold;">${nomorSurat}</td></tr>
            <tr><td style="padding: 8px 12px; color: #64748b;">Tanggal Surat</td><td style="padding: 8px 12px;">${tanggalSurat}</td></tr>
            <tr><td style="padding: 8px 12px; color: #64748b;">Token Segel</td><td style="padding: 8px 12px; font-family: monospace; font-size: 11px; color: #1d4ed8;">${sealToken}</td></tr>
          </table>

          <!-- OPSI 1: BUKA SURAT ASLI DENGAN KODE RAHASIA -->
          <div style="background: #eff6ff; border: 1px solid #bfdbfe; border-radius: 10px; padding: 14px 16px; margin: 16px 0;">
            <div style="font-weight: bold; color: #1e3a8a; font-size: 13px; margin-bottom: 6px;">1. Buka Surat Asli &amp; Verifikasi Tanda Tangan Digital</div>
            <p style="margin: 0 0 12px; font-size: 12px; color: #334155;">
              Klik tombol di bawah lalu masukkan <strong>Kode Rahasia AES-128</strong> dari pengirim untuk mendekripsi isi asli${hasAttachment ? ' dan mengunduh lampiran asli' : ''} (langsung terbuka tanpa perlu login).
            </p>
            ${isHttp ? `<a href="${verifyLink}" style="display: inline-block; background: #1e3a8a; color: #ffffff; text-decoration: none; padding: 10px 18px; border-radius: 8px; font-weight: bold; font-size: 13px;">🔓 Buka Surat Asli (Masukkan Kode Rahasia)</a>` : ''}
          </div>

          <!-- OPSI 2: LIHAT SURAT TERENKRIPSI (ABSTRAK TANPA KODE) -->
          <div style="background: #fffbeb; border: 1px solid #fde68a; border-radius: 10px; padding: 14px 16px; margin: 16px 0;">
            <div style="font-weight: bold; color: #92400e; font-size: 13px; margin-bottom: 6px;">2. Lihat Surat Terenkripsi (Abstrak — Tanpa Kode Rahasia)</div>
            <p style="margin: 0 0 10px; font-size: 12px; color: #78350f;">
              Tanpa kode rahasia, isi surat dan lampiran tetap dapat dilihat namun tampil dalam bentuk <strong>teks acak/abstrak terenkripsi AES-128</strong>:
            </p>
            ${abstractSnippet ? `<div style="background: #0f172a; color: #34d399; font-family: monospace; font-size: 11px; padding: 10px 12px; border-radius: 6px; word-break: break-all; margin-bottom: 12px;">${abstractSnippet}</div>` : ''}
            ${isHttp ? `<a href="${abstractLink}" style="display: inline-block; background: #d97706; color: #ffffff; text-decoration: none; padding: 10px 18px; border-radius: 8px; font-weight: bold; font-size: 13px;">👁️ Lihat Surat &amp; File Abstrak (Tanpa Kode)</a>` : ''}
          </div>
        </div>

        <div style="background: #f1f5f9; padding: 12px 24px; font-size: 11px; color: #64748b; text-align: center;">
          Dikirim otomatis melalui Gmail API • E-Surat Secure Portal (AES-128)
        </div>
      </div>
    `;

    const rawMime = [
      `To: ${toEmail}`,
      `From: ${encodeMimeHeader(senderName)} <${senderEmail}>`,
      `Subject: ${encodeMimeHeader(subject)}`,
      'MIME-Version: 1.0',
      'Content-Type: text/html; charset="UTF-8"',
      '',
      htmlBody
    ].join('\r\n');

    const response = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/messages/send', {
      method: 'POST',
      headers: {
        Authorization: 'Bearer ' + accessToken,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        raw: encodeBase64Url(rawMime)
      })
    });

    if (!response.ok) {
      const errData = await response.json().catch(() => ({}));
      const reason = (errData.error && errData.error.message) || `HTTP ${response.status}`;
      throw new Error('Gagal mengirim notifikasi Gmail: ' + reason);
    }

    return await response.json();
  }

  /**
   * Fallback praktis: membuat tautan Gmail Web Compose jika user login dengan akun lokal
   * (belum mengaitkan Google OAuth Client ID).
   */
  function buildGmailComposeUrl({ messageId, toEmail, senderName, nomorSurat, tanggalSurat, sealToken, hasAttachment }) {
    const baseUrl = (typeof window !== 'undefined' && window.location.origin.startsWith('http'))
      ? window.location.origin + window.location.pathname
      : 'https://e-surat-aes128.netlify.app/';
    const verifyLink = messageId ? `${baseUrl}?surat=${encodeURIComponent(messageId)}&mode=verify` : baseUrl;
    const abstractLink = messageId ? `${baseUrl}?surat=${encodeURIComponent(messageId)}&mode=abstract` : baseUrl;

    const subject = `[E-Surat AES-128] Surat Baru dari ${senderName} — ${nomorSurat}`;
    const body =
      `Halo,\n\n` +
      `Anda menerima 1 surat${hasAttachment ? ' & lampiran file' : ''} terenkripsi AES-128 baru:\n` +
      `- Pengirim      : ${senderName}\n` +
      `- Nomor Surat   : ${nomorSurat}\n` +
      `- Tanggal Surat : ${tanggalSurat}\n` +
      `- Token Segel   : ${sealToken}\n\n` +
      `1) BUKA SURAT ASLI (Masukkan Kode Rahasia dari pengirim, tanpa perlu login):\n${verifyLink}\n\n` +
      `2) LIHAT SURAT TERENKRIPSI / ABSTRAK (Tanpa Kode Rahasia):\n${abstractLink}\n`;

    return (
      'https://mail.google.com/mail/?view=cm&fs=1' +
      '&to=' + encodeURIComponent(toEmail) +
      '&su=' + encodeURIComponent(subject) +
      '&body=' + encodeURIComponent(body)
    );
  }

  return {
    getClientId,
    saveClientId,
    isTokenActive,
    clearToken,
    isFileProtocol,
    signInWithGoogle,
    sendGmailNotification,
    buildGmailComposeUrl
  };
}));
