/**
 * App Controller — E-Surat Secure Portal (AES-128)
 * ------------------------------------------------
 * Mengelola autentikasi Login/Register/Logout, navigasi Dashboard 3 tab,
 * pengiriman surat terenkripsi AES-128 + lampiran Base64, kotak masuk & notifikasi,
 * verifikasi Kode Rahasia + Tanda Tangan Digital SVG otomatis, simulasi manipulasi
 * integritas (Ubah 1 Huruf), serta panel Visualizer FIPS-197 ("Lihat Proses AES-128").
 */

(function () {
  'use strict';

  const AES = window.AES128;
  const Store = window.SecureStorage;
  const Gmail = window.GoogleGmail || null;

  if (!AES || !Store) {
    console.error('[App] Gagal memuat aes-core.js atau storage.js.');
    return;
  }

  const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MB (didukung IndexedDB kapasitas besar)

  // =========================================================================
  // 1. STATE APLIKASI & REFERENSI DOM
  // =========================================================================

  const state = {
    currentUser: null,
    authMode: 'login',       // 'login' | 'register'
    activeDashTab: 'compose',
    pendingAttachment: null, // { name, type, size, dataUrl }
    activeVerifyMsgId: null,
    verifyModalViewMode: 'verify', // 'verify' | 'attachment-preview'
    lastVerifiedContext: null, // { plaintextSample, key, nomorSurat }
    vizMessageId: null,
    vizData: null,
    vizTab: 'matrix',
    vizRoundMode: 'all',
    vizRoundStep: 0
  };

  const els = {
    // Views
    viewLogin: document.getElementById('view-login'),
    viewDashboard: document.getElementById('view-dashboard'),

    // Auth
    authFormTitle: document.getElementById('auth-form-title'),
    btnToggleAuthMode: document.getElementById('btn-toggle-auth-mode'),
    authAlert: document.getElementById('auth-alert'),
    btnGoogleSignIn: document.getElementById('btn-google-signin'),
    googleConfigStatus: document.getElementById('google-config-status'),
    btnToggleGoogleConfig: document.getElementById('btn-toggle-google-config'),
    googleConfigPanel: document.getElementById('google-config-panel'),
    googleClientIdInput: document.getElementById('google-client-id-input'),
    btnSaveGoogleClientId: document.getElementById('btn-save-google-client-id'),
    firebaseUrlInput: document.getElementById('firebase-url-input'),
    btnSaveFirebaseUrl: document.getElementById('btn-save-firebase-url'),
    firebaseConfigStatus: document.getElementById('firebase-config-status'),
    formLogin: document.getElementById('form-login'),
    loginEmail: document.getElementById('login-email'),
    loginPassword: document.getElementById('login-password'),
    formRegister: document.getElementById('form-register'),
    regName: document.getElementById('reg-name'),
    regRole: document.getElementById('reg-role'),
    regEmail: document.getElementById('reg-email'),
    regPassword: document.getElementById('reg-password'),

    // Header
    userDisplayName: document.getElementById('user-display-name'),
    userDisplayEmail: document.getElementById('user-display-email'),
    userRoleLabel: document.getElementById('user-role-label'),
    btnHeaderCloud: document.getElementById('btn-header-cloud'),
    headerCloudDot: document.getElementById('header-cloud-dot'),
    headerCloudText: document.getElementById('header-cloud-text'),
    btnHeaderGmail: document.getElementById('btn-header-gmail'),
    headerGmailDot: document.getElementById('header-gmail-dot'),
    headerGmailText: document.getElementById('header-gmail-text'),
    btnHeaderNotif: document.getElementById('btn-header-notif'),
    headerNotifText: document.getElementById('header-notif-text'),
    btnLogout: document.getElementById('btn-logout'),

    // Global Dashboard Alert
    dashAlert: document.getElementById('dash-alert'),
    dashAlertText: document.getElementById('dash-alert-text'),
    dashAlertGmailLink: document.getElementById('dash-alert-gmail-link'),
    btnCloseDashAlert: document.getElementById('btn-close-dash-alert'),

    // Tabs
    dashTabs: document.querySelectorAll('.dash-tab'),
    tabInboxBadge: document.getElementById('tab-inbox-badge'),
    tabSentCount: document.getElementById('tab-sent-count'),
    panelCompose: document.getElementById('panel-compose'),
    panelInbox: document.getElementById('panel-inbox'),
    panelSent: document.getElementById('panel-sent'),

    // Compose Form
    formSendLetter: document.getElementById('form-send-letter'),
    btnFillSampleLetter: document.getElementById('btn-fill-sample-letter'),
    btnResetCompose: document.getElementById('btn-reset-compose'),
    sendRecipient: document.getElementById('send-recipient'),
    recipientQuickPicks: document.getElementById('recipient-quick-picks'),
    sendNomor: document.getElementById('send-nomor'),
    sendTanggal: document.getElementById('send-tanggal'),
    sendPerihal: document.getElementById('send-perihal'),
    sendBody: document.getElementById('send-body'),
    sendFile: document.getElementById('send-file'),
    sendFileInfo: document.getElementById('send-file-info'),
    sendKey: document.getElementById('send-key'),
    sendKeyCounter: document.getElementById('send-key-counter'),
    sendKeyBar: document.getElementById('send-key-bar'),
    sendKeyHint: document.getElementById('send-key-hint'),
    sendNotifyGmail: document.getElementById('send-notify-gmail'),
    sendGmailNote: document.getElementById('send-gmail-note'),

    // Inbox & Sent
    inboxNotifBanner: document.getElementById('inbox-notif-banner'),
    inboxNotifBannerText: document.getElementById('inbox-notif-banner-text'),
    btnSyncInbox: document.getElementById('btn-sync-inbox'),
    inboxTotalPill: document.getElementById('inbox-total-pill'),
    btnClearInbox: document.getElementById('btn-clear-inbox'),
    inboxList: document.getElementById('inbox-list'),
    sentTotalPill: document.getElementById('sent-total-pill'),
    btnClearSent: document.getElementById('btn-clear-sent'),
    sentList: document.getElementById('sent-list'),

    // Modal Verify
    modalVerify: document.getElementById('modal-verify'),
    modalVerifyTitle: document.getElementById('modal-verify-title'),
    modalCipherSection: document.getElementById('modal-cipher-section'),
    btnCloseVerifyModal: document.getElementById('btn-close-verify-modal'),
    modalVerifyMeta: document.getElementById('modal-verify-meta'),
    btnTamperDemo: document.getElementById('btn-tamper-demo'),
    modalCipherPreview: document.getElementById('modal-cipher-preview'),
    modalSealPreview: document.getElementById('modal-seal-preview'),
    modalTamperIndicator: document.getElementById('modal-tamper-indicator'),
    formVerifyKey: document.getElementById('form-verify-key'),
    verifyKeyInput: document.getElementById('verify-key-input'),
    verifyStatusArea: document.getElementById('verify-status-area'),
    lockedLetterPreview: document.getElementById('locked-letter-preview'),
    lockedNomor: document.getElementById('locked-nomor'),
    lockedTanggal: document.getElementById('locked-tanggal'),
    lockedSender: document.getElementById('locked-sender'),
    lockedRecipient: document.getElementById('locked-recipient'),
    lockedPerihalAbstract: document.getElementById('locked-perihal-abstract'),
    lockedBodyAbstract: document.getElementById('locked-body-abstract'),
    lockedAttachmentBox: document.getElementById('locked-attachment-box'),
    lockedAttachmentTitle: document.getElementById('locked-attachment-title'),
    lockedAttachmentAbstract: document.getElementById('locked-attachment-abstract'),
    btnOpenEncryptedFile: document.getElementById('btn-open-encrypted-file'),
    btnDownloadEncryptedFile: document.getElementById('btn-download-encrypted-file'),
    verifiedLetterContainer: document.getElementById('verified-letter-container'),
    letterNomor: document.getElementById('letter-nomor'),
    letterTanggal: document.getElementById('letter-tanggal'),
    letterSender: document.getElementById('letter-sender'),
    letterRecipient: document.getElementById('letter-recipient'),
    letterPerihal: document.getElementById('letter-perihal'),
    letterBody: document.getElementById('letter-body'),
    letterAttachmentBox: document.getElementById('letter-attachment-box'),
    letterAttachmentName: document.getElementById('letter-attachment-name'),
    letterAttachmentSize: document.getElementById('letter-attachment-size'),
    btnOpenDecryptedFile: document.getElementById('btn-open-decrypted-file'),
    letterAttachmentDownload: document.getElementById('letter-attachment-download'),
    sigSenderName: document.getElementById('sig-sender-name'),
    sigVerifiedTime: document.getElementById('sig-verified-time'),
    sigSealShort: document.getElementById('sig-seal-short'),
    btnUnlockPermanent: document.getElementById('btn-unlock-permanent'),
    btnRelockMessage: document.getElementById('btn-relock-message'),
    btnOpenVizFromVerify: document.getElementById('btn-open-viz-from-verify'),

    // Modal Visualizer
    modalVisualizer: document.getElementById('modal-visualizer'),
    btnCloseVizModal: document.getElementById('btn-close-viz-modal'),
    vizSubtitle: document.getElementById('viz-subtitle'),
    formVizKey: document.getElementById('form-viz-key'),
    vizKeyInput: document.getElementById('viz-key-input'),
    vizError: document.getElementById('viz-error'),
    vizBodyContent: document.getElementById('viz-body-content'),
    vizTabs: document.querySelectorAll('.viz-tab'),
    vizPanelMatrix: document.getElementById('viz-panel-matrix'),
    vizPanelKeys: document.getElementById('viz-panel-keys'),
    vizPanelRounds: document.getElementById('viz-panel-rounds'),
    vizRoundsAll: document.getElementById('viz-rounds-all'),
    vizRoundsStep: document.getElementById('viz-rounds-step'),
    vizStepper: document.getElementById('viz-stepper'),
    vizPrevRound: document.getElementById('viz-prev-round'),
    vizNextRound: document.getElementById('viz-next-round'),
    vizStepLabel: document.getElementById('viz-step-label'),
    vizRoundsContainer: document.getElementById('viz-rounds-container')
  };

  // =========================================================================
  // 2. HELPER FORMAT & NOTIFIKASI
  // =========================================================================

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatDateTime(iso) {
    if (!iso) return '—';
    try {
      return new Date(iso).toLocaleString('id-ID', {
        day: '2-digit',
        month: 'short',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
      });
    } catch {
      return iso;
    }
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
  }

  function showAuthAlert(type, msg) {
    const cls = type === 'error'
      ? 'bg-rose-50 border-rose-300 text-rose-800'
      : 'bg-emerald-50 border-emerald-300 text-emerald-800';
    els.authAlert.className = `rounded-xl px-3.5 py-2.5 text-xs border font-medium ${cls}`;
    els.authAlert.textContent = msg;
  }

  function hideAuthAlert() {
    els.authAlert.classList.add('hidden');
  }

  function showDashAlert(type, msg, gmailComposeUrl = '') {
    const map = {
      success: 'bg-emerald-50 border-emerald-300 text-emerald-900',
      error: 'bg-rose-50 border-rose-300 text-rose-900',
      info: 'bg-blue-50 border-blue-300 text-blue-900'
    };
    els.dashAlert.className = `rounded-xl px-4 py-3 text-sm border flex flex-wrap items-center justify-between gap-3 ${map[type] || map.info}`;
    els.dashAlertText.textContent = msg;
    if (gmailComposeUrl) {
      els.dashAlertGmailLink.href = gmailComposeUrl;
      els.dashAlertGmailLink.classList.remove('hidden');
    } else {
      els.dashAlertGmailLink.classList.add('hidden');
    }
  }

  function hideDashAlert() {
    els.dashAlert.classList.add('hidden');
  }

  // =========================================================================
  // 3. AUTENTIKASI (LOGIN, REGISTER, LOGOUT)
  // =========================================================================

  function setAuthMode(mode) {
    state.authMode = mode;
    hideAuthAlert();
    if (mode === 'login') {
      els.authFormTitle.textContent = 'Masuk ke Portal Akun Resmi';
      els.btnToggleAuthMode.textContent = 'Daftar Akun Baru';
      els.formLogin.classList.remove('hidden');
      els.formRegister.classList.add('hidden');
    } else {
      els.authFormTitle.textContent = 'Daftar Akun Portal Baru';
      els.btnToggleAuthMode.textContent = 'Sudah Punya Akun? Login';
      els.formLogin.classList.add('hidden');
      els.formRegister.classList.remove('hidden');
    }
  }

  function updateCloudStatusUI() {
    const url = Store.getCloudUrl();
    if (els.firebaseUrlInput) {
      els.firebaseUrlInput.value = url;
    }
    if (url) {
      els.firebaseConfigStatus.textContent = 'Cloud Sync Aktif ✓ — Surat tersinkronisasi antar HP/laptop.';
      els.firebaseConfigStatus.className = 'text-[10px] text-emerald-700 font-semibold';
      els.btnHeaderCloud.className = 'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-semibold bg-blue-500/20 text-blue-200 border border-blue-400/40 transition cursor-pointer';
      els.headerCloudDot.className = 'w-2 h-2 rounded-full bg-blue-400';
      els.headerCloudText.textContent = 'Cloud Sync Aktif';
    } else {
      els.firebaseConfigStatus.textContent = 'Mode saat ini: Penyimpanan Lokal (IndexedDB)';
      els.firebaseConfigStatus.className = 'text-[10px] text-slate-500';
      els.btnHeaderCloud.className = 'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition cursor-pointer';
      els.headerCloudDot.className = 'w-2 h-2 rounded-full bg-slate-400';
      els.headerCloudText.textContent = 'Lokal Only';
    }
  }

  async function handleManualCloudSync(silent = false) {
    if (!Store.isCloudEnabled()) {
      if (!silent) {
        const entered = prompt(
          'Masukkan URL Firebase Realtime Database Anda (contoh: https://nama-project-default-rtdb.asia-southeast1.firebasedatabase.app):',
          Store.getCloudUrl()
        );
        if (entered === null) return;
        try {
          Store.saveCloudUrl(entered);
          updateCloudStatusUI();
        } catch (err) {
          showDashAlert('error', err.message);
          return;
        }
      } else {
        return;
      }
    }

    try {
      const res = await Store.syncFromCloud();
      updateCloudStatusUI();
      if (state.currentUser) {
        renderRecipientQuickPicks();
        refreshDashboardData();
      }
      if (!silent) {
        showDashAlert('success', `Sinkronisasi Cloud berhasil! Total ${res.count} surat tersinkronisasi antar perangkat.`);
      }
    } catch (err) {
      if (!silent) {
        showDashAlert('error', 'Gagal menyinkronkan ke Firebase Cloud: ' + (err.message || err));
      }
    }
  }

  function updateGoogleStatusUI() {
    if (!Gmail) return;
    const cid = Gmail.getClientId();
    if (els.googleClientIdInput) {
      els.googleClientIdInput.value = cid;
    }
    if (cid) {
      els.googleConfigStatus.textContent = 'Status: Google Client ID terpasang ✓';
      els.googleConfigStatus.className = 'text-emerald-700 font-semibold';
    } else {
      els.googleConfigStatus.textContent = 'Status: Client ID belum diatur';
      els.googleConfigStatus.className = 'text-slate-500';
    }

    const connected = Gmail.isTokenActive();
    if (connected) {
      els.btnHeaderGmail.className = 'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-semibold bg-emerald-500/20 text-emerald-300 border border-emerald-400/40 transition cursor-pointer';
      els.headerGmailDot.className = 'w-2 h-2 rounded-full bg-emerald-400';
      els.headerGmailText.textContent = 'Gmail API Aktif';
      els.sendGmailNote.textContent = 'Terhubung ke Gmail API ✓ — notifikasi email akan terkirim otomatis langsung ke kotak masuk Gmail penerima.';
      els.sendGmailNote.className = 'text-[11px] text-emerald-700 font-medium';
    } else {
      els.btnHeaderGmail.className = 'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition cursor-pointer';
      els.headerGmailDot.className = 'w-2 h-2 rounded-full bg-amber-400';
      els.headerGmailText.textContent = 'Hubungkan Gmail';
      els.sendGmailNote.textContent = 'Belum terhubung Gmail API — setelah terkirim akan tersedia tombol 1-klik "Kirim Notif via Gmail Web" (atau hubungkan akun Google untuk pengiriman otomatis).';
      els.sendGmailNote.className = 'text-[11px] text-blue-800/80';
    }
  }

  async function handleGoogleSignIn(fromHeader = false) {
    if (!Gmail) return;
    hideAuthAlert();
    if (fromHeader) hideDashAlert();
    try {
      const profile = await Gmail.signInWithGoogle();
      Store.loginWithGoogleProfile(profile);
      state.activeDashTab = 'compose';
      renderViewForSession();
      updateGoogleStatusUI();
      showDashAlert('success', `Akun Google ${profile.name} (${profile.email}) berhasil terhubung! Notifikasi Gmail otomatis kini aktif.`);
    } catch (err) {
      if (fromHeader) {
        showDashAlert('error', err.message || 'Gagal menghubungkan akun Google.');
      } else {
        showAuthAlert('error', err.message || 'Gagal masuk dengan akun Google.');
        if (err.message && err.message.includes('Client ID')) {
          els.googleConfigPanel.classList.remove('hidden');
        }
      }
    }
  }

  function renderViewForSession() {
    const user = Store.getCurrentUser();
    state.currentUser = user;
    updateGoogleStatusUI();
    updateCloudStatusUI();

    if (!user) {
      els.viewLogin.classList.remove('hidden');
      els.viewDashboard.classList.add('hidden');
      setAuthMode('login');
      return;
    }

    els.viewLogin.classList.add('hidden');
    els.viewDashboard.classList.remove('hidden');
    els.userDisplayName.textContent = user.name;
    els.userDisplayEmail.textContent = user.email;
    els.userRoleLabel.textContent = `${user.name} (${user.role || 'Pengguna'})`;

    // Default tanggal surat hari ini
    if (!els.sendTanggal.value) {
      els.sendTanggal.value = new Date().toISOString().slice(0, 10);
    }

    renderRecipientQuickPicks();
    refreshDashboardData();
    switchDashTab(state.activeDashTab);
  }

  function renderRecipientQuickPicks() {
    const accounts = Store.getAccounts().filter(
      a => Store.normalizeEmail(a.email) !== Store.normalizeEmail(state.currentUser.email)
    );
    els.recipientQuickPicks.innerHTML = accounts
      .map(a => {
        const canDelete = !Store.isDefaultAccount(a.email);
        const delBtn = canDelete
          ? `<button type="button" data-del-acc="${escapeHtml(a.email)}" class="btn-del-acc ml-1 text-rose-500 hover:text-rose-700 font-bold cursor-pointer" title="Hapus akun ini">×</button>`
          : '';
        return `
          <span class="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] bg-slate-100 hover:bg-blue-50 text-slate-700 border border-slate-200 transition">
            <button type="button" data-pick-email="${escapeHtml(a.email)}" class="btn-pick-recipient hover:text-blue-900 cursor-pointer">
              ${escapeHtml(a.name)} (${escapeHtml(a.email)})
            </button>
            ${delBtn}
          </span>
        `;
      })
      .join('');

    els.recipientQuickPicks.querySelectorAll('.btn-pick-recipient').forEach(btn => {
      btn.addEventListener('click', () => {
        els.sendRecipient.value = btn.dataset.pickEmail;
      });
    });

    els.recipientQuickPicks.querySelectorAll('.btn-del-acc').forEach(btn => {
      btn.addEventListener('click', () => {
        const email = btn.dataset.delAcc;
        if (!confirm(`Hapus akun ${email} dari daftar?`)) return;
        try {
          Store.deleteAccount(email);
          renderRecipientQuickPicks();
          showDashAlert('info', `Akun ${email} berhasil dihapus.`);
        } catch (err) {
          showDashAlert('error', err.message);
        }
      });
    });
  }

  // =========================================================================
  // 4. NAVIGASI DASHBOARD & REFRESH DATA
  // =========================================================================

  function switchDashTab(tab) {
    state.activeDashTab = tab;
    els.dashTabs.forEach(btn => {
      btn.classList.toggle('active', btn.dataset.dashTab === tab);
    });
    els.panelCompose.classList.toggle('hidden', tab !== 'compose');
    els.panelInbox.classList.toggle('hidden', tab !== 'inbox');
    els.panelSent.classList.toggle('hidden', tab !== 'sent');
  }

  function refreshDashboardData() {
    if (!state.currentUser) return;
    const email = state.currentUser.email;
    const inbox = Store.getInboxFor(email);
    const sent = Store.getSentBy(email);
    const unverifiedList = inbox.filter(m => m.status !== 'verified');
    const unreadCount = unverifiedList.length;

    // Header & Tab Badges
    if (unreadCount > 0) {
      els.btnHeaderNotif.classList.remove('hidden');
      els.btnHeaderNotif.classList.add('inline-flex');
      els.headerNotifText.textContent = `${unreadCount} Pesan Baru`;
      els.tabInboxBadge.classList.remove('hidden');
      els.tabInboxBadge.textContent = String(unreadCount);

      // Notifikasi spesifik pengirim (contoh: "Ada 1 pesan/file baru dari Zaki Akbar")
      const senderNames = [...new Set(unverifiedList.map(m => m.senderName))];
      els.inboxNotifBanner.classList.remove('hidden');
      els.inboxNotifBannerText.textContent = `Ada ${unreadCount} pesan/file baru dari ${senderNames.join(', ')} yang berstatus TERKUNCI (Belum Diverifikasi).`;
    } else {
      els.btnHeaderNotif.classList.add('hidden');
      els.btnHeaderNotif.classList.remove('inline-flex');
      els.tabInboxBadge.classList.add('hidden');
      els.inboxNotifBanner.classList.add('hidden');
    }

    els.tabSentCount.textContent = String(sent.length);
    els.inboxTotalPill.textContent = `${inbox.length} surat`;
    els.sentTotalPill.textContent = `${sent.length} surat`;
    els.btnClearInbox.classList.toggle('hidden', inbox.length === 0);
    els.btnClearSent.classList.toggle('hidden', sent.length === 0);

    renderInboxList(inbox);
    renderSentList(sent);
  }

  function renderInboxList(inbox) {
    if (inbox.length === 0) {
      els.inboxList.innerHTML = `
        <div class="p-10 text-center text-sm text-slate-500">
          Belum ada surat masuk untuk <strong>${escapeHtml(state.currentUser.email)}</strong>.
        </div>
      `;
      return;
    }

    els.inboxList.innerHTML = inbox
      .map(msg => {
        const isVerified = msg.status === 'verified' && !msg.tampered;
        const isUnlocked = Boolean(msg.isUnlocked && msg.decryptedPayload && !msg.tampered);
        const statusBadge = msg.tampered
          ? '<span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-rose-100 text-rose-800 border border-rose-300">⚠️ DATA TERMANIPULASI</span>'
          : isUnlocked
            ? '<span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-blue-100 text-blue-800 border border-blue-300">🔓 TERBUKA (Enkripsi Dilepas)</span>'
            : isVerified
              ? '<span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-emerald-100 text-emerald-800 border border-emerald-300">✓ TERVERIFIKASI</span>'
              : '<span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-amber-100 text-amber-900 border border-amber-300">🔒 TERKUNCI (Belum Diverifikasi)</span>';

        const subjectDisplay = (isVerified || isUnlocked)
          ? escapeHtml(msg.perihal)
          : '<span class="italic text-slate-400">[Isi Terenkripsi AES-128 — Masukkan Kode Rahasia untuk Membuka]</span>';

        const attachBadge = msg.hasAttachment
          ? `<button type="button" data-open-attach="${escapeHtml(msg.id)}" class="btn-open-attach px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-blue-50 hover:bg-blue-100 text-blue-700 hover:text-blue-900 border border-blue-200 hover:border-blue-400 transition cursor-pointer" title="Klik untuk melihat pratinjau surat abstrak &amp; lampiran terenkripsi">📎 Lampiran</button>`
          : '';

        return `
          <div class="p-4 sm:p-5 hover:bg-slate-50 transition flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div class="space-y-1 min-w-0">
              <div class="flex flex-wrap items-center gap-2">
                <span class="text-sm font-bold text-slate-900">${escapeHtml(msg.senderName)}</span>
                <span class="text-xs font-mono-code text-slate-500">&lt;${escapeHtml(msg.senderEmail)}&gt;</span>
                ${statusBadge}
                ${attachBadge}
              </div>
              <div class="text-xs text-slate-700">
                <span class="font-mono-code font-semibold text-blue-900">${escapeHtml(msg.nomorSurat)}</span> — ${subjectDisplay}
              </div>
              <div class="text-[11px] text-slate-400">
                Diterima: ${formatDateTime(msg.sentAt)} • ${msg.numBlocks} blok AES-128
              </div>
            </div>
            <div class="shrink-0 flex items-center gap-2">
              <button
                type="button"
                data-open-msg="${escapeHtml(msg.id)}"
                class="btn-open-verify px-4 py-2 rounded-xl text-xs font-semibold bg-blue-800 hover:bg-blue-900 text-white transition cursor-pointer"
              >
                ${isUnlocked ? '📄 Buka Langsung' : isVerified ? 'Buka Surat' : '🔓 Buka & Verifikasi'}
              </button>
              <button
                type="button"
                data-delete-msg="${escapeHtml(msg.id)}"
                class="btn-delete-msg px-3 py-2 rounded-xl text-xs font-semibold bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200 transition cursor-pointer"
                title="Hapus surat ini"
              >
                🗑️ Hapus
              </button>
            </div>
          </div>
        `;
      })
      .join('');

    els.inboxList.querySelectorAll('.btn-open-verify').forEach(btn => {
      btn.addEventListener('click', () => openVerifyModal(btn.dataset.openMsg));
    });
    els.inboxList.querySelectorAll('.btn-open-attach').forEach(btn => {
      btn.addEventListener('click', () => openVerifyModal(btn.dataset.openAttach, { focusAttachment: true }));
    });
    els.inboxList.querySelectorAll('.btn-delete-msg').forEach(btn => {
      btn.addEventListener('click', () => handleDeleteSingleMessage(btn.dataset.deleteMsg));
    });
  }

  function renderSentList(sent) {
    if (sent.length === 0) {
      els.sentList.innerHTML = `
        <div class="p-10 text-center text-sm text-slate-500">
          Anda belum mengirimkan surat apa pun. Gunakan tab <strong>Kirim Surat / File</strong> untuk memulai.
        </div>
      `;
      return;
    }

    els.sentList.innerHTML = sent
      .map(msg => {
        const statusBadge = msg.status === 'verified'
          ? '<span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-emerald-100 text-emerald-800 border border-emerald-300">✓ Sudah Diverifikasi Penerima</span>'
          : '<span class="px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-slate-100 text-slate-700 border border-slate-300">🔒 Terkirim (Menunggu Verifikasi)</span>';

        return `
          <div class="p-4 sm:p-5 hover:bg-slate-50 transition flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div class="space-y-1 min-w-0">
              <div class="flex flex-wrap items-center gap-2">
                <span class="text-xs font-semibold text-slate-500">Kepada:</span>
                <span class="text-sm font-bold text-slate-900 font-mono-code">${escapeHtml(msg.recipientEmail)}</span>
                ${statusBadge}
                ${msg.hasAttachment ? `<button type="button" data-open-attach="${escapeHtml(msg.id)}" class="btn-open-attach px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-blue-50 hover:bg-blue-100 text-blue-700 hover:text-blue-900 border border-blue-200 hover:border-blue-400 transition cursor-pointer" title="Klik untuk melihat pratinjau surat abstrak &amp; lampiran terenkripsi">📎 Lampiran</button>` : ''}
              </div>
              <div class="text-xs text-slate-700">
                <span class="font-mono-code font-semibold text-blue-900">${escapeHtml(msg.nomorSurat)}</span> — ${escapeHtml(msg.perihal)}
              </div>
              <div class="text-[11px] font-mono-code text-slate-400 truncate max-w-xl">
                Ciphertext: ${escapeHtml(msg.ciphertextHex.slice(0, 64))}... (${msg.numBlocks} blok)
              </div>
              <div class="text-[11px] text-slate-400">
                Dikirim: ${formatDateTime(msg.sentAt)}
              </div>
            </div>
            <div class="shrink-0 flex items-center gap-2">
              <button
                type="button"
                data-viz-msg="${escapeHtml(msg.id)}"
                class="btn-open-sent-viz px-3.5 py-2 rounded-xl text-xs font-semibold bg-slate-900 hover:bg-slate-800 text-white transition cursor-pointer"
              >
                🔬 Lihat Proses AES-128
              </button>
              <button
                type="button"
                data-delete-msg="${escapeHtml(msg.id)}"
                class="btn-delete-msg px-3 py-2 rounded-xl text-xs font-semibold bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200 transition cursor-pointer"
                title="Hapus surat ini"
              >
                🗑️ Hapus
              </button>
            </div>
          </div>
        `;
      })
      .join('');

    els.sentList.querySelectorAll('.btn-open-sent-viz').forEach(btn => {
      btn.addEventListener('click', () => openVisualizerForSentMessage(btn.dataset.vizMsg));
    });
    els.sentList.querySelectorAll('.btn-open-attach').forEach(btn => {
      btn.addEventListener('click', () => openVerifyModal(btn.dataset.openAttach, { focusAttachment: true }));
    });
    els.sentList.querySelectorAll('.btn-delete-msg').forEach(btn => {
      btn.addEventListener('click', () => handleDeleteSingleMessage(btn.dataset.deleteMsg));
    });
  }

  // =========================================================================
  // 5. PENGIRIMAN SURAT (ENKRIPSI AES-128 + SEGEL DIGITAL)
  // =========================================================================

  function updateSendKeyIndicator() {
    const val = els.sendKey.value;
    const len = AES.stringToBytes(val).length;
    els.sendKeyCounter.textContent = `${len} / 16 byte`;
    els.sendKeyBar.style.width = `${Math.min(100, Math.round((len / 16) * 100))}%`;

    if (len === 0) {
      els.sendKeyBar.className = 'h-full bg-slate-400 transition-all duration-200';
      els.sendKeyHint.innerHTML = 'Jika &lt; 16 byte, otomatis dilakukan padding <code class="font-mono-code">0x00</code> agar pas 128-bit.';
      els.sendKeyHint.className = 'text-[11px] text-slate-500';
    } else if (len < 16) {
      els.sendKeyBar.className = 'h-full bg-amber-500 transition-all duration-200';
      els.sendKeyHint.innerHTML = `Kurang <strong>${16 - len} byte</strong> — akan otomatis di-pad dengan <code class="font-mono-code">0x00</code> saat enkripsi.`;
      els.sendKeyHint.className = 'text-[11px] text-amber-700';
    } else if (len === 16) {
      els.sendKeyBar.className = 'h-full bg-emerald-500 transition-all duration-200';
      els.sendKeyHint.innerHTML = 'Optimal! Kunci tepat <strong>16 byte (128-bit)</strong>.';
      els.sendKeyHint.className = 'text-[11px] text-emerald-700';
    } else {
      els.sendKeyBar.className = 'h-full bg-blue-600 transition-all duration-200';
      els.sendKeyHint.innerHTML = `Melebihi 16 byte — AES-128 otomatis memakai <strong>16 byte pertama</strong>.`;
      els.sendKeyHint.className = 'text-[11px] text-blue-700';
    }
  }

  function handleFileSelection(e) {
    const file = e.target.files && e.target.files[0];
    if (!file) {
      state.pendingAttachment = null;
      els.sendFileInfo.textContent = 'File akan dikonversi ke Base64 dan ikut dienkripsi bersama isi surat.';
      els.sendFileInfo.className = 'text-[11px] text-slate-500';
      return;
    }

    if (file.size > MAX_FILE_BYTES) {
      e.target.value = '';
      state.pendingAttachment = null;
      els.sendFileInfo.textContent = `Ukuran file (${formatBytes(file.size)}) melebihi batas maksimal 5 MB.`;
      els.sendFileInfo.className = 'text-[11px] text-rose-600 font-semibold';
      return;
    }

    const reader = new FileReader();
    reader.onload = () => {
      state.pendingAttachment = {
        name: file.name,
        type: file.type || 'application/octet-stream',
        size: file.size,
        dataUrl: reader.result
      };
      els.sendFileInfo.textContent = `Siap dienkripsi: ${file.name} (${formatBytes(file.size)})`;
      els.sendFileInfo.className = 'text-[11px] text-emerald-700 font-semibold';
    };
    reader.onerror = () => {
      state.pendingAttachment = null;
      els.sendFileInfo.textContent = 'Gagal membaca file lampiran.';
      els.sendFileInfo.className = 'text-[11px] text-rose-600';
    };
    reader.readAsDataURL(file);
  }

  async function handleSendLetter(e) {
    e.preventDefault();
    hideDashAlert();

    const recipient = Store.normalizeEmail(els.sendRecipient.value);
    const nomorSurat = els.sendNomor.value.trim();
    const tanggalSurat = els.sendTanggal.value;
    const perihal = els.sendPerihal.value.trim();
    const isiSurat = els.sendBody.value.trim();
    const key = els.sendKey.value;
    const wantGmailNotif = Boolean(els.sendNotifyGmail && els.sendNotifyGmail.checked);

    if (!Store.isValidEmail(recipient)) {
      showDashAlert('error', 'Format Email Tujuan tidak valid. Contoh yang benar: doni@gmail.com');
      els.sendRecipient.focus();
      return;
    }
    if (!nomorSurat || !tanggalSurat || !perihal || !isiSurat || !key) {
      showDashAlert('error', 'Mohon lengkapi seluruh kolom wajib dan Kode Rahasia AES-128.');
      return;
    }

    try {
      const payload = {
        nomorSurat,
        tanggalSurat,
        perihal,
        isiSurat,
        senderName: state.currentUser.name,
        senderEmail: state.currentUser.email,
        recipientEmail: recipient,
        attachment: state.pendingAttachment
      };

      const payloadJson = JSON.stringify(payload);
      const encResult = AES.encrypt(payloadJson, key, { maxTraceBlocks: 0 });
      const sealToken = AES.computeSealToken(payloadJson, key);
      const hasAttachment = Boolean(state.pendingAttachment);

      const savedRecord = Store.saveMessage({
        senderEmail: state.currentUser.email,
        senderName: state.currentUser.name,
        senderRole: state.currentUser.role,
        recipientEmail: recipient,
        nomorSurat,
        tanggalSurat,
        perihal,
        hasAttachment,
        attachmentMeta: state.pendingAttachment
          ? { name: state.pendingAttachment.name, size: state.pendingAttachment.size }
          : null,
        ciphertextHex: encResult.ciphertextHex,
        sealToken,
        numBlocks: encResult.numBlocks
      });

      // Pastikan upload ke Firebase Cloud selesai sebelum menampilkan sukses
      const cloudPromise = Store.getLastCloudWritePromise && Store.getLastCloudWritePromise();
      if (cloudPromise) {
        showDashAlert('info', `Mengunggah surat terenkripsi "${nomorSurat}" ke Cloud Database...`);
        try {
          await cloudPromise;
        } catch (cloudErr) {
          showDashAlert('error', `Surat tersimpan di laptop, namun gagal sinkron ke Firebase Cloud: ${cloudErr.message}`);
          return;
        }
      }

      // Reset form
      els.formSendLetter.reset();
      els.sendTanggal.value = new Date().toISOString().slice(0, 10);
      if (els.sendNotifyGmail) els.sendNotifyGmail.checked = true;
      state.pendingAttachment = null;
      els.sendFileInfo.textContent = 'File akan dikonversi ke Base64 dan ikut dienkripsi bersama isi surat.';
      els.sendFileInfo.className = 'text-[11px] text-slate-500';
      updateSendKeyIndicator();

      refreshDashboardData();
      switchDashTab('sent');

      // Kirim notifikasi ke Gmail penerima jika dicentang
      if (wantGmailNotif && Gmail) {
        const abstractSnippet = buildAbstractCipherText(encResult.ciphertextHex, 96);
        if (Gmail.isTokenActive()) {
          showDashAlert('info', `Surat "${nomorSurat}" tersimpan di Cloud. Mengirim notifikasi ke Gmail ${recipient}...`);
          try {
            await Gmail.sendGmailNotification({
              messageId: savedRecord.id,
              toEmail: recipient,
              senderName: state.currentUser.name,
              senderEmail: state.currentUser.email,
              nomorSurat,
              tanggalSurat,
              perihal,
              sealToken,
              hasAttachment,
              abstractSnippet
            });
            showDashAlert(
              'success',
              `Berhasil! Surat "${nomorSurat}" terenkripsi AES-128 & notifikasi email (dengan tautan langsung Buka Asli + Lihat Abstrak) telah terkirim ke Gmail ${recipient}!`
            );
          } catch (mailErr) {
            const fallbackUrl = Gmail.buildGmailComposeUrl({
              messageId: savedRecord.id,
              toEmail: recipient,
              senderName: state.currentUser.name,
              nomorSurat,
              tanggalSurat,
              sealToken,
              hasAttachment
            });
            showDashAlert(
              'error',
              `Surat tersimpan terenkripsi, namun pengiriman otomatis Gmail API gagal (${mailErr.message}). Anda tetap bisa kirim notifikasi lewat Gmail Web:`,
              fallbackUrl
            );
          }
        } else {
          const composeUrl = Gmail.buildGmailComposeUrl({
            messageId: savedRecord.id,
            toEmail: recipient,
            senderName: state.currentUser.name,
            nomorSurat,
            tanggalSurat,
            sealToken,
            hasAttachment
          });
          showDashAlert(
            'success',
            `Surat "${nomorSurat}" berhasil dienkripsi AES-128 (${encResult.numBlocks} blok) untuk ${recipient}! Klik tombol di samping untuk mengirim notifikasi ke Gmail penerima:`,
            composeUrl
          );
        }
      } else {
        showDashAlert(
          'success',
          `Surat "${nomorSurat}" berhasil dienkripsi AES-128 (${encResult.numBlocks} blok) dan dikirim ke ${recipient}!`
        );
      }
    } catch (err) {
      showDashAlert('error', err.message || 'Gagal mengenkripsi & menyimpan surat.');
    }
  }

  // =========================================================================
  // 6. MODAL BUKA & VERIFIKASI SURAT (KONDISI A / KONDISI B + TAMPER DEMO)
  // =========================================================================

  /**
   * Mengubah potongan ciphertext Hex AES-128 menjadi tampilan teks abstrak/acak
   * (simbol & karakter tak terbaca) agar penerima melihat surat dalam bentuk terenkripsi.
   */
  function buildAbstractCipherText(hexStr, maxBytes = 240) {
    const clean = String(hexStr || '').replace(/\s+/g, '');
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789@#$%&*+=-~?§¶¥£€∆Ω∑µ≠≈';
    let out = '';
    const limit = Math.min(clean.length, maxBytes * 2);
    for (let i = 0; i < limit; i += 2) {
      const byteVal = parseInt(clean.substr(i, 2), 16) || 0;
      const ch = alphabet[byteVal % alphabet.length];
      out += ch;
      // Tambahkan spasi & baris baru secara deterministik agar tampak seperti paragraf surat abstrak
      const idx = i / 2;
      if (idx > 0 && idx % 64 === 0) out += '\n';
      else if (idx > 0 && idx % 7 === 0) out += ' ';
    }
    return out;
  }

  function pdfEscape(str) {
    return String(str || '')
      .replace(/[^\x20-\x7E]/g, '?')
      .replace(/\\/g, '\\\\')
      .replace(/\(/g, '\\(')
      .replace(/\)/g, '\\)');
  }

  function buildAsciiAbstractLines(hexStr, lineCount, charsPerLine) {
    const clean = String(hexStr || '').replace(/\s+/g, '');
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789@#$%&*+=-~?!';
    const lines = [];
    let cursor = 0;
    for (let l = 0; l < lineCount; l++) {
      // Buat jeda paragraf agar tampak seperti dokumen surat asli
      if (l === 1 || l === 7 || l === 14 || l === 20) {
        lines.push('');
        continue;
      }
      let line = '';
      for (let c = 0; c < charsPerLine; c++) {
        if (c > 0 && c % 8 === 0) {
          line += ' ';
          continue;
        }
        const idx = (cursor * 2) % Math.max(2, clean.length);
        const byteVal = parseInt(clean.substr(idx, 2), 16) || ((cursor * 37) & 0xff);
        line += alphabet[byteVal % alphabet.length];
        cursor++;
      }
      lines.push(line);
    }
    return lines;
  }

  /**
   * Membuat blok paragraf "surat terenkripsi" di mana formatnya menyerupai surat resmi,
   * namun bahasanya/kalimatnya berubah acak dan sebagian data penting hilang ([TERENKRIPSI]).
   */
  function buildScrambledLetterLines(msg) {
    const clean = String(msg.ciphertextHex || '').replace(/\s+/g, '');
    const scramble = (offset, len) => {
      const chars = 'aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrRsStTuUvVwWxXyYzZ0123456789#$%@*&~?';
      let out = '';
      for (let i = 0; i < len; i++) {
        const idx = ((offset + i) * 2) % Math.max(2, clean.length);
        const b = parseInt(clean.substr(idx, 2), 16) || ((offset + i) * 29);
        out += chars[b % chars.length];
      }
      return out;
    };

    return [
      `Yth. ${scramble(2, 6)} [DATA PENERIMA TERENKRIPSI],`,
      '',
      `Dengan hormat, ${scramble(10, 9)} ${scramble(20, 7)} [ISI TERKUNCI] ${scramble(28, 10)}`,
      `${scramble(39, 12)} [DATA TERENKRIPSI] ${scramble(52, 8)} ${scramble(61, 11)} ${scramble(73, 7)}`,
      `${scramble(81, 9)} ${scramble(91, 12)} [TERENKRIPSI AES-128] ${scramble(104, 10)}`,
      '',
      `- Hari / Tanggal : [DATA TERENKRIPSI - ${scramble(116, 10)}]`,
      `- Waktu / Lokasi : [DATA TERENKRIPSI - ${scramble(128, 12)}]`,
      `- Keterangan     : ${scramble(142, 11)} ${scramble(154, 9)} [TERKUNCI]`,
      '',
      `Demikian ${scramble(165, 10)} ${scramble(176, 8)} [BAGIAN SURAT TERENKRIPSI] ${scramble(186, 9)}`,
      `${scramble(197, 12)} ${scramble(210, 10)} [DATA TIDAK TERBACA TANPA KODE].`
    ];
  }

  /**
   * Menghasilkan file PDF 1.4 ASLI (A4) berisi dokumen surat resmi yang isinya
   * sudah terenkripsi (bahasa teracak & sebagian data hilang) + Kode Ciphertext AES-128.
   */
  function buildEncryptedPdfBlob(msg) {
    const fileName = (msg.attachmentMeta && msg.attachmentMeta.name) ? msg.attachmentMeta.name : 'Dokumen_Surat.pdf';
    const scrambledLines = buildScrambledLetterLines(msg);
    const hexSample = (msg.ciphertextHex.slice(0, 640).match(/.{1,64}/g) || []).slice(0, 8);
    const maskedNomor = msg.nomorSurat ? msg.nomorSurat.slice(0, 7) + '/[TERENKRIPSI]' : '[TERENKRIPSI]';

    const streamOps = [];
    // Header / Kop Dokumen
    streamOps.push('0.06 0.09 0.16 rg');
    streamOps.push('BT /F2 10 Tf 50 798 Td (PORTAL PERSURATAN RESMI KAMPUS) Tj ET');
    streamOps.push('BT /F2 15 Tf 50 778 Td (DOKUMEN SURAT TERENKRIPSI AES-128) Tj ET');
    streamOps.push('0.70 0.32 0.03 rg');
    streamOps.push('BT /F2 9 Tf 385 782 Td ([TERKUNCI - BUTUH KODE RAHASIA]) Tj ET');

    // Garis Kop Surat
    streamOps.push('0.06 0.09 0.16 RG 1.8 w 50 766 m 545 766 l S');
    streamOps.push('0.60 0.65 0.72 RG 0.5 w 50 762 m 545 762 l S');

    // Metadata Surat (sebagian data disamarkan / terenkripsi)
    streamOps.push('0.12 0.16 0.23 rg');
    const meta = [
      `Nomor Surat   : ${maskedNomor}`,
      `Tanggal Surat : ${msg.tanggalSurat || '[TERENKRIPSI]'}`,
      `Perihal       : [TERENKRIPSI - ${msg.ciphertextHex.slice(0, 18)}...]`,
      `Pengirim      : ${msg.senderName} (${msg.senderEmail})`,
      `Lampiran Asli : ${fileName}`,
      `Token Segel   : ${msg.sealToken}`
    ];
    let y = 742;
    for (const mLine of meta) {
      streamOps.push(`BT /F3 9 Tf 50 ${y} Td (${pdfEscape(mLine)}) Tj ET`);
      y -= 14;
    }

    // Garis pemisah isi surat
    streamOps.push('0.80 0.84 0.88 RG 0.8 w 50 650 m 545 650 l S');

    // Bagian 1: Isi Surat Terenkripsi (Bahasa Acak & Sebagian Data Hilang)
    streamOps.push('0.06 0.09 0.16 rg');
    streamOps.push('BT /F2 10 Tf 50 632 Td (1. ISI DOKUMEN TERENKRIPSI \\(TEKS TERACAK & DATA TERENKRIPSI\\):) Tj ET');

    streamOps.push('0.20 0.25 0.33 rg');
    y = 610;
    for (const line of scrambledLines) {
      if (line) {
        streamOps.push(`BT /F3 9 Tf 50 ${y} Td (${pdfEscape(line)}) Tj ET`);
      }
      y -= 15;
    }

    // Bagian 2: Kode Ciphertext Hexadecimal AES-128
    streamOps.push('0.80 0.84 0.88 RG 0.6 w 50 400 m 545 400 l S');
    streamOps.push('0.06 0.09 0.16 rg');
    streamOps.push('BT /F2 10 Tf 50 382 Td (2. KODE CIPHERTEXT HEXADECIMAL AES-128 \\(FIPS-197\\):) Tj ET');
    streamOps.push('0.30 0.36 0.44 rg');
    y = 362;
    for (const hLine of hexSample) {
      streamOps.push(`BT /F3 8.5 Tf 50 ${y} Td (${pdfEscape(hLine)}) Tj ET`);
      y -= 13;
    }

    // Kotak Footer & Status Tanda Tangan Digital
    streamOps.push('0.85 0.88 0.92 RG 0.8 w 50 96 495 54 re S');
    streamOps.push('0.68 0.12 0.12 rg');
    streamOps.push('BT /F2 9 Tf 62 132 Td (TANDA TANGAN DIGITAL: [DISEMBUNYIKAN - DOKUMEN BELUM DIVERIFIKASI]) Tj ET');
    streamOps.push('0.25 0.30 0.38 rg');
    streamOps.push('BT /F1 8.5 Tf 62 115 Td (Dokumen ini dilindungi enkripsi AES-128. Buka E-Surat Secure Portal dan masukkan) Tj ET');
    streamOps.push('BT /F1 8.5 Tf 62 103 Td (Kode Rahasia dari pengirim untuk mengembalikan isi asli dan memunculkan TTD Digital.) Tj ET');

    const streamContent = streamOps.join('\n') + '\n';
    const encoder = new TextEncoder();
    const streamLen = encoder.encode(streamContent).length;

    const objects = [
      '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
      '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
      '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R >> >> /Contents 7 0 R >>\nendobj\n',
      '4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
      '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n',
      '6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n',
      `7 0 obj\n<< /Length ${streamLen} >>\nstream\n${streamContent}endstream\nendobj\n`
    ];

    let pdf = '%PDF-1.4\n';
    const offsets = [0];
    for (const obj of objects) {
      offsets.push(encoder.encode(pdf).length);
      pdf += obj;
    }

    const xrefOffset = encoder.encode(pdf).length;
    pdf += `xref\n0 ${objects.length + 1}\n`;
    pdf += '0000000000 65535 f \n';
    for (let i = 1; i <= objects.length; i++) {
      pdf += String(offsets[i]).padStart(10, '0') + ' 00000 n \n';
    }
    pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`;

    return new Blob([pdf], { type: 'application/pdf' });
  }

  /**
   * Menghasilkan file Word (.doc) resmi berisi dokumen surat yang isinya
   * sudah terenkripsi (bahasa teracak & sebagian data hilang) + Kode Ciphertext AES-128.
   */
  function buildEncryptedWordBlob(msg) {
    const fileName = (msg.attachmentMeta && msg.attachmentMeta.name) ? msg.attachmentMeta.name : 'Dokumen_Surat.doc';
    const maskedNomor = msg.nomorSurat ? msg.nomorSurat.slice(0, 7) + '/[TERENKRIPSI]' : '[TERENKRIPSI]';
    const scrambledHtml = buildScrambledLetterLines(msg)
      .map(l => (l ? `<div style="margin-bottom:4px;">${escapeHtml(l)}</div>` : '<br/>'))
      .join('');
    const hexSample = (msg.ciphertextHex.slice(0, 640).match(/.{1,64}/g) || []).join('<br/>');

    const html = `
      <html xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:w="urn:schemas-microsoft-com:office:word" xmlns="http://www.w3.org/TR/REC-html40">
      <head><meta charset="utf-8"><title>Dokumen Terenkripsi AES-128</title></head>
      <body style="font-family: Calibri, Arial, sans-serif; color: #0f172a; padding: 24px;">
        <div style="border-bottom: 3px solid #0f172a; padding-bottom: 10px; margin-bottom: 16px;">
          <div style="font-size: 11pt; font-weight: bold; color: #1e3a8a;">PORTAL PERSURATAN RESMI KAMPUS</div>
          <div style="font-size: 16pt; font-weight: bold;">DOKUMEN SURAT TERENKRIPSI AES-128</div>
          <div style="font-size: 10pt; font-weight: bold; color: #b45309; margin-top: 4px;">[TERKUNCI — BUTUH KODE RAHASIA AES-128]</div>
        </div>
        <table style="width: 100%; border-collapse: collapse; font-size: 10pt; margin-bottom: 16px;">
          <tr><td style="width: 130px; padding: 3px 0; color: #475569;">Nomor Surat</td><td>: <b>${escapeHtml(maskedNomor)}</b></td></tr>
          <tr><td style="padding: 3px 0; color: #475569;">Tanggal Surat</td><td>: ${escapeHtml(msg.tanggalSurat || '[TERENKRIPSI]')}</td></tr>
          <tr><td style="padding: 3px 0; color: #475569;">Perihal</td><td>: <i>[TERENKRIPSI - ${escapeHtml(msg.ciphertextHex.slice(0, 18))}...]</i></td></tr>
          <tr><td style="padding: 3px 0; color: #475569;">Pengirim</td><td>: ${escapeHtml(msg.senderName)} (${escapeHtml(msg.senderEmail)})</td></tr>
          <tr><td style="padding: 3px 0; color: #475569;">Lampiran Asli</td><td>: ${escapeHtml(fileName)}</td></tr>
          <tr><td style="padding: 3px 0; color: #475569;">Token Segel</td><td style="font-family: Consolas, monospace; font-size: 9pt;">: ${escapeHtml(msg.sealToken)}</td></tr>
        </table>
        <div style="font-weight: bold; font-size: 10.5pt; margin-bottom: 8px;">1. ISI DOKUMEN TERENKRIPSI (TEKS TERACAK &amp; DATA TERENKRIPSI):</div>
        <div style="font-family: Consolas, Courier New, monospace; font-size: 9.5pt; line-height: 1.5; background: #f8fafc; border: 1px solid #cbd5e1; padding: 14px; margin-bottom: 16px;">
          ${scrambledHtml}
        </div>
        <div style="font-weight: bold; font-size: 9.5pt; margin-bottom: 6px;">2. KODE CIPHERTEXT HEXADECIMAL AES-128 (FIPS-197):</div>
        <div style="font-family: Consolas, monospace; font-size: 8.5pt; color: #475569; margin-bottom: 18px;">${hexSample}</div>
        <div style="border: 1px solid #cbd5e1; padding: 10px; font-size: 9pt; color: #991b1b;">
          <b>TANDA TANGAN DIGITAL: [DISEMBUNYIKAN — BELUM DIVERIFIKASI]</b><br/>
          <span style="color: #334155;">Buka E-Surat Secure Portal dan masukkan Kode Rahasia AES-128 dari pengirim untuk mengembalikan dokumen asli.</span>
        </div>
      </body></html>
    `;
    return new Blob(['\ufeff', html], { type: 'application/msword' });
  }

  function dataUrlToBlob(dataUrl) {
    const parts = String(dataUrl).split(',');
    const mimeMatch = parts[0].match(/:(.*?);/);
    const mime = mimeMatch ? mimeMatch[1] : 'application/octet-stream';
    const binary = atob(parts[1] || '');
    const arr = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      arr[i] = binary.charCodeAt(i);
    }
    return new Blob([arr], { type: mime });
  }

  function handleOpenEncryptedFile() {
    const msg = Store.getMessageById(state.activeVerifyMsgId);
    if (!msg) return;
    // Selalu buka sebagai PDF A4 asli di tab browser agar langsung tampil rapi seperti dokumen resmi
    const blob = buildEncryptedPdfBlob(msg);
    const url = URL.createObjectURL(blob);
    window.open(url, '_blank', 'noopener');
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }

  function handleDownloadEncryptedFile() {
    const msg = Store.getMessageById(state.activeVerifyMsgId);
    if (!msg) return;
    const origName = (msg.attachmentMeta && msg.attachmentMeta.name) ? msg.attachmentMeta.name : (msg.nomorSurat || 'surat').replace(/[^\w.-]+/g, '_');
    const isWord = /\.(docx?|rtf)$/i.test(origName);
    const cleanBase = origName.replace(/\.[^.]+$/, '');

    const blob = isWord ? buildEncryptedWordBlob(msg) : buildEncryptedPdfBlob(msg);
    const ext = isWord ? '.doc' : '.pdf';
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${cleanBase}_TERENKRIPSI${ext}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  function handleOpenDecryptedFile() {
    const msg = Store.getMessageById(state.activeVerifyMsgId);
    const payload = (state.lastVerifiedContext && state.lastVerifiedContext.payload) || (msg && msg.decryptedPayload);
    if (!payload || !payload.attachment || !payload.attachment.dataUrl) return;
    try {
      const blob = dataUrlToBlob(payload.attachment.dataUrl);
      const url = URL.createObjectURL(blob);
      window.open(url, '_blank', 'noopener');
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch (err) {
      showDashAlert('error', 'Gagal membuka pratinjau file asli. Silakan gunakan tombol Unduh Lampiran.');
    }
  }

  function renderLockedAbstractPreview(msg) {
    els.lockedNomor.textContent = msg.nomorSurat || '—';
    els.lockedTanggal.textContent = msg.tanggalSurat || '—';
    els.lockedSender.textContent = `${msg.senderName} (${msg.senderEmail})`;
    els.lockedRecipient.textContent = msg.recipientEmail || '—';
    els.lockedPerihalAbstract.textContent = buildAbstractCipherText(msg.ciphertextHex.slice(0, 48), 24);
    els.lockedBodyAbstract.textContent = buildAbstractCipherText(msg.ciphertextHex, 260);

    if (msg.hasAttachment) {
      els.lockedAttachmentBox.classList.remove('hidden');
      const fileName = (msg.attachmentMeta && msg.attachmentMeta.name) ? msg.attachmentMeta.name : 'Dokumen_Surat.pdf';
      const isWord = /\.(docx?|rtf)$/i.test(fileName);
      const cleanBase = fileName.replace(/\.[^.]+$/, '');
      const sizeText = msg.attachmentMeta && msg.attachmentMeta.size ? formatBytes(msg.attachmentMeta.size) : '';
      els.lockedAttachmentTitle.textContent = `${cleanBase}_TERENKRIPSI.${isWord ? 'doc' : 'pdf'}`;
      els.lockedAttachmentAbstract.textContent = `${sizeText ? sizeText + ' • ' : ''}Format ${isWord ? 'Word (.doc)' : 'PDF (.pdf)'} Terenkripsi AES-128`;
    } else {
      els.lockedAttachmentBox.classList.add('hidden');
    }

    els.lockedLetterPreview.classList.remove('hidden');
  }

  function populateVerifiedLetterUI(msg, payload, verifiedAt) {
    els.letterNomor.textContent = payload.nomorSurat || msg.nomorSurat;
    els.letterTanggal.textContent = payload.tanggalSurat || msg.tanggalSurat;
    els.letterSender.textContent = `${payload.senderName || msg.senderName} (${payload.senderEmail || msg.senderEmail})`;
    els.letterRecipient.textContent = payload.recipientEmail || msg.recipientEmail;
    els.letterPerihal.textContent = payload.perihal || msg.perihal;
    els.letterBody.textContent = payload.isiSurat || '';

    if (payload.attachment && payload.attachment.dataUrl) {
      els.letterAttachmentBox.classList.remove('hidden');
      els.letterAttachmentName.textContent = payload.attachment.name;
      els.letterAttachmentSize.textContent = `${formatBytes(payload.attachment.size)} • Siap diunduh`;
      els.letterAttachmentDownload.href = payload.attachment.dataUrl;
      els.letterAttachmentDownload.setAttribute('download', payload.attachment.name);
    } else {
      els.letterAttachmentBox.classList.add('hidden');
    }

    els.sigSenderName.textContent = payload.senderName || msg.senderName;
    els.sigVerifiedTime.textContent = `Diverifikasi: ${formatDateTime(verifiedAt)}`;
    els.sigSealShort.textContent = msg.sealToken.slice(0, 16) + '...';

    // Atur tombol Lepas Enkripsi vs Kunci Kembali
    const unlocked = Boolean(msg.isUnlocked);
    els.btnUnlockPermanent.classList.toggle('hidden', unlocked);
    els.btnRelockMessage.classList.toggle('hidden', !unlocked);
    els.btnOpenVizFromVerify.classList.toggle('hidden', !state.lastVerifiedContext);

    els.lockedLetterPreview.classList.add('hidden');
    els.verifiedLetterContainer.classList.remove('hidden');
  }

  function openVerifyModal(msgId, options = {}) {
    const msg = Store.getMessageById(msgId);
    if (!msg) return;

    state.activeVerifyMsgId = msgId;
    state.verifyModalViewMode = options.focusAttachment ? 'attachment-preview' : 'verify';
    state.lastVerifiedContext = null;

    const isAttachOnly = state.verifyModalViewMode === 'attachment-preview';
    els.modalVerifyTitle.textContent = isAttachOnly
      ? 'Pratinjau Lampiran & Surat Terenkripsi'
      : 'Buka & Verifikasi Surat Terenkripsi';
    els.modalVerifyMeta.textContent = `Dari: ${msg.senderName} (${msg.senderEmail}) • Dikirim: ${formatDateTime(msg.sentAt)}`;
    els.verifyKeyInput.value = '';
    els.verifyStatusArea.classList.add('hidden');
    els.verifiedLetterContainer.classList.add('hidden');
    els.lockedLetterPreview.classList.add('hidden');

    renderModalCipherArea(msg);

    // Pada mode "📎 Lampiran", sembunyikan kotak Ciphertext & form input Kode Rahasia
    els.modalCipherSection.classList.toggle('hidden', isAttachOnly);

    // Jika enkripsi surat sudah dilepas permanen, langsung tampilkan tanpa perlu masukkan kode lagi!
    if (msg.isUnlocked && msg.decryptedPayload && !msg.tampered) {
      els.formVerifyKey.classList.add('hidden');
      els.verifyStatusArea.classList.remove('hidden');
      els.verifyStatusArea.innerHTML = `
        <div class="rounded-xl bg-blue-50 border border-blue-300 px-4 py-3 text-xs text-blue-900">
          <div class="font-bold text-sm text-blue-900">🔓 ENKRIPSI TELAH DILEPAS — DAPAT DIAKSES TANPA KODE</div>
          <p class="mt-0.5">Surat &amp; lampiran ini sudah didekripsi permanen pada ${formatDateTime(msg.unlockedAt)}. Anda bisa langsung membaca atau mengunduh lampirannya kapan saja.</p>
        </div>
      `;
      populateVerifiedLetterUI(msg, msg.decryptedPayload, msg.verifiedAt || msg.unlockedAt);
    } else if (isAttachOnly) {
      els.formVerifyKey.classList.add('hidden');
      renderLockedAbstractPreview(msg);
    } else {
      els.formVerifyKey.classList.remove('hidden');
    }

    els.modalVerify.classList.remove('hidden');
    if (!isAttachOnly && !msg.isUnlocked) {
      els.verifyKeyInput.focus();
    }
  }

  function renderModalCipherArea(msg) {
    els.modalCipherPreview.textContent = msg.ciphertextHex;
    els.modalSealPreview.textContent = msg.sealToken;

    if (msg.tampered) {
      els.modalTamperIndicator.classList.remove('hidden');
      els.btnTamperDemo.textContent = '↩️ Pulihkan Data Asli';
      els.btnTamperDemo.className = 'px-3 py-1 rounded-lg text-xs font-semibold bg-emerald-100 hover:bg-emerald-200 text-emerald-900 border border-emerald-300 transition cursor-pointer';
    } else {
      els.modalTamperIndicator.classList.add('hidden');
      els.btnTamperDemo.textContent = '🧪 Simulasi Ubah 1 Huruf (Cek Integritas)';
      els.btnTamperDemo.className = 'px-3 py-1 rounded-lg text-xs font-semibold bg-amber-100 hover:bg-amber-200 text-amber-900 border border-amber-300 transition cursor-pointer';
    }
  }

  function handleTamperToggle() {
    const msg = Store.getMessageById(state.activeVerifyMsgId);
    if (!msg) return;

    if (!msg.tampered) {
      // Ubah 1 karakter hex pertama pada ciphertext untuk mensimulasikan manipulasi data
      const firstChar = msg.ciphertextHex[0];
      const replacement = firstChar === 'A' ? 'B' : 'A';
      const tamperedHex = replacement + msg.ciphertextHex.slice(1);

      const updated = Store.updateMessage(msg.id, {
        originalCiphertextHex: msg.ciphertextHex,
        ciphertextHex: tamperedHex,
        tampered: true
      });
      renderModalCipherArea(updated);
      // Langsung sembunyikan isi surat & TTD jika sebelumnya terbuka
      els.verifiedLetterContainer.classList.add('hidden');
      if (state.verifyModalViewMode === 'attachment-preview') {
        renderLockedAbstractPreview(updated);
      } else {
        els.lockedLetterPreview.classList.add('hidden');
      }
      els.verifyStatusArea.classList.remove('hidden');
      els.verifyStatusArea.innerHTML = `
        <div class="rounded-xl bg-amber-50 border border-amber-300 px-4 py-3 text-xs text-amber-900">
          <strong>Simulasi Manipulasi Aktif:</strong> 1 karakter hex pada ciphertext telah diubah. Silakan klik <strong>Buka &amp; Verifikasi Surat</strong> untuk membuktikan bahwa sistem akan menolak dan menyembunyikan Tanda Tangan Digital.
        </div>
      `;
    } else {
      const restored = Store.updateMessage(msg.id, {
        ciphertextHex: msg.originalCiphertextHex || msg.ciphertextHex,
        originalCiphertextHex: null,
        tampered: false
      });
      renderModalCipherArea(restored);
      els.verifyStatusArea.classList.add('hidden');
    }
    refreshDashboardData();
  }

  function handleVerifySubmit(e) {
    e.preventDefault();
    const msg = Store.getMessageById(state.activeVerifyMsgId);
    if (!msg) return;

    const key = els.verifyKeyInput.value;
    if (!key) return;

    try {
      // 1. Dekripsi AES-128
      const dec = AES.decrypt(msg.ciphertextHex, key, { maxTraceBlocks: 0 });
      // 2. Parse JSON payload surat
      const payload = JSON.parse(dec.plaintext);
      // 3. Verifikasi Token Segel Digital AES-128
      const recomputedSeal = AES.computeSealToken(dec.plaintext, key);

      if (recomputedSeal !== msg.sealToken) {
        throw new Error('Token Segel Digital tidak cocok! Data surat telah mengalami perubahan.');
      }

      // === KONDISI A: KODE BENAR & DATA UTUH (TERVERIFIKASI) ===
      const verifiedAt = msg.verifiedAt || new Date().toISOString();
      const updatedMsg = Store.updateMessage(msg.id, { status: 'verified', verifiedAt });
      refreshDashboardData();

      els.verifyStatusArea.classList.remove('hidden');
      els.verifyStatusArea.innerHTML = `
        <div class="rounded-xl bg-emerald-50 border border-emerald-300 px-4 py-3 flex items-center justify-between gap-3">
          <div class="text-xs text-emerald-900">
            <div class="font-bold text-sm text-emerald-800">✅ TERVERIFIKASI — SURAT ASLI</div>
            <p class="mt-0.5">Dekripsi AES-128 berhasil dan Token Segel Digital cocok 100%. Klik <strong>Lepas Enkripsi</strong> di bawah jika ingin surat bisa dibuka tanpa kode lagi.</p>
          </div>
        </div>
      `;

      // Simpan konteks untuk tombol "Lihat Proses AES-128" & "Lepas Enkripsi"
      state.lastVerifiedContext = {
        plaintextSample: payload.isiSurat || dec.plaintext,
        key,
        nomorSurat: payload.nomorSurat || msg.nomorSurat,
        payload
      };

      populateVerifiedLetterUI(updatedMsg || msg, payload, verifiedAt);
      els.verifiedLetterContainer.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (err) {
      // === KONDISI B: KODE SALAH / DATA BERUBAH (TIDAK TERVERIFIKASI) ===
      els.verifiedLetterContainer.classList.add('hidden'); // Isi surat & TTD tetap tersembunyi!
      if (state.verifyModalViewMode === 'attachment-preview') {
        renderLockedAbstractPreview(msg);
      } else {
        els.lockedLetterPreview.classList.add('hidden');
      }
      els.verifyStatusArea.classList.remove('hidden');
      els.verifyStatusArea.innerHTML = `
        <div class="rounded-xl bg-rose-50 border border-rose-300 px-4 py-3.5 text-rose-900 space-y-1">
          <div class="font-bold text-sm text-rose-800">❌ KODE SALAH / TIDAK TERVERIFIKASI</div>
          <p class="text-xs leading-relaxed">
            ${escapeHtml(err.message || 'Kode rahasia tidak cocok atau data surat telah dimodifikasi.')}
            Isi surat tetap dikunci dan <strong>Tanda Tangan Digital disembunyikan</strong> demi keamanan.
          </p>
        </div>
      `;
    }
  }

  function handleUnlockPermanent() {
    const msg = Store.getMessageById(state.activeVerifyMsgId);
    if (!msg || !state.lastVerifiedContext || !state.lastVerifiedContext.payload) return;

    const unlockedAt = new Date().toISOString();
    const updated = Store.updateMessage(msg.id, {
      isUnlocked: true,
      unlockedAt,
      decryptedPayload: state.lastVerifiedContext.payload
    });
    refreshDashboardData();

    els.formVerifyKey.classList.add('hidden');
    els.btnUnlockPermanent.classList.add('hidden');
    els.btnRelockMessage.classList.remove('hidden');
    els.verifyStatusArea.innerHTML = `
      <div class="rounded-xl bg-blue-50 border border-blue-300 px-4 py-3 text-xs text-blue-900">
        <div class="font-bold text-sm text-blue-900">🔓 ENKRIPSI BERHASIL DILEPAS!</div>
        <p class="mt-0.5">Surat &amp; lampiran kini tersimpan dalam kondisi terbuka dan dapat langsung diakses tanpa memasukkan Kode Rahasia lagi.</p>
      </div>
    `;
    showDashAlert('success', `Enkripsi surat "${updated.nomorSurat}" telah dilepas. Kini surat bisa dibuka langsung tanpa kode.`);
  }

  function handleRelockMessage() {
    const msg = Store.getMessageById(state.activeVerifyMsgId);
    if (!msg) return;

    Store.updateMessage(msg.id, {
      isUnlocked: false,
      unlockedAt: null,
      decryptedPayload: null
    });
    refreshDashboardData();
    openVerifyModal(msg.id);
    showDashAlert('info', `Surat "${msg.nomorSurat}" dikunci kembali dengan enkripsi AES-128.`);
  }

  // =========================================================================
  // 7. MODAL "LIHAT PROSES AES-128" (MATRIKS 4x4, KEY EXPANSION, 10 ROUNDS)
  // =========================================================================

  function openVisualizerWithData(plaintextSample, key, nomorSurat) {
    state.vizMessageId = null;
    els.formVizKey.classList.add('hidden');
    els.vizError.classList.add('hidden');
    els.vizSubtitle.textContent = `Surat ${nomorSurat} — Visualisasi Blok 1 (16 Byte Pertama) sesuai standar FIPS-197`;

    try {
      state.vizData = AES.inspectFirstBlock(plaintextSample, key);
      state.vizTab = 'matrix';
      state.vizRoundMode = 'all';
      state.vizRoundStep = 0;
      els.vizBodyContent.classList.remove('hidden');
      renderVisualizerPanels();
      switchVizTab('matrix');
      els.modalVisualizer.classList.remove('hidden');
    } catch (err) {
      els.vizError.textContent = err.message;
      els.vizError.classList.remove('hidden');
    }
  }

  function openVisualizerForSentMessage(msgId) {
    const msg = Store.getMessageById(msgId);
    if (!msg) return;
    state.vizMessageId = msgId;
    state.vizData = null;

    els.vizSubtitle.textContent = `Surat ${msg.nomorSurat} kepada ${msg.recipientEmail}`;
    els.vizKeyInput.value = '';
    els.vizError.classList.add('hidden');
    els.vizBodyContent.classList.add('hidden');
    els.formVizKey.classList.remove('hidden');
    els.modalVisualizer.classList.remove('hidden');
    els.vizKeyInput.focus();
  }

  function handleVizKeySubmit(e) {
    e.preventDefault();
    const msg = Store.getMessageById(state.vizMessageId);
    if (!msg) return;
    const key = els.vizKeyInput.value;

    try {
      const dec = AES.decrypt(msg.ciphertextHex, key, { maxTraceBlocks: 0 });
      const payload = JSON.parse(dec.plaintext);
      openVisualizerWithData(payload.isiSurat || dec.plaintext, key, msg.nomorSurat);
    } catch (err) {
      els.vizError.textContent = 'Kode Rahasia tidak cocok dengan surat ini. Masukkan Kode Rahasia yang Anda gunakan saat mengirim.';
      els.vizError.classList.remove('hidden');
    }
  }

  function renderMatrixHTML(matrix, variant = 'default', padMask = null, showIdx = false) {
    let html = '';
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) {
        const idx = r + 4 * c;
        const val = matrix[r][c];
        const isPad = padMask && padMask[idx];
        let cls = 'aes-cell';
        if (isPad) cls += ' aes-cell-pad';
        else if (variant === 'key') cls += ' aes-cell-key';
        else if (variant === 'result') cls += ' aes-cell-result';

        html += `
          <div class="${cls}" title="Row ${r}, Col ${c} (b${idx}, Dec: ${val})">
            <span class="text-xs font-bold">${AES.byteToHex(val)}</span>
            ${showIdx ? `<span class="text-[9px] text-slate-400">b${idx}</span>` : ''}
          </div>
        `;
      }
    }
    return `<div class="aes-matrix-grid">${html}</div>`;
  }

  function renderByteTableHTML(bytes16, validCount) {
    let rows = '';
    for (let i = 0; i < 16; i++) {
      const b = bytes16[i];
      const isPad = i >= validCount;
      const ch = isPad
        ? 'PAD'
        : b === 0x20
          ? '␣'
          : b >= 0x21 && b <= 0x7e
            ? escapeHtml(String.fromCharCode(b))
            : '·';
      rows += `
        <tr class="border-b border-slate-100 ${isPad ? 'bg-amber-50 text-amber-800' : 'text-slate-700'}">
          <td class="px-2 py-1 text-slate-400">b${i}</td>
          <td class="px-2 py-1 font-bold">${ch}</td>
          <td class="px-2 py-1">${b}</td>
          <td class="px-2 py-1 font-bold text-blue-800">0x${AES.byteToHex(b)}</td>
        </tr>
      `;
    }
    return `
      <div class="max-h-56 overflow-y-auto border border-slate-200 rounded-lg">
        <table class="w-full text-left font-mono-code text-[11px]">
          <thead class="bg-slate-50 sticky top-0 border-b border-slate-200 text-slate-500">
            <tr><th class="px-2 py-1">Idx</th><th class="px-2 py-1">Char</th><th class="px-2 py-1">ASCII</th><th class="px-2 py-1">Hex</th></tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;
  }

  function renderVisualizerPanels() {
    const d = state.vizData;
    if (!d) return;

    // TAB A: Konversi & Matriks 4x4
    const ptPadMask = Array.from({ length: 16 }, (_, i) => i >= d.dataBytesInBlock);
    const keyValid = Math.min(16, d.keyInfo.originalByteLength);
    const keyPadMask = Array.from({ length: 16 }, (_, i) => i >= keyValid);

    els.vizPanelMatrix.innerHTML = `
      <div class="rounded-xl border border-slate-200 p-4 space-y-3">
        <div class="text-xs font-bold text-slate-800">1. Plaintext Blok 1 (Teks → ASCII → Hex)</div>
        ${renderByteTableHTML(d.inputBytes, d.dataBytesInBlock)}
        <div>
          <div class="text-[11px] font-semibold text-slate-500 mb-1.5">Matriks State 4×4 (Column-Major)</div>
          <div class="max-w-xs">${renderMatrixHTML(d.trace.inputMatrix, 'default', ptPadMask, true)}</div>
        </div>
      </div>
      <div class="rounded-xl border border-slate-200 p-4 space-y-3">
        <div class="text-xs font-bold text-blue-900">2. Key AES-128 (Teks → ASCII → Hex)</div>
        ${renderByteTableHTML(d.keyInfo.bytes, keyValid)}
        <div>
          <div class="text-[11px] font-semibold text-slate-500 mb-1.5">Matriks Cipher Key 4×4 (K.0)</div>
          <div class="max-w-xs">${renderMatrixHTML(d.keyInfo.matrix, 'key', keyPadMask, true)}</div>
        </div>
      </div>
    `;

    // TAB B: Key Expansion (K.0 .. K.10)
    els.vizPanelKeys.innerHTML = d.roundKeys
      .map(rk => `
        <div class="rounded-xl border border-slate-200 p-3.5 space-y-2 bg-white">
          <div class="flex items-center justify-between">
            <span class="px-2 py-0.5 rounded text-xs font-mono-code font-bold bg-blue-100 text-blue-900">${rk.label}</span>
            <span class="text-[10px] font-mono-code text-slate-400">w${rk.round * 4}..w${rk.round * 4 + 3}</span>
          </div>
          ${renderMatrixHTML(rk.matrix, 'key')}
          ${
            rk.gDetail
              ? `<div class="text-[10px] font-mono-code text-slate-500 pt-1 border-t border-slate-100">
                   Rcon[${rk.round}]=0x${AES.byteToHex(rk.rcon)} • SubWord: ${rk.gDetail.subWord.map(AES.byteToHex).join(' ')}
                 </div>`
              : '<div class="text-[10px] font-mono-code text-slate-400 pt-1 border-t border-slate-100">Cipher Key Awal</div>'
          }
        </div>
      `)
      .join('');

    renderVizRounds();
  }

  function renderVizRounds() {
    const d = state.vizData;
    if (!d) return;
    const t = d.trace;
    const cards = [];

    function roundCard(title, badge, steps) {
      return `
        <div class="rounded-xl border border-slate-200 p-4 space-y-3 bg-white">
          <div class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2">
            <h4 class="text-sm font-bold text-slate-900">${title}</h4>
            <span class="px-2.5 py-0.5 rounded-full text-[11px] font-mono-code bg-slate-100 text-slate-700">${badge}</span>
          </div>
          <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            ${steps
              .map(
                s => `
                  <div class="rounded-lg bg-slate-50 border border-slate-200 p-2.5 space-y-1.5">
                    <div class="text-[11px] font-bold text-slate-700">${s.label}</div>
                    ${renderMatrixHTML(s.matrix, s.variant || 'default')}
                  </div>
                `
              )
              .join('')}
          </div>
        </div>
      `;
    }

    // Round 0
    cards.push(
      roundCard('Initial Round (Round 0)', 'AddRoundKey dengan K.0', [
        { label: 'State Awal', matrix: t.inputMatrix },
        { label: 'Round Key K.0', matrix: t.initialRound.roundKeyMatrix, variant: 'key' },
        { label: 'Hasil AddRoundKey', matrix: t.initialRound.afterAddRoundKey, variant: 'result' }
      ])
    );

    // Round 1..9
    for (const r of t.rounds) {
      cards.push(
        roundCard(`Round ${r.round}`, `SubBytes → ShiftRows → MixColumns → AddRoundKey (${r.roundKeyLabel})`, [
          { label: '1. SubBytes', matrix: r.afterSubBytes },
          { label: '2. ShiftRows', matrix: r.afterShiftRows },
          { label: '3. MixColumns GF(2⁸)', matrix: r.afterMixColumns },
          { label: `4. AddRoundKey (${r.roundKeyLabel})`, matrix: r.afterAddRoundKey, variant: 'result' }
        ])
      );
    }

    // Round 10 (Final Round tanpa MixColumns)
    const f = t.finalRound;
    cards.push(
      roundCard('Final Round (Round 10)', 'Tanpa MixColumns (Standar FIPS-197)', [
        { label: '1. SubBytes', matrix: f.afterSubBytes },
        { label: '2. ShiftRows', matrix: f.afterShiftRows },
        { label: 'Round Key K.10', matrix: f.roundKeyMatrix, variant: 'key' },
        { label: '3. AddRoundKey (Ciphertext)', matrix: f.afterAddRoundKey, variant: 'result' }
      ])
    );

    if (state.vizRoundMode === 'step') {
      els.vizStepper.classList.remove('hidden');
      const idx = Math.max(0, Math.min(cards.length - 1, state.vizRoundStep));
      state.vizRoundStep = idx;
      els.vizStepLabel.textContent = `Round ${idx} / 10`;
      els.vizRoundsContainer.innerHTML = cards[idx];
    } else {
      els.vizStepper.classList.add('hidden');
      els.vizRoundsContainer.innerHTML = cards.join('');
    }
  }

  function switchVizTab(tab) {
    state.vizTab = tab;
    els.vizTabs.forEach(btn => btn.classList.toggle('active', btn.dataset.vizTab === tab));
    els.vizPanelMatrix.classList.toggle('hidden', tab !== 'matrix');
    els.vizPanelKeys.classList.toggle('hidden', tab !== 'keys');
    els.vizPanelRounds.classList.toggle('hidden', tab !== 'rounds');
  }

  function handleDeleteSingleMessage(msgId) {
    const msg = Store.getMessageById(msgId);
    if (!msg) return;
    if (!confirm(`Hapus surat "${msg.nomorSurat}" secara permanen?`)) return;
    Store.deleteMessage(msgId);
    refreshDashboardData();
    showDashAlert('info', `Surat "${msg.nomorSurat}" berhasil dihapus.`);
  }

  function handleClearScope(scope) {
    if (!state.currentUser) return;
    const list = scope === 'inbox'
      ? Store.getInboxFor(state.currentUser.email)
      : Store.getSentBy(state.currentUser.email);
    if (list.length === 0) return;

    const label = scope === 'inbox' ? 'Kotak Masuk' : 'Pesan Terkirim';
    if (!confirm(`Hapus semua ${list.length} surat di ${label}? Tindakan ini tidak dapat dibatalkan.`)) {
      return;
    }
    const deleted = Store.deleteMessagesByIds(list.map(m => m.id));
    refreshDashboardData();
    showDashAlert('info', `${deleted} surat di ${label} berhasil dihapus.`);
  }

  // =========================================================================
  // 8. EVENT BINDINGS & INISIALISASI
  // =========================================================================

  function bindEvents() {
    // Auth Mode Toggle
    els.btnToggleAuthMode.addEventListener('click', () => {
      setAuthMode(state.authMode === 'login' ? 'register' : 'login');
    });

    // Google Sign-In & Client ID Config
    els.btnGoogleSignIn.addEventListener('click', () => handleGoogleSignIn(false));
    els.btnToggleGoogleConfig.addEventListener('click', () => {
      els.googleConfigPanel.classList.toggle('hidden');
    });
    els.btnSaveGoogleClientId.addEventListener('click', () => {
      if (!Gmail) return;
      try {
        const saved = Gmail.saveClientId(els.googleClientIdInput.value);
        updateGoogleStatusUI();
        els.googleConfigPanel.classList.add('hidden');
        showAuthAlert(
          'success',
          saved
            ? 'Google OAuth Client ID berhasil disimpan! Sekarang klik "Masuk & Kaitkan Akun Google (Gmail)".'
            : 'Google Client ID dihapus.'
        );
      } catch (err) {
        showAuthAlert('error', err.message);
      }
    });
    els.btnHeaderGmail.addEventListener('click', () => handleGoogleSignIn(true));
    els.btnHeaderCloud.addEventListener('click', () => handleManualCloudSync(false));
    els.btnSyncInbox.addEventListener('click', () => handleManualCloudSync(false));
    els.btnSaveFirebaseUrl.addEventListener('click', async () => {
      try {
        const saved = Store.saveCloudUrl(els.firebaseUrlInput.value);
        updateCloudStatusUI();
        if (saved) {
          await Store.syncFromCloud();
          showAuthAlert('success', 'Firebase Cloud Database terhubung! Surat kini otomatis sinkron antar HP & laptop.');
        } else {
          showAuthAlert('success', 'URL Firebase dihapus (kembali ke mode penyimpanan lokal).');
        }
      } catch (err) {
        showAuthAlert('error', err.message);
      }
    });

    // Demo Quick-Fill Buttons
    document.querySelectorAll('.btn-demo-fill').forEach(btn => {
      btn.addEventListener('click', () => {
        setAuthMode('login');
        els.loginEmail.value = btn.dataset.demoEmail;
        els.loginPassword.value = btn.dataset.demoPass;
        els.loginEmail.focus();
      });
    });

    // Login Submit
    els.formLogin.addEventListener('submit', e => {
      e.preventDefault();
      hideAuthAlert();
      try {
        Store.login(els.loginEmail.value, els.loginPassword.value);
        els.formLogin.reset();
        state.activeDashTab = 'inbox';
        renderViewForSession();
        // Jika kotak masuk kosong, arahkan ke tab Kirim Surat agar praktis
        if (Store.getInboxFor(state.currentUser.email).length === 0) {
          switchDashTab('compose');
        }
      } catch (err) {
        showAuthAlert('error', err.message);
      }
    });

    // Register Submit
    els.formRegister.addEventListener('submit', e => {
      e.preventDefault();
      hideAuthAlert();
      try {
        const acc = Store.registerAccount({
          name: els.regName.value,
          role: els.regRole.value,
          email: els.regEmail.value,
          password: els.regPassword.value
        });
        els.formRegister.reset();
        setAuthMode('login');
        els.loginEmail.value = acc.email;
        showAuthAlert('success', `Akun ${acc.name} (${acc.email}) berhasil didaftarkan! Silakan login.`);
      } catch (err) {
        showAuthAlert('error', err.message);
      }
    });

    // Logout (hanya hapus sesi & token OAuth, pesan tetap aman di IndexedDB)
    els.btnLogout.addEventListener('click', () => {
      if (Gmail) Gmail.clearToken();
      Store.logout();
      hideDashAlert();
      renderViewForSession();
    });

    // Header Notification Click -> Jump to Inbox
    els.btnHeaderNotif.addEventListener('click', () => switchDashTab('inbox'));
    els.btnCloseDashAlert.addEventListener('click', hideDashAlert);
    els.btnClearInbox.addEventListener('click', () => handleClearScope('inbox'));
    els.btnClearSent.addEventListener('click', () => handleClearScope('sent'));

    // Dashboard Tabs
    els.dashTabs.forEach(btn => {
      btn.addEventListener('click', () => switchDashTab(btn.dataset.dashTab));
    });

    // Compose Controls
    els.sendKey.addEventListener('input', updateSendKeyIndicator);
    els.sendFile.addEventListener('change', handleFileSelection);
    els.formSendLetter.addEventListener('submit', handleSendLetter);
    els.btnResetCompose.addEventListener('click', () => {
      state.pendingAttachment = null;
      els.sendFileInfo.textContent = 'File akan dikonversi ke Base64 dan ikut dienkripsi bersama isi surat.';
      els.sendFileInfo.className = 'text-[11px] text-slate-500';
      setTimeout(updateSendKeyIndicator, 0);
    });

    els.btnFillSampleLetter.addEventListener('click', () => {
      const otherEmail = state.currentUser && state.currentUser.email === 'zaki@gmail.com'
        ? 'doni@gmail.com'
        : 'zaki@gmail.com';
      els.sendRecipient.value = otherEmail;
      els.sendNomor.value = '001/UNIBA/XII/2026';
      els.sendTanggal.value = new Date().toISOString().slice(0, 10);
      els.sendPerihal.value = 'Undangan Rapat Koordinasi Keamanan Sistem Informasi Kampus';
      els.sendBody.value =
        'Dengan hormat,\n\n' +
        'Sehubungan dengan implementasi sistem persuratan terenkripsi AES-128, kami mengundang Bapak/Ibu untuk hadir pada rapat koordinasi yang akan dilaksanakan pada:\n' +
        '- Hari/Tanggal : Senin, 28 Desember 2026\n' +
        '- Waktu        : 09.00 WIB s.d. selesai\n' +
        '- Tempat       : Ruang Rapat Gedung Rektorat Lt. 2\n\n' +
        'Demikian surat undangan ini kami sampaikan. Atas perhatian dan kehadirannya kami ucapkan terima kasih.';
      els.sendKey.value = 'Kelas 5-DKOMPUTE';
      updateSendKeyIndicator();
    });

    // Verify Modal
    els.btnCloseVerifyModal.addEventListener('click', () => els.modalVerify.classList.add('hidden'));
    els.btnTamperDemo.addEventListener('click', handleTamperToggle);
    els.formVerifyKey.addEventListener('submit', handleVerifySubmit);
    els.btnOpenEncryptedFile.addEventListener('click', handleOpenEncryptedFile);
    els.btnDownloadEncryptedFile.addEventListener('click', handleDownloadEncryptedFile);
    els.btnOpenDecryptedFile.addEventListener('click', handleOpenDecryptedFile);
    els.btnUnlockPermanent.addEventListener('click', handleUnlockPermanent);
    els.btnRelockMessage.addEventListener('click', handleRelockMessage);
    els.btnOpenVizFromVerify.addEventListener('click', () => {
      if (state.lastVerifiedContext) {
        openVisualizerWithData(
          state.lastVerifiedContext.plaintextSample,
          state.lastVerifiedContext.key,
          state.lastVerifiedContext.nomorSurat
        );
      }
    });

    // Visualizer Modal
    els.btnCloseVizModal.addEventListener('click', () => els.modalVisualizer.classList.add('hidden'));
    els.formVizKey.addEventListener('submit', handleVizKeySubmit);
    els.vizTabs.forEach(btn => {
      btn.addEventListener('click', () => switchVizTab(btn.dataset.vizTab));
    });
    els.vizRoundsAll.addEventListener('click', () => {
      state.vizRoundMode = 'all';
      els.vizRoundsAll.className = 'px-3 py-1 rounded-lg text-xs font-semibold bg-slate-900 text-white cursor-pointer';
      els.vizRoundsStep.className = 'px-3 py-1 rounded-lg text-xs font-semibold bg-white text-slate-700 border border-slate-300 cursor-pointer';
      renderVizRounds();
    });
    els.vizRoundsStep.addEventListener('click', () => {
      state.vizRoundMode = 'step';
      els.vizRoundsStep.className = 'px-3 py-1 rounded-lg text-xs font-semibold bg-slate-900 text-white cursor-pointer';
      els.vizRoundsAll.className = 'px-3 py-1 rounded-lg text-xs font-semibold bg-white text-slate-700 border border-slate-300 cursor-pointer';
      renderVizRounds();
    });
    els.vizPrevRound.addEventListener('click', () => {
      if (state.vizRoundStep > 0) {
        state.vizRoundStep--;
        renderVizRounds();
      }
    });
    els.vizNextRound.addEventListener('click', () => {
      if (state.vizRoundStep < 10) {
        state.vizRoundStep++;
        renderVizRounds();
      }
    });
  }

  async function init() {
    bindEvents();
    updateSendKeyIndicator();

    const params = new URLSearchParams(window.location.search || '');
    const directSuratId = params.get('surat');
    const directMode = params.get('mode') || 'verify';

    if (directSuratId) {
      // Mode akses langsung dari link Gmail (TANPA perlu login ke portal!)
      showAuthAlert('info', '⏳ Sedang memuat surat terenkripsi dari Cloud, mohon tunggu sebentar (tidak perlu login)...');
      const directMsg = await Store.fetchSingleMessageFromCloud(directSuratId);
      if (directMsg) {
        hideAuthAlert();
        openVerifyModal(directMsg.id, { focusAttachment: directMode === 'abstract' });
      } else {
        showAuthAlert('error', 'Surat tidak ditemukan di Cloud atau sudah dihapus oleh pengirim.');
      }
      // Sinkronkan sisa data di latar belakang agar tidak memperlambat tampilan
      Store.init().then(() => {
        if (Store.getCurrentUser()) renderViewForSession();
      });
    } else {
      await Store.init(); // buka IndexedDB & sinkronkan Firebase Cloud jika aktif
      renderViewForSession();
    }

    // Auto-sync setiap 15 detik jika Cloud DB aktif agar surat baru otomatis muncul di HP/laptop lain
    setInterval(() => {
      if (Store.isCloudEnabled() && state.currentUser) {
        handleManualCloudSync(true);
      }
    }, 15000);

    // Self-test AES-128 di Console Browser
    const report = AES.runSelfTests();
    if (report.allPassed) {
      console.log(
        '%c[E-Surat AES-128 Self-Test] SEMUA UJI FIPS-197 LOLOS (' + report.results.length + '/' + report.results.length + ') | Storage: ' + Store.getStorageEngineName(),
        'color: #059669; font-weight: bold;'
      );
    } else {
      console.error('[E-Surat AES-128 Self-Test] Gagal:', report.results);
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
