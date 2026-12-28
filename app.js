/**
 * Gia Phả — Main Application Logic
 */
(function () {
  'use strict';

  const STORAGE_KEY = 'giapha_app_v1';
  const AUTH_STORAGE_KEY = 'giapha_auth_v1';
  const AUTH_LOCKOUT_KEY = 'giapha_lockout_v1';
  const SESSION_KEY = 'giapha_session_v1';
  const PBKDF2_ITERATIONS = 100000;
  const MAX_LOGIN_ATTEMPTS = 5;
  const LOCKOUT_MS = 30 * 1000;
  const SESSION_TTL_SHORT_MS = 8 * 60 * 60 * 1000;
  const SESSION_TTL_LONG_MS = 7 * 24 * 60 * 60 * 1000;
  const Lunar = window.LunarCalendar;
  const Kinship = window.Kinship;
  const I18N = window.GIAPHA_I18N;

  // ==================== STATE ====================
  const state = {
    data: loadData(),
    auth: loadAuthConfig(),
    session: loadSession(),
    lang: localStorage.getItem('giapha_lang') || 'vi',
    activeView: 'tree',
    selectedId: null,
    highlightedId: null,
    focusRootId: null,
    collapsedIds: new Set(),
    showSpouses: true,
    compactMode: false,
    treeBranchFilter: 'all',
    treeGenFilter: 'all',
    sortKey: 'generation',
    sortDir: 1,
    pan: { x: 40, y: 40 },
    zoom: 1,
    hasFittedOnce: false
  };

  // ==================== AUTH HELPERS ====================
  function randomSalt(len = 24) {
    const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    if (window.crypto && crypto.getRandomValues) {
      const buf = new Uint8Array(len);
      crypto.getRandomValues(buf);
      return Array.from(buf, (b) => chars[b % chars.length]).join('');
    }
    let out = '';
    for (let i = 0; i < len; i++) out += chars[Math.floor(Math.random() * chars.length)];
    return out;
  }

  function timingSafeEqual(a, b) {
    const sa = String(a || '');
    const sb = String(b || '');
    let diff = sa.length ^ sb.length;
    const len = Math.max(sa.length, sb.length);
    for (let i = 0; i < len; i++) {
      diff |= (sa.charCodeAt(i % (sa.length || 1)) ^ sb.charCodeAt(i % (sb.length || 1)));
    }
    return diff === 0 && sa.length === sb.length;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function simpleFallbackHash(str) {
    let h1 = 0xdeadbeef ^ str.length;
    let h2 = 0x41c6ce57 ^ str.length;
    for (let i = 0; i < str.length; i++) {
      const ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (h2 >>> 0).toString(16).padStart(8, '0') + (h1 >>> 0).toString(16).padStart(8, '0');
  }

  async function hashPassword(password, salt, mode = 'auto') {
    if (mode !== 'legacy-sha256' && mode !== 'fallback' && window.crypto && crypto.subtle) {
      try {
        const enc = new TextEncoder();
        const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
        const bits = await crypto.subtle.deriveBits(
          { name: 'PBKDF2', salt: enc.encode(salt), iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
          keyMaterial,
          256
        );
        return `pbkdf2:${PBKDF2_ITERATIONS}:${bytesToHex(new Uint8Array(bits))}`;
      } catch {
        // Fall through to SHA-256 fallback if PBKDF2 is unavailable
      }
    }
    const input = `${salt}:${password}`;
    if (mode !== 'fallback' && window.crypto && crypto.subtle) {
      try {
        const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
        return 'sha256:' + bytesToHex(new Uint8Array(digest));
      } catch {
        // Fallback below
      }
    }
    return 'fb:' + simpleFallbackHash(input);
  }

  async function verifyPassword(password, auth) {
    if (!auth || !auth.salt || !auth.hash) return false;
    let candidate = '';
    if (String(auth.hash).startsWith('pbkdf2:')) {
      const parts = String(auth.hash).split(':');
      const iters = Number(parts[1]) || PBKDF2_ITERATIONS;
      if (window.crypto && crypto.subtle) {
        const enc = new TextEncoder();
        const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
        const bits = await crypto.subtle.deriveBits(
          { name: 'PBKDF2', salt: enc.encode(auth.salt), iterations: iters, hash: 'SHA-256' },
          keyMaterial,
          256
        );
        candidate = `pbkdf2:${iters}:${bytesToHex(new Uint8Array(bits))}`;
      }
    } else if (String(auth.hash).startsWith('sha256:')) {
      candidate = await hashPassword(password, auth.salt, 'legacy-sha256');
    } else {
      candidate = await hashPassword(password, auth.salt, 'fallback');
    }
    return timingSafeEqual(candidate, auth.hash);
  }

  function validatePasswordStrength(pw) {
    if (!pw || pw.length < 8) return 'Mật khẩu phải có tối thiểu 8 ký tự.';
    if (!/[A-Za-z]/.test(pw) || !/\d/.test(pw)) {
      return 'Mật khẩu cần có cả chữ cái và chữ số.';
    }
    return '';
  }

  function loadAuthConfig() {
    try {
      const raw = localStorage.getItem(AUTH_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && parsed.username && parsed.salt && parsed.hash) return parsed;
      }
    } catch {
      // ignore
    }
    return null;
  }

  function loadLockout() {
    try {
      const raw = localStorage.getItem(AUTH_LOCKOUT_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed.attempts === 'number') return parsed;
      }
    } catch {
      // ignore
    }
    return { attempts: 0, lockedUntil: 0 };
  }

  function saveLockout(info) {
    try {
      localStorage.setItem(AUTH_LOCKOUT_KEY, JSON.stringify(info));
    } catch {
      // ignore
    }
  }

  function clearLockout() {
    try {
      localStorage.removeItem(AUTH_LOCKOUT_KEY);
    } catch {
      // ignore
    }
  }

  function remainingLockoutSeconds() {
    const info = loadLockout();
    if (info.lockedUntil && info.lockedUntil > Date.now()) {
      return Math.ceil((info.lockedUntil - Date.now()) / 1000);
    }
    return 0;
  }

  function recordFailedLogin() {
    const info = loadLockout();
    const attempts = info.attempts + 1;
    if (attempts >= MAX_LOGIN_ATTEMPTS) {
      saveLockout({ attempts: 0, lockedUntil: Date.now() + LOCKOUT_MS });
      return Math.ceil(LOCKOUT_MS / 1000);
    }
    saveLockout({ attempts, lockedUntil: 0 });
    return 0;
  }

  function loadSession() {
    try {
      const raw = sessionStorage.getItem(SESSION_KEY) || localStorage.getItem(SESSION_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && parsed.username && parsed.expiresAt && parsed.expiresAt > Date.now()) {
          return parsed;
        }
        sessionStorage.removeItem(SESSION_KEY);
        localStorage.removeItem(SESSION_KEY);
      }
    } catch {
      // ignore
    }
    return null;
  }

  function isAuthenticated() {
    if (!state.session || !state.session.username) return false;
    if (state.session.expiresAt && state.session.expiresAt <= Date.now()) {
      logout(true);
      return false;
    }
    return true;
  }

  function saveSession(username, remember) {
    const ttl = remember ? SESSION_TTL_LONG_MS : SESSION_TTL_SHORT_MS;
    state.session = {
      username,
      loginAt: Date.now(),
      expiresAt: Date.now() + ttl,
      remember: Boolean(remember)
    };
    const json = JSON.stringify(state.session);
    sessionStorage.setItem(SESSION_KEY, json);
    if (remember) localStorage.setItem(SESSION_KEY, json);
    else localStorage.removeItem(SESSION_KEY);
  }

  function logout(silent = false) {
    state.session = null;
    sessionStorage.removeItem(SESSION_KEY);
    localStorage.removeItem(SESSION_KEY);
    closeModal();
    applyAuthUI();
    if (!silent) toast('Đã đăng xuất. Chuyển về chế độ chỉ xem.');
  }

  // IMPORTANT: When already authenticated, return true directly (never invoke onAuthorized recursively!).
  function requireAuth(onAuthorized) {
    if (isAuthenticated()) {
      return true;
    }
    openLoginModal(onAuthorized);
    return false;
  }

  function applyAuthUI() {
    const authed = isAuthenticated();
    document.body.classList.toggle('is-authenticated', authed);
    document.body.classList.toggle('is-readonly', !authed);

    const statusDot = document.getElementById('authStatusDot');
    const statusText = document.getElementById('authStatusText');
    if (statusDot) statusDot.classList.toggle('readonly', !authed);
    if (statusText) {
      statusText.textContent = authed ? t('adminMode', { u: state.session.username }) : t('readOnlyMode');
    }

    const clanBtn = document.getElementById('btnClanSettings');
    if (clanBtn) {
      clanBtn.title = authed ? 'Thông tin dòng họ' : 'Xem Phả Ký dòng họ';
    }

    if (state.activeView === 'calendar') renderCalendar();
    if (state.selectedId && !document.getElementById('memberDrawer').classList.contains('hidden')) {
      openDrawer(state.selectedId);
    }
  }

  function passwordFieldHtml(id, label, autocomplete = 'current-password', placeholder = '') {
    const eyeIcon = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
    return `
      <div class="form-field" style="margin-bottom:12px;">
        <label class="field-label" for="${id}">${escapeHtml(label)}</label>
        <div class="password-wrap">
          <input required type="password" class="input-field" id="${id}" placeholder="${escapeHtml(placeholder)}" autocomplete="${autocomplete}" />
          <button type="button" class="pw-toggle-btn" data-toggle-pw="${id}" aria-label="Hiện/ẩn mật khẩu" title="Hiện/ẩn mật khẩu">${eyeIcon}</button>
        </div>
      </div>`;
  }

  function bindPasswordToggles(root) {
    (root || document).querySelectorAll('[data-toggle-pw]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const input = document.getElementById(btn.getAttribute('data-toggle-pw'));
        if (!input) return;
        input.type = input.type === 'password' ? 'text' : 'password';
      });
    });
  }

  function openSetupAdminModal(onSuccess) {
    openModal('Thiết lập tài khoản quản trị', `
      <form id="setupAdminForm" autocomplete="off">
        <div class="auth-hint-box">
          Chưa có tài khoản quản trị trên trình duyệt này. Vui lòng tự tạo tên đăng nhập và mật khẩu mạnh để bảo vệ quyền chỉnh sửa gia phả.
        </div>
        <div id="setupError" class="auth-error hidden"></div>
        <div class="form-field" style="margin-bottom:12px;">
          <label class="field-label" for="setupUser">Tên đăng nhập quản trị</label>
          <input required minlength="3" class="input-field" id="setupUser" placeholder="Nhập tên đăng nhập..." autocomplete="username" />
        </div>
        ${passwordFieldHtml('setupPass', 'Mật khẩu mới (tối thiểu 8 ký tự, gồm chữ và số)', 'new-password', 'Nhập mật khẩu mạnh...')}
        ${passwordFieldHtml('setupConfirm', 'Xác nhận mật khẩu', 'new-password', 'Nhập lại mật khẩu...')}
        <p class="auth-note">Mật khẩu được băm bằng PBKDF2-SHA-256 (100.000 vòng) kèm salt ngẫu nhiên và không bao giờ lưu hoặc hiển thị dạng văn bản thuần.</p>
        <div class="modal-actions">
          <button type="button" class="btn btn-outline" id="setupCancel">${escapeHtml(t('cancel'))}</button>
          <button type="submit" class="btn btn-primary">Tạo tài khoản & Đăng nhập</button>
        </div>
      </form>
    `);

    bindPasswordToggles(document.getElementById('modalBody'));
    document.getElementById('setupCancel').addEventListener('click', closeModal);
    document.getElementById('setupUser').focus();

    document.getElementById('setupAdminForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = document.getElementById('setupError');
      const u = document.getElementById('setupUser').value.trim();
      const p = document.getElementById('setupPass').value;
      const c = document.getElementById('setupConfirm').value;

      if (u.length < 3 || /\s/.test(u)) {
        errBox.textContent = 'Tên đăng nhập tối thiểu 3 ký tự và không chứa khoảng trắng.';
        errBox.classList.remove('hidden');
        return;
      }
      const pwErr = validatePasswordStrength(p);
      if (pwErr) {
        errBox.textContent = pwErr;
        errBox.classList.remove('hidden');
        return;
      }
      if (p !== c) {
        errBox.textContent = 'Xác nhận mật khẩu không khớp.';
        errBox.classList.remove('hidden');
        return;
      }

      const salt = randomSalt();
      const hash = await hashPassword(p, salt);
      state.auth = { username: u, salt, hash, usingDefaultPassword: false, updatedAt: Date.now() };
      localStorage.setItem(AUTH_STORAGE_KEY, JSON.stringify(state.auth));
      clearLockout();
      saveSession(u, false);
      closeModal();
      applyAuthUI();
      toast(`Đã tạo tài khoản quản trị (${u}).`, 'success');
      if (typeof onSuccess === 'function') onSuccess();
    });
  }

  function openLoginModal(onSuccess) {
    if (!state.auth) {
      openSetupAdminModal(onSuccess);
      return;
    }

    const waitSec = remainingLockoutSeconds();
    openModal('Đăng nhập quản trị', `
      <form id="loginForm" autocomplete="on">
        <div id="loginError" class="auth-error ${waitSec > 0 ? '' : 'hidden'}">${waitSec > 0 ? `Quá nhiều lần thử sai. Vui lòng thử lại sau ${waitSec} giây.` : ''}</div>
        <div class="form-field" style="margin-bottom:12px;">
          <label class="field-label" for="loginUser">Tên đăng nhập</label>
          <input required class="input-field" id="loginUser" placeholder="Nhập tên đăng nhập..." autocomplete="username" />
        </div>
        ${passwordFieldHtml('loginPass', 'Mật khẩu', 'current-password', 'Nhập mật khẩu...')}
        <label class="toggle-chip" style="width:fit-content;">
          <input type="checkbox" id="loginRemember" />
          <span>Ghi nhớ đăng nhập trên trình duyệt này (7 ngày)</span>
        </label>
        <p class="auth-note">Lưu ý ATTT: Ứng dụng lưu dữ liệu cục bộ trên trình duyệt (<code>localStorage</code>); bước đăng nhập giúp khóa giao diện chỉnh sửa và xác thực bằng băm PBKDF2-SHA-256 trên thiết bị này.</p>
        <div class="modal-actions">
          <button type="button" class="btn btn-outline" id="loginCancel">${escapeHtml(t('cancel'))}</button>
          <button type="submit" class="btn btn-primary" id="loginSubmitBtn">${escapeHtml(t('loginBtn'))}</button>
        </div>
      </form>
    `);

    bindPasswordToggles(document.getElementById('modalBody'));
    document.getElementById('loginCancel').addEventListener('click', closeModal);
    const userInput = document.getElementById('loginUser');
    const passInput = document.getElementById('loginPass');
    userInput.focus();

    document.getElementById('loginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = document.getElementById('loginError');
      const lockSec = remainingLockoutSeconds();
      if (lockSec > 0) {
        errBox.textContent = `Tài khoản đang tạm khóa. Vui lòng thử lại sau ${lockSec} giây.`;
        errBox.classList.remove('hidden');
        return;
      }

      const u = userInput.value.trim();
      const p = passInput.value;
      const remember = document.getElementById('loginRemember').checked;

      const auth = state.auth;
      const passOk = await verifyPassword(p, auth);
      const userOk = timingSafeEqual(u, auth.username);

      if (!userOk || !passOk) {
        const lockedFor = recordFailedLogin();
        const info = loadLockout();
        errBox.textContent = lockedFor > 0
          ? `Quá ${MAX_LOGIN_ATTEMPTS} lần thử sai. Tạm khóa đăng nhập trong ${lockedFor} giây.`
          : `Tên đăng nhập hoặc mật khẩu không đúng (còn ${MAX_LOGIN_ATTEMPTS - info.attempts} lần thử).`;
        errBox.classList.remove('hidden');
        passInput.value = '';
        passInput.focus();
        return;
      }

      clearLockout();

      // Transparently upgrade legacy SHA-256 hash to PBKDF2-SHA-256 on successful login
      if (!String(auth.hash).startsWith('pbkdf2:') && window.crypto && crypto.subtle) {
        const newSalt = randomSalt();
        const newHash = await hashPassword(p, newSalt);
        state.auth = { ...auth, salt: newSalt, hash: newHash, updatedAt: Date.now() };
        localStorage.setItem(AUTH_STORAGE_KEY, JSON.stringify(state.auth));
      }

      saveSession(u, remember);
      closeModal();
      applyAuthUI();

      if (state.auth.usingDefaultPassword) {
        toast('Vì lý do an toàn, vui lòng đổi mật khẩu quản trị ngay.', 'info');
        openChangePasswordModal(true);
        return;
      }

      toast(`Đăng nhập thành công (${u}). Bạn có thể chỉnh sửa thông tin.`, 'success');
      if (typeof onSuccess === 'function') onSuccess();
    });
  }

  function openChangePasswordModal(forceChange = false) {
    if (!requireAuth(() => openChangePasswordModal(forceChange))) return;
    openModal(forceChange ? 'Bắt buộc đổi mật khẩu mặc định' : 'Đổi mật khẩu quản trị', `
      <form id="changePassForm" autocomplete="off">
        ${forceChange ? '<div class="auth-hint-box">Tài khoản đang dùng mật khẩu khởi tạo. Vui lòng thiết lập mật khẩu riêng mạnh hơn để đảm bảo an toàn thông tin.</div>' : ''}
        <div id="cpError" class="auth-error hidden"></div>
        <div class="form-field" style="margin-bottom:12px;">
          <label class="field-label" for="cpUsername">Tên đăng nhập</label>
          <input required minlength="3" class="input-field" id="cpUsername" value="${escapeHtml(state.auth?.username || '')}" autocomplete="username" />
        </div>
        ${passwordFieldHtml('cpOld', 'Mật khẩu hiện tại', 'current-password', 'Nhập mật khẩu hiện tại...')}
        ${passwordFieldHtml('cpNew', 'Mật khẩu mới (tối thiểu 8 ký tự, gồm chữ và số)', 'new-password', 'Nhập mật khẩu mới...')}
        ${passwordFieldHtml('cpConfirm', 'Xác nhận mật khẩu mới', 'new-password', 'Nhập lại mật khẩu mới...')}
        <div class="modal-actions">
          ${forceChange ? '' : `<button type="button" class="btn btn-outline" id="cpCancel">${escapeHtml(t('cancel'))}</button>`}
          <button type="submit" class="btn btn-primary">Cập nhật mật khẩu</button>
        </div>
      </form>
    `);

    bindPasswordToggles(document.getElementById('modalBody'));
    const cancelBtn = document.getElementById('cpCancel');
    if (cancelBtn) cancelBtn.addEventListener('click', closeModal);
    document.getElementById('cpOld').focus();

    document.getElementById('changePassForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = document.getElementById('cpError');
      const auth = state.auth;
      const oldPass = document.getElementById('cpOld').value;
      const newUser = document.getElementById('cpUsername').value.trim();
      const newPass = document.getElementById('cpNew').value;
      const confirmPass = document.getElementById('cpConfirm').value;

      if (newUser.length < 3 || /\s/.test(newUser)) {
        errBox.textContent = 'Tên đăng nhập tối thiểu 3 ký tự và không chứa khoảng trắng.';
        errBox.classList.remove('hidden');
        return;
      }

      const oldOk = await verifyPassword(oldPass, auth);
      if (!oldOk) {
        errBox.textContent = 'Mật khẩu hiện tại không đúng.';
        errBox.classList.remove('hidden');
        document.getElementById('cpOld').value = '';
        document.getElementById('cpOld').focus();
        return;
      }

      const pwErr = validatePasswordStrength(newPass);
      if (pwErr) {
        errBox.textContent = pwErr;
        errBox.classList.remove('hidden');
        return;
      }
      if (newPass === oldPass) {
        errBox.textContent = 'Mật khẩu mới phải khác mật khẩu hiện tại.';
        errBox.classList.remove('hidden');
        return;
      }
      if (newPass !== confirmPass) {
        errBox.textContent = 'Xác nhận mật khẩu mới không khớp.';
        errBox.classList.remove('hidden');
        return;
      }

      const newSalt = randomSalt();
      const newHash = await hashPassword(newPass, newSalt);
      state.auth = { username: newUser, salt: newSalt, hash: newHash, usingDefaultPassword: false, updatedAt: Date.now() };
      localStorage.setItem(AUTH_STORAGE_KEY, JSON.stringify(state.auth));
      saveSession(newUser, Boolean(state.session?.remember));
      closeModal();
      applyAuthUI();
      toast('Đã đổi mật khẩu quản trị thành công.', 'success');
    });
  }

  function clone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function loadData() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && parsed.clan && Array.isArray(parsed.members)) {
          return {
            clan: parsed.clan,
            members: parsed.members,
            events: Array.isArray(parsed.events) ? parsed.events : []
          };
        }
      }
    } catch (err) {
      console.warn('Could not load saved Gia Phả data:', err);
    }
    return clone(window.DEFAULT_GIAPHA_DATA);
  }

  function saveData(silent = false) {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state.data));
      if (!silent) {
        const el = document.getElementById('saveIndicator');
        if (el) {
          el.classList.add('saved-pulse');
          setTimeout(() => el.classList.remove('saved-pulse'), 600);
        }
      }
    } catch (err) {
      toast('Không thể lưu vào trình duyệt (có thể ảnh quá lớn).', 'error');
    }
  }

  function t(key, vars = {}) {
    const dict = I18N[state.lang] || I18N.vi;
    let str = dict[key] || I18N.vi[key] || key;
    Object.keys(vars).forEach((k) => {
      str = str.replace(`{${k}}`, vars[k]);
    });
    return str;
  }

  function uid(prefix = 'm') {
    return `${prefix}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
  }

  function normalizeText(str) {
    return String(str || '')
      .toLowerCase()
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .replace(/đ/g, 'd');
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function initials(name) {
    const parts = String(name || '?').trim().split(/\s+/).filter(Boolean);
    if (parts.length === 0) return '?';
    if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
    return (parts[parts.length - 2][0] + parts[parts.length - 1][0]).toUpperCase();
  }

  function toast(msg, type = 'info') {
    const container = document.getElementById('toastContainer');
    const div = document.createElement('div');
    div.className = `toast ${type}`;
    div.textContent = msg;
    container.appendChild(div);
    setTimeout(() => {
      div.style.opacity = '0';
      div.style.transition = 'opacity 0.25s';
      setTimeout(() => div.remove(), 260);
    }, 2800);
  }

  // ==================== GRAPH HELPERS ====================
  function memberMap() {
    return new Map(state.data.members.map((m) => [m.id, m]));
  }

  function getChildren(memberId) {
    return state.data.members
      .filter((m) => m.parentId === memberId && m.role !== 'spouse')
      .sort((a, b) => (a.birthOrder || 99) - (b.birthOrder || 99) || (a.birthYear || 9999) - (b.birthYear || 9999));
  }

  function getSpouses(member, byId) {
    const ids = new Set(member.spouseIds || []);
    // Also ensure symmetry if another member lists this member
    state.data.members.forEach((m) => {
      if ((m.spouseIds || []).includes(member.id)) ids.add(m.id);
    });
    return [...ids].map((id) => byId.get(id)).filter(Boolean);
  }

  function computeGenerations() {
    const byId = memberMap();
    const memo = new Map();

    function genOf(id, visiting = new Set()) {
      if (memo.has(id)) return memo.get(id);
      if (visiting.has(id)) return 1;
      const m = byId.get(id);
      if (!m) return 1;
      visiting.add(id);

      let g = 1;
      if (m.parentId && byId.has(m.parentId)) {
        g = genOf(m.parentId, visiting) + 1;
      } else if (m.role === 'spouse') {
        const partner = getSpouses(m, byId).find((s) => s.role !== 'spouse');
        if (partner) {
          g = genOf(partner.id, visiting);
        }
      }
      visiting.delete(id);
      memo.set(id, g);
      return g;
    }

    state.data.members.forEach((m) => genOf(m.id));
    return memo;
  }

  function countDescendants(memberId, seen = new Set()) {
    let total = 0;
    const kids = getChildren(memberId);
    for (const k of kids) {
      if (seen.has(k.id)) continue;
      seen.add(k.id);
      total += 1 + countDescendants(k.id, seen);
    }
    return total;
  }

  function getRootMembers(byId) {
    if (state.focusRootId && byId.has(state.focusRootId)) {
      return [byId.get(state.focusRootId)];
    }
    const roots = state.data.members.filter((m) => {
      if (m.parentId && byId.has(m.parentId)) return false;
      if (m.role === 'spouse') {
        const hasPartner = getSpouses(m, byId).some((s) => s.role !== 'spouse');
        if (hasPartner) return false;
      }
      return true;
    });
    return roots.sort((a, b) => (a.birthYear || 9999) - (b.birthYear || 9999));
  }

  function getBranches() {
    const set = new Set();
    state.data.members.forEach((m) => {
      if (m.branch && m.branch.trim()) set.add(m.branch.trim());
    });
    return [...set];
  }

  function formatYearRange(m) {
    const b = m.birthYear || (m.birthDate ? Number(m.birthDate.slice(0, 4)) : null);
    const d = m.isDeceased ? (m.deathYear || (m.deathDate ? Number(m.deathDate.slice(0, 4)) : null)) : null;
    if (b && d) return `${b} – ${d}`;
    if (b && m.isDeceased) return `${b} – ?`;
    if (b) return `${b} – ${state.lang === 'en' ? 'Present' : 'nay'}`;
    if (m.isDeceased) return `? – ${d || '?'}`;
    return state.lang === 'en' ? 'Unknown year' : 'Chưa rõ năm';
  }

  function getEffectiveDeathLunar(m) {
    if (m.deathLunar && m.deathLunar.day && m.deathLunar.month) {
      return { day: Number(m.deathLunar.day), month: Number(m.deathLunar.month), leap: Boolean(m.deathLunar.leap) };
    }
    if (m.deathDate) {
      const p = Lunar.parseIsoDate(m.deathDate);
      if (p) return Lunar.solarToLunar(p.day, p.month, p.year);
    }
    return null;
  }

  function calcAge(m) {
    const b = m.birthYear || (m.birthDate ? Number(m.birthDate.slice(0, 4)) : null);
    if (!b) return null;
    if (m.isDeceased) {
      const d = m.deathYear || (m.deathDate ? Number(m.deathDate.slice(0, 4)) : null);
      if (!d) return null;
      return d - b;
    }
    return new Date().getFullYear() - b;
  }

  // ==================== HEADER & TRANSLATIONS ====================
  function applyI18n() {
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const key = el.getAttribute('data-i18n');
      el.textContent = t(key);
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
      const key = el.getAttribute('data-i18n-placeholder');
      el.setAttribute('placeholder', t(key));
    });
    document.documentElement.lang = state.lang;
    const langBtn = document.getElementById('btnLangToggle');
    if (langBtn) langBtn.textContent = state.lang === 'vi' ? 'VI / EN' : 'EN / VI';
    const statusText = document.getElementById('authStatusText');
    if (statusText) {
      statusText.textContent = isAuthenticated() ? t('adminMode', { u: state.session.username }) : t('readOnlyMode');
    }
  }

  function renderHeader() {
    const { clan, members } = state.data;
    document.getElementById('clanNameDisplay').textContent = clan.name || 'Gia Phả';
    document.getElementById('clanSubtitleDisplay').textContent = clan.subtitle || clan.origin || '';
    document.querySelector('#btnClanSettings .seal-char').textContent = clan.sealChar || '譜';

    const genMap = computeGenerations();
    const maxGen = members.length ? Math.max(...genMap.values()) : 0;
    const livingCount = members.filter((m) => !m.isDeceased).length;

    // Nearest memorial
    let nextLabel = '—';
    const memorials = getUpcomingMemorials();
    if (memorials.length > 0) {
      const first = memorials[0];
      nextLabel = first.next.diffDays === 0 ? t('today') : `${first.lunar.day}/${first.lunar.month} ÂL`;
    }

    document.getElementById('headerStats').innerHTML = `
      <div class="stat-pill"><span class="stat-val">${members.length}</span><span class="stat-lbl">${escapeHtml(t('statMembers'))}</span></div>
      <div class="stat-pill"><span class="stat-val">${maxGen}</span><span class="stat-lbl">${escapeHtml(t('statGens'))}</span></div>
      <div class="stat-pill"><span class="stat-val">${livingCount}</span><span class="stat-lbl">${escapeHtml(t('statLiving'))}</span></div>
      <div class="stat-pill"><span class="stat-val accent">${escapeHtml(nextLabel)}</span><span class="stat-lbl">${escapeHtml(t('statNextMemorial'))}</span></div>
    `;
  }

  function populateFilterDropdowns() {
    const genMap = computeGenerations();
    const maxGen = state.data.members.length ? Math.max(...genMap.values()) : 0;
    const branches = getBranches();

    ['treeBranchFilter', 'dirBranchFilter'].forEach((id) => {
      const sel = document.getElementById(id);
      const prev = sel.value;
      sel.innerHTML = `<option value="all">${escapeHtml(t('allBranches'))}</option>` +
        branches.map((b) => `<option value="${escapeHtml(b)}">${escapeHtml(b)}</option>`).join('');
      sel.value = branches.includes(prev) ? prev : 'all';
    });

    ['treeGenFilter', 'dirGenFilter'].forEach((id) => {
      const sel = document.getElementById(id);
      const prev = sel.value;
      let html = `<option value="all">${escapeHtml(t('allGens'))}</option>`;
      for (let g = 1; g <= maxGen; g++) {
        html += `<option value="${g}">${escapeHtml(t('genLabel'))} ${g}</option>`;
      }
      sel.innerHTML = html;
      sel.value = Number(prev) >= 1 && Number(prev) <= maxGen ? prev : 'all';
    });
  }

  // ==================== TREE LAYOUT & RENDER ====================
  function getNodeDims() {
    if (state.compactMode) {
      return { w: 172, h: 64, spouseGap: 18, siblingGap: 28, levelGap: 68 };
    }
    return { w: 206, h: 90, spouseGap: 24, siblingGap: 36, levelGap: 78 };
  }

  function buildLayout() {
    const byId = memberMap();
    const genMap = computeGenerations();
    const dims = getNodeDims();
    const roots = getRootMembers(byId);
    const placedNodes = []; // { member, x, y, gen, isSpouse, partnerId }
    const edges = []; // { type: 'spouse'|'parent', ... }
    const visited = new Set();

    function buildSubtree(member) {
      if (!member || visited.has(member.id)) return null;
      visited.add(member.id);

      const spouses = state.showSpouses ? getSpouses(member, byId).filter((s) => !visited.has(s.id)) : [];
      spouses.forEach((s) => visited.add(s.id));

      const unitWidth = dims.w + spouses.length * (dims.w + dims.spouseGap);
      const collapsed = state.collapsedIds.has(member.id);
      const kids = collapsed ? [] : getChildren(member.id);
      const childTrees = kids.map((k) => buildSubtree(k)).filter(Boolean);

      let childrenSpan = 0;
      childTrees.forEach((ct, idx) => {
        childrenSpan += ct.subtreeWidth + (idx > 0 ? dims.siblingGap : 0);
      });

      const subtreeWidth = Math.max(unitWidth, childrenSpan);
      return {
        member,
        spouses,
        unitWidth,
        childrenSpan,
        subtreeWidth,
        childTrees,
        collapsed,
        hiddenCount: collapsed ? countDescendants(member.id) : 0,
        allKidsCount: getChildren(member.id).length
      };
    }

    function assignCoords(node, leftX, topY) {
      const unitX = leftX + (node.subtreeWidth - node.unitWidth) / 2;
      const gen = genMap.get(node.member.id) || 1;

      placedNodes.push({
        member: node.member,
        x: unitX,
        y: topY,
        gen,
        isSpouse: false,
        collapsed: node.collapsed,
        hiddenCount: node.hiddenCount,
        allKidsCount: node.allKidsCount
      });

      let spouseAnchorCenter = unitX + dims.w / 2;
      node.spouses.forEach((sp, idx) => {
        const sx = unitX + (idx + 1) * (dims.w + dims.spouseGap);
        placedNodes.push({
          member: sp,
          x: sx,
          y: topY,
          gen: genMap.get(sp.id) || gen,
          isSpouse: true,
          collapsed: false,
          hiddenCount: 0,
          allKidsCount: 0
        });
        const prevRight = sx - dims.spouseGap;
        edges.push({
          type: 'spouse',
          x1: prevRight,
          y1: topY + dims.h / 2,
          x2: sx,
          y2: topY + dims.h / 2
        });
        if (idx === 0) {
          spouseAnchorCenter = (unitX + dims.w + sx) / 2;
        }
      });

      if (node.childTrees.length > 0) {
        const parentY = node.spouses.length > 0 ? topY + dims.h / 2 : topY + dims.h;
        const childTopY = topY + dims.h + dims.levelGap;
        let cx = leftX + (node.subtreeWidth - node.childrenSpan) / 2;
        const childCenters = [];

        node.childTrees.forEach((ct) => {
          const childUnitCenter = assignCoords(ct, cx, childTopY);
          childCenters.push(childUnitCenter);
          cx += ct.subtreeWidth + dims.siblingGap;
        });

        edges.push({
          type: 'parent',
          px: spouseAnchorCenter,
          py: parentY,
          childY: childTopY,
          childCenters,
          midY: topY + dims.h + dims.levelGap * 0.5
        });
      }

      return node.spouses.length > 0 ? spouseAnchorCenter : unitX + dims.w / 2;
    }

    const forest = roots.map((r) => buildSubtree(r)).filter(Boolean);
    let cursorX = 80;
    const startY = 70;
    forest.forEach((tree) => {
      assignCoords(tree, cursorX, startY);
      cursorX += tree.subtreeWidth + dims.siblingGap * 2;
    });

    // Compute bounds
    let maxX = 400;
    let maxY = 300;
    placedNodes.forEach((n) => {
      maxX = Math.max(maxX, n.x + dims.w + 80);
      maxY = Math.max(maxY, n.y + dims.h + 90);
    });

    return { placedNodes, edges, dims, width: maxX, height: maxY };
  }

  let lastLayout = null;

  function renderTree() {
    const stage = document.getElementById('treeStage');
    const nodesLayer = document.getElementById('treeNodes');
    const edgesSvg = document.getElementById('treeEdges');

    if (state.data.members.length === 0) {
      nodesLayer.innerHTML = `<div style="padding:80px;text-align:center;color:#7a6a58;width:520px;">
        <h3 style="font-family:var(--font-serif);font-size:28px;color:var(--cinnabar);margin:0 0 8px;">Chưa có thành viên nào</h3>
        <p>Hãy bấm "Thêm thành viên" để bắt đầu tạo cây gia phả dòng họ của bạn.</p>
      </div>`;
      edgesSvg.innerHTML = '';
      return;
    }

    const layout = buildLayout();
    lastLayout = layout;
    const { placedNodes, edges, dims, width, height } = layout;

    stage.style.width = `${width}px`;
    stage.style.height = `${height}px`;
    edgesSvg.setAttribute('width', width);
    edgesSvg.setAttribute('height', height);
    edgesSvg.setAttribute('viewBox', `0 0 ${width} ${height}`);

    // Draw SVG edges
    let svgHtml = '';
    edges.forEach((e) => {
      if (e.type === 'spouse') {
        svgHtml += `<line x1="${e.x1}" y1="${e.y1}" x2="${e.x2}" y2="${e.y2}" stroke="#b08232" stroke-width="2.2" stroke-dasharray="5 4" />`;
        const mx = (e.x1 + e.x2) / 2;
        svgHtml += `<circle cx="${mx}" cy="${e.y1}" r="3.8" fill="#fffdf9" stroke="#b08232" stroke-width="2" />`;
      } else if (e.type === 'parent') {
        const { px, py, childY, childCenters, midY } = e;
        if (childCenters.length === 1 && Math.abs(childCenters[0] - px) < 2) {
          svgHtml += `<path d="M ${px} ${py} L ${px} ${childY}" fill="none" stroke="#9e8253" stroke-width="2" />`;
        } else {
          // Vertical stem down from parent to midY
          svgHtml += `<path d="M ${px} ${py} L ${px} ${midY}" fill="none" stroke="#9e8253" stroke-width="2" />`;
          // Horizontal rail across all children + parent x
          const minX = Math.min(px, ...childCenters);
          const maxX = Math.max(px, ...childCenters);
          svgHtml += `<path d="M ${minX} ${midY} L ${maxX} ${midY}" fill="none" stroke="#9e8253" stroke-width="2" />`;
          // Vertical drops to each child
          childCenters.forEach((cx) => {
            svgHtml += `<path d="M ${cx} ${midY} L ${cx} ${childY}" fill="none" stroke="#9e8253" stroke-width="2" />`;
          });
        }
      }
    });
    edgesSvg.innerHTML = svgHtml;

    // Render member nodes
    const nodesHtml = placedNodes.map((item) => {
      const m = item.member;
      const genderCls = m.gender === 'female' ? 'female' : 'male';
      const roleCls = m.role === 'spouse' ? 'spouse' : '';
      const decCls = m.isDeceased ? 'deceased' : '';
      const selCls = state.selectedId === m.id ? 'selected' : '';
      const hlCls = state.highlightedId === m.id ? 'highlighted' : '';

      const branchMismatch = state.treeBranchFilter !== 'all' && m.branch !== state.treeBranchFilter;
      const genMismatch = state.treeGenFilter !== 'all' && item.gen !== Number(state.treeGenFilter);
      const dimCls = (branchMismatch || genMismatch) ? 'dimmed' : '';

      const avContent = m.photo
        ? `<img src="${escapeHtml(m.photo)}" alt="${escapeHtml(m.fullName)}" />`
        : escapeHtml(initials(m.fullName));
      const avCls = roleCls ? 'spouse' : genderCls;

      const collapseBtn = (!item.isSpouse && item.allKidsCount > 0)
        ? `<button class="node-collapse-btn ${item.collapsed ? 'collapsed' : ''}" data-collapse-id="${escapeHtml(m.id)}" title="${item.collapsed ? 'Mở rộng' : 'Thu gọn'}">${item.collapsed ? `+${item.hiddenCount}` : '−'}</button>`
        : '';

      const metaHtml = state.compactMode ? '' : `
        <div class="node-meta">
          <span class="gen-chip">${escapeHtml(t('genLabel'))} ${item.gen}</span>
          <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(m.role === 'spouse' ? (m.gender === 'female' ? 'Dâu' : 'Rể') : (m.branch || ''))}</span>
        </div>`;

      return `
        <div class="tree-node ${genderCls} ${roleCls} ${decCls} ${selCls} ${hlCls} ${dimCls}"
             data-node-id="${escapeHtml(m.id)}"
             style="left:${item.x}px;top:${item.y}px;width:${dims.w}px;height:${dims.h}px;">
          <div class="node-top">
            <div class="avatar ${avCls} ${state.compactMode ? 'sm' : ''}">${avContent}</div>
            <div class="node-info">
              <div class="node-name" title="${escapeHtml(m.fullName)}">${escapeHtml(m.fullName)}</div>
              <div class="node-years">
                ${m.isDeceased ? '<span class="deceased-mark" title="Đã mất">✦</span>' : ''}
                <span>${escapeHtml(formatYearRange(m))}</span>
              </div>
            </div>
          </div>
          ${metaHtml}
          ${collapseBtn}
        </div>
      `;
    }).join('');

    nodesLayer.innerHTML = nodesHtml;

    // Bind node events
    nodesLayer.querySelectorAll('.tree-node').forEach((el) => {
      el.addEventListener('click', (e) => {
        if (e.target.closest('.node-collapse-btn')) return;
        const id = el.getAttribute('data-node-id');
        openDrawer(id);
      });
    });

    nodesLayer.querySelectorAll('.node-collapse-btn').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const id = btn.getAttribute('data-collapse-id');
        if (state.collapsedIds.has(id)) state.collapsedIds.delete(id);
        else state.collapsedIds.add(id);
        renderTree();
      });
    });

    // Focus banner
    const focusBanner = document.getElementById('focusBanner');
    const clearBtn = document.getElementById('btnFocusClear');
    if (state.focusRootId) {
      const m = memberMap().get(state.focusRootId);
      focusBanner.textContent = `Đang xem nhánh: ${m ? m.fullName : ''}`;
      focusBanner.classList.remove('hidden');
      clearBtn.classList.remove('hidden');
    } else {
      focusBanner.classList.add('hidden');
      clearBtn.classList.add('hidden');
    }

    updateStageTransform();

    if (!state.hasFittedOnce && state.activeView === 'tree') {
      state.hasFittedOnce = true;
      requestAnimationFrame(() => fitTreeToScreen());
    }
  }

  function updateStageTransform() {
    const stage = document.getElementById('treeStage');
    stage.style.transform = `translate(${state.pan.x}px, ${state.pan.y}px) scale(${state.zoom})`;
    document.getElementById('zoomLabel').textContent = `${Math.round(state.zoom * 100)}%`;
  }

  function fitTreeToScreen() {
    if (!lastLayout) return;
    const viewport = document.getElementById('treeViewport');
    const vw = viewport.clientWidth || 1000;
    const vh = viewport.clientHeight || 600;
    const pad = 40;
    const scaleX = (vw - pad) / lastLayout.width;
    const scaleY = (vh - pad) / lastLayout.height;
    const zoom = Math.max(0.35, Math.min(1.05, Math.min(scaleX, scaleY)));
    state.zoom = zoom;
    state.pan.x = (vw - lastLayout.width * zoom) / 2;
    state.pan.y = Math.max(20, (vh - lastLayout.height * zoom) / 2);
    updateStageTransform();
  }

  function focusAndHighlightNode(id) {
    // Expand all ancestors of target so it's visible
    const byId = memberMap();
    let cur = byId.get(id);
    if (!cur) return;
    if (cur.role === 'spouse') {
      const p = getSpouses(cur, byId).find((s) => s.role !== 'spouse');
      if (p) state.collapsedIds.delete(p.id);
    }
    while (cur && cur.parentId) {
      state.collapsedIds.delete(cur.parentId);
      cur = byId.get(cur.parentId);
    }
    if (state.focusRootId) {
      state.focusRootId = null;
    }

    switchView('tree');
    state.highlightedId = id;
    renderTree();

    if (lastLayout) {
      const placed = lastLayout.placedNodes.find((n) => n.member.id === id);
      if (placed) {
        const viewport = document.getElementById('treeViewport');
        const vw = viewport.clientWidth;
        const vh = viewport.clientHeight;
        state.zoom = Math.max(0.85, state.zoom);
        state.pan.x = vw / 2 - (placed.x + lastLayout.dims.w / 2) * state.zoom;
        state.pan.y = vh / 2 - (placed.y + lastLayout.dims.h / 2) * state.zoom;
        updateStageTransform();
      }
    }
    setTimeout(() => {
      if (state.highlightedId === id) {
        state.highlightedId = null;
        document.querySelectorAll('.tree-node.highlighted').forEach((n) => n.classList.remove('highlighted'));
      }
    }, 3200);
  }

  function initTreePanZoom() {
    const vp = document.getElementById('treeViewport');
    let isPanning = false;
    let startX = 0;
    let startY = 0;
    let originX = 0;
    let originY = 0;

    vp.addEventListener('pointerdown', (e) => {
      if (e.target.closest('.tree-node') || e.target.closest('.tree-legend') || e.target.closest('.focus-banner')) return;
      isPanning = true;
      vp.classList.add('panning');
      startX = e.clientX;
      startY = e.clientY;
      originX = state.pan.x;
      originY = state.pan.y;
      vp.setPointerCapture(e.pointerId);
    });

    vp.addEventListener('pointermove', (e) => {
      if (!isPanning) return;
      state.pan.x = originX + (e.clientX - startX);
      state.pan.y = originY + (e.clientY - startY);
      updateStageTransform();
    });

    function stopPan() {
      isPanning = false;
      vp.classList.remove('panning');
    }

    vp.addEventListener('pointerup', stopPan);
    vp.addEventListener('pointercancel', stopPan);

    vp.addEventListener('wheel', (e) => {
      e.preventDefault();
      const rect = vp.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;
      const factor = e.deltaY < 0 ? 1.1 : 0.9;
      const newZoom = Math.max(0.28, Math.min(2.2, state.zoom * factor));
      const ratio = newZoom / state.zoom;
      state.pan.x = mx - (mx - state.pan.x) * ratio;
      state.pan.y = my - (my - state.pan.y) * ratio;
      state.zoom = newZoom;
      updateStageTransform();
    }, { passive: false });
  }

  // ==================== DIRECTORY VIEW ====================
  function renderDirectory() {
    const genMap = computeGenerations();
    const q = normalizeText(document.getElementById('dirSearch').value.trim());
    const genF = document.getElementById('dirGenFilter').value;
    const branchF = document.getElementById('dirBranchFilter').value;
    const genderF = document.getElementById('dirGenderFilter').value;
    const statusF = document.getElementById('dirStatusFilter').value;
    const roleF = document.getElementById('dirRoleFilter').value;

    let list = state.data.members.map((m) => ({ ...m, generation: genMap.get(m.id) || 1 }));

    list = list.filter((m) => {
      if (q) {
        const hay = normalizeText(`${m.fullName} ${m.courtesyName || ''} ${m.occupation || ''} ${m.location || ''} ${m.branch || ''}`);
        if (!hay.includes(q)) return false;
      }
      if (genF !== 'all' && m.generation !== Number(genF)) return false;
      if (branchF !== 'all' && m.branch !== branchF) return false;
      if (genderF !== 'all' && m.gender !== genderF) return false;
      if (statusF === 'living' && m.isDeceased) return false;
      if (statusF === 'deceased' && !m.isDeceased) return false;
      if (roleF === 'blood' && m.role === 'spouse') return false;
      if (roleF === 'spouse' && m.role !== 'spouse') return false;
      return true;
    });

    list.sort((a, b) => {
      const k = state.sortKey;
      let va = a[k] ?? '';
      let vb = b[k] ?? '';
      if (typeof va === 'number' || typeof vb === 'number') {
        return ((Number(va) || 9999) - (Number(vb) || 9999)) * state.sortDir;
      }
      return String(va).localeCompare(String(vb), 'vi') * state.sortDir;
    });

    document.getElementById('directoryCountText').textContent =
      state.lang === 'en'
        ? `Showing ${list.length} of ${state.data.members.length} members`
        : `Hiển thị ${list.length} / ${state.data.members.length} thành viên`;

    const tbody = document.getElementById('directoryTableBody');
    const empty = document.getElementById('directoryEmpty');

    if (list.length === 0) {
      tbody.innerHTML = '';
      empty.classList.remove('hidden');
      return;
    }
    empty.classList.add('hidden');

    tbody.innerHTML = list.map((m) => {
      const avCls = m.role === 'spouse' ? 'spouse' : m.gender;
      const avContent = m.photo ? `<img src="${escapeHtml(m.photo)}" alt="" />` : escapeHtml(initials(m.fullName));
      return `
        <tr data-row-id="${escapeHtml(m.id)}">
          <td>
            <div class="person-cell">
              <div class="avatar sm ${avCls}">${avContent}</div>
              <div>
                <div class="person-name-text">${escapeHtml(m.fullName)}</div>
                ${m.courtesyName ? `<div class="person-sub">${escapeHtml(m.courtesyName)}</div>` : ''}
              </div>
            </div>
          </td>
          <td><span class="badge badge-gold">${escapeHtml(t('genLabel'))} ${m.generation}</span></td>
          <td>${escapeHtml(m.branch || '—')}</td>
          <td><span class="badge ${m.role === 'spouse' ? 'badge-gold' : (m.gender === 'female' ? 'badge-female' : 'badge-male')}">${escapeHtml(m.role === 'spouse' ? t('spouseMember') : t('bloodMember'))}</span></td>
          <td>${escapeHtml(formatYearRange(m))}</td>
          <td><span class="badge ${m.isDeceased ? 'badge-sepia' : 'badge-green'}">${escapeHtml(m.isDeceased ? t('deceased') : t('living'))}</span></td>
          <td>
            <div>${escapeHtml(m.location || '—')}</div>
            ${m.occupation ? `<div class="person-sub">${escapeHtml(m.occupation)}</div>` : ''}
          </td>
          <td>
            <button class="btn btn-outline btn-xs" data-locate-id="${escapeHtml(m.id)}" title="Xem trên cây">Cây</button>
          </td>
        </tr>
      `;
    }).join('');

    tbody.querySelectorAll('tr').forEach((tr) => {
      tr.addEventListener('click', (e) => {
        const locateBtn = e.target.closest('[data-locate-id]');
        if (locateBtn) {
          e.stopPropagation();
          focusAndHighlightNode(locateBtn.getAttribute('data-locate-id'));
          return;
        }
        openDrawer(tr.getAttribute('data-row-id'));
      });
    });
  }

  // ==================== CALENDAR & MEMORIALS ====================
  function getUpcomingMemorials() {
    const now = new Date();
    const items = [];
    state.data.members.forEach((m) => {
      if (!m.isDeceased) return;
      const lunar = getEffectiveDeathLunar(m);
      if (!lunar) return;
      const next = Lunar.nextSolarForLunarAnniversary(lunar.day, lunar.month, now);
      if (next) items.push({ member: m, lunar, next });
    });
    return items.sort((a, b) => a.next.diffDays - b.next.diffDays);
  }

  function renderCalendar() {
    const now = new Date();
    const todayLunar = Lunar.solarToLunar(now.getDate(), now.getMonth() + 1, now.getFullYear());
    document.getElementById('todayLunarText').textContent =
      `${t('todayLunarPrefix')} ${now.getDate()}/${now.getMonth() + 1}/${now.getFullYear()} (DL) · Ngày ${todayLunar.day} tháng ${todayLunar.monthName} năm ${todayLunar.canChiYear} (ÂL)`;

    const memorials = getUpcomingMemorials();
    document.getElementById('memorialCountBadge').textContent = memorials.length;

    const memList = document.getElementById('memorialList');
    if (memorials.length === 0) {
      memList.innerHTML = `<div class="empty-state">${escapeHtml(t('noMemorials'))}</div>`;
    } else {
      memList.innerHTML = memorials.map(({ member: m, lunar, next }) => {
        const urgent = next.diffDays <= 30;
        const daysLabel = next.diffDays === 0 ? t('today') : t('daysLeft', { n: next.diffDays });
        const solarText = `${String(next.solar.day).padStart(2, '0')}/${String(next.solar.month).padStart(2, '0')}/${next.solar.year}`;
        return `
          <div class="memorial-item" data-mem-id="${escapeHtml(m.id)}">
            <div class="lunar-date-box ${urgent ? 'urgent' : ''}">
              <div class="ld-day">${lunar.day}</div>
              <div class="ld-month">Th.${lunar.month} ÂL</div>
            </div>
            <div class="item-body">
              <div class="item-title">Giỗ ${escapeHtml(m.fullName)}</div>
              <div class="item-sub">${escapeHtml(m.courtesyName || m.branch || '')}${m.burialPlace ? ` · ${escapeHtml(m.burialPlace)}` : ''}</div>
            </div>
            <div class="item-right">
              <span class="badge ${urgent ? 'badge-cinnabar' : 'badge-sepia'}">${escapeHtml(daysLabel)}</span>
              <div class="item-sub">DL: ${solarText}</div>
            </div>
          </div>
        `;
      }).join('');

      memList.querySelectorAll('.memorial-item').forEach((el) => {
        el.addEventListener('click', () => openDrawer(el.getAttribute('data-mem-id')));
      });
    }

    // Events
    const events = (state.data.events || []).map((ev) => {
      const next = Lunar.nextSolarForLunarAnniversary(ev.lunarDay, ev.lunarMonth, now);
      return { ev, next };
    }).sort((a, b) => (a.next?.diffDays ?? 999) - (b.next?.diffDays ?? 999));

    document.getElementById('eventsCountBadge').textContent = events.length;
    const evList = document.getElementById('eventsList');
    if (events.length === 0) {
      evList.innerHTML = `<div class="empty-state">${escapeHtml(t('noEvents'))}</div>`;
    } else {
      evList.innerHTML = events.map(({ ev, next }) => `
        <div class="event-item">
          <div class="lunar-date-box">
            <div class="ld-day">${ev.lunarDay}</div>
            <div class="ld-month">Th.${ev.lunarMonth} ÂL</div>
          </div>
          <div class="item-body">
            <div class="item-title">${escapeHtml(ev.title)}</div>
            <div class="item-sub">${escapeHtml(ev.location || '')}${next ? ` · DL: ${next.solar.day}/${next.solar.month}/${next.solar.year}` : ''}</div>
            ${ev.notes ? `<div class="item-sub" style="margin-top:3px;">${escapeHtml(ev.notes)}</div>` : ''}
          </div>
          <button class="icon-btn subtle" data-auth-edit data-del-event="${escapeHtml(ev.id)}" title="Xóa sự kiện">✕</button>
        </div>
      `).join('');

      evList.querySelectorAll('[data-del-event]').forEach((btn) => {
        btn.addEventListener('click', () => {
          if (!requireAuth()) return;
          const eid = btn.getAttribute('data-del-event');
          state.data.events = state.data.events.filter((e) => e.id !== eid);
          saveData();
          renderCalendar();
          toast('Đã xóa sự kiện.');
        });
      });
    }

    // Initialize converter with today if empty
    const convInput = document.getElementById('converterSolarInput');
    if (!convInput.value) {
      const yyyy = now.getFullYear();
      const mm = String(now.getMonth() + 1).padStart(2, '0');
      const dd = String(now.getDate()).padStart(2, '0');
      convInput.value = `${yyyy}-${mm}-${dd}`;
    }
    updateLunarConverter();
  }

  function updateLunarConverter() {
    const val = document.getElementById('converterSolarInput').value;
    const p = Lunar.parseIsoDate(val);
    const box = document.getElementById('converterResult');
    if (!p) {
      box.innerHTML = '—';
      return;
    }
    const l = Lunar.solarToLunar(p.day, p.month, p.year);
    box.innerHTML = `
      <div class="converter-lunar-main">Mùng ${l.day} tháng ${l.monthName}${l.leap ? ' (nhuận)' : ''} ÂL</div>
      <div class="converter-lunar-sub">Năm ${l.canChiYear} (${l.year}) · ${String(l.day).padStart(2, '0')}/${String(l.month).padStart(2, '0')}/${l.year}</div>
    `;
  }

  // ==================== KINSHIP VIEW ====================
  function renderKinshipSelectors() {
    const selA = document.getElementById('kinPersonA');
    const selB = document.getElementById('kinPersonB');
    const prevA = selA.value;
    const prevB = selB.value;
    const genMap = computeGenerations();

    const sorted = [...state.data.members].sort((a, b) => (genMap.get(a.id) || 1) - (genMap.get(b.id) || 1) || a.fullName.localeCompare(b.fullName, 'vi'));
    const options = sorted.map((m) =>
      `<option value="${escapeHtml(m.id)}">[Đời ${genMap.get(m.id) || 1}] ${escapeHtml(m.fullName)}</option>`
    ).join('');

    selA.innerHTML = options;
    selB.innerHTML = options;

    if (sorted.some((m) => m.id === prevA)) selA.value = prevA;
    else if (sorted.length > 0) selA.value = sorted[0].id;

    if (sorted.some((m) => m.id === prevB)) selB.value = prevB;
    else if (sorted.length > 1) selB.value = sorted[sorted.length - 1].id;

    renderKinshipResult();
  }

  function renderKinshipResult() {
    const area = document.getElementById('kinshipResultArea');
    const byId = memberMap();
    const pA = byId.get(document.getElementById('kinPersonA').value);
    const pB = byId.get(document.getElementById('kinPersonB').value);

    if (!pA || !pB) {
      area.innerHTML = `<div class="panel-card empty-state">Thêm ít nhất 2 thành viên để tra cứu xưng hô.</div>`;
      return;
    }

    const res = Kinship.calculateKinship(pA, pB, state.data.members);
    const pathAHtml = (res.pathA || []).map((m, idx) =>
      `<span class="kin-chip ${res.lca && m.id === res.lca.id ? 'lca' : ''}">${escapeHtml(m.fullName)}</span>${idx < res.pathA.length - 1 ? '<span>→</span>' : ''}`
    ).join('');
    const pathBHtml = (res.pathB || []).map((m, idx) =>
      `<span class="kin-chip ${res.lca && m.id === res.lca.id ? 'lca' : ''}">${escapeHtml(m.fullName)}</span>${idx < res.pathB.length - 1 ? '<span>→</span>' : ''}`
    ).join('');

    area.innerHTML = `
      <div class="kinship-result-card">
        <div class="kinship-headline">
          <span class="badge badge-gold kinship-side-badge">${escapeHtml(res.side)}</span>
          <h3 class="kinship-summary-text">${escapeHtml(res.summary)}</h3>
          ${res.note ? `<p class="kinship-note">${escapeHtml(res.note)}</p>` : ''}
        </div>
        <div class="kinship-pair-grid">
          <div class="kin-call-box">
            <div class="kin-call-dir"><strong>${escapeHtml(pA.fullName)}</strong> gọi <strong>${escapeHtml(pB.fullName)}</strong> là</div>
            <div class="kin-call-term">${escapeHtml(res.aCallsB)}</div>
          </div>
          <div class="kin-call-box">
            <div class="kin-call-dir"><strong>${escapeHtml(pB.fullName)}</strong> gọi <strong>${escapeHtml(pA.fullName)}</strong> là</div>
            <div class="kin-call-term">${escapeHtml(res.bCallsA)}</div>
          </div>
        </div>
        ${res.lca ? `
          <div class="kin-path-box">
            <div class="kin-path-title">Đường dẫn qua tổ tiên chung gần nhất: ${escapeHtml(res.lca.fullName)}</div>
            <div class="kin-chain">${pathAHtml}</div>
            <div class="kin-chain">${pathBHtml}</div>
          </div>
        ` : ''}
      </div>
    `;
  }

  // ==================== CHRONICLE VIEW ====================
  function renderChronicle() {
    const { clan, members } = state.data;
    const genMap = computeGenerations();
    const maxGen = members.length ? Math.max(...genMap.values()) : 0;

    let genBoxes = '';
    for (let g = 1; g <= maxGen; g++) {
      const inGen = members.filter((m) => (genMap.get(m.id) || 1) === g);
      const blood = inGen.filter((m) => m.role !== 'spouse').length;
      const living = inGen.filter((m) => !m.isDeceased).length;
      genBoxes += `
        <div class="gen-summary-box">
          <div class="gs-gen">Đời thứ ${g}</div>
          <div class="gs-count">${inGen.length}</div>
          <div class="gs-meta">${blood} chính tộc · ${living} còn sống</div>
        </div>
      `;
    }

    const precepts = (clan.precepts || []).filter((p) => p.trim());
    document.getElementById('chronicleDocument').innerHTML = `
      <div class="scroll-title-block">
        <div class="scroll-seal-lg">${escapeHtml(clan.sealChar || '譜')}</div>
        <h2 class="scroll-title">${escapeHtml(clan.name)}</h2>
        ${clan.motto ? `<p class="scroll-motto">“${escapeHtml(clan.motto)}”</p>` : ''}
        <div class="scroll-meta">
          ${clan.origin ? `Nguyên quán: ${escapeHtml(clan.origin)}` : ''}
          ${clan.foundedYear ? ` · Khởi lập phả ký: ${escapeHtml(clan.foundedYear)}` : ''}
        </div>
      </div>

      <section class="scroll-section">
        <h3>Lời Tựa</h3>
        <p>${escapeHtml(clan.preface || 'Chưa có lời tựa. Nhấn "Chỉnh sửa phả ký" để ghi chép lịch sử dòng họ.')}</p>
      </section>

      ${precepts.length ? `
        <section class="scroll-section">
          <h3>Gia Huấn — Lời Răn Con Cháu</h3>
          <ol class="precept-list">
            ${precepts.map((p) => `<li>${escapeHtml(p)}</li>`).join('')}
          </ol>
        </section>
      ` : ''}

      <section class="scroll-section">
        <h3>Thống Kê Các Đời</h3>
        <div class="gen-summary-grid">${genBoxes || '<p style="color:var(--ink-muted)">Chưa có dữ liệu.</p>'}</div>
      </section>

      ${clan.notes ? `
        <section class="scroll-section">
          <h3>Ghi Chú Biên Soạn</h3>
          <p>${escapeHtml(clan.notes)}</p>
        </section>
      ` : ''}
    `;
  }

  // ==================== MEMBER DETAIL DRAWER ====================
  function openDrawer(id) {
    const byId = memberMap();
    const m = byId.get(id);
    if (!m) return;

    state.selectedId = id;
    document.querySelectorAll('.tree-node.selected').forEach((n) => n.classList.remove('selected'));
    const nodeEl = document.querySelector(`.tree-node[data-node-id="${CSS.escape(id)}"]`);
    if (nodeEl) nodeEl.classList.add('selected');

    const genMap = computeGenerations();
    const gen = genMap.get(id) || 1;
    const parent = m.parentId ? byId.get(m.parentId) : null;
    const spouses = getSpouses(m, byId);
    const children = getChildren(m.id);
    const age = calcAge(m);
    const birthCanChi = m.birthYear ? Lunar.getCanChiYear(m.birthYear) : '';
    const deathLunar = m.isDeceased ? getEffectiveDeathLunar(m) : null;

    const avCls = m.role === 'spouse' ? 'spouse' : m.gender;
    const avContent = m.photo ? `<img src="${escapeHtml(m.photo)}" alt="${escapeHtml(m.fullName)}" />` : escapeHtml(initials(m.fullName));

    const relItem = (p, roleText) => `
      <div class="rel-item" data-jump-id="${escapeHtml(p.id)}">
        <div class="avatar sm ${p.role === 'spouse' ? 'spouse' : p.gender}">${p.photo ? `<img src="${escapeHtml(p.photo)}" alt="" />` : escapeHtml(initials(p.fullName))}</div>
        <div style="flex:1;min-width:0;">
          <div style="font-weight:600;font-size:13px;">${escapeHtml(p.fullName)}</div>
          <div style="font-size:11.5px;color:var(--ink-muted);">${escapeHtml(roleText)} · ${escapeHtml(formatYearRange(p))}</div>
        </div>
        <span style="color:var(--ink-muted);">›</span>
      </div>`;

    document.getElementById('drawerTitle').textContent = `${t('genLabel')} ${gen} · ${m.branch || 'Gia tộc'}`;
    document.getElementById('drawerBody').innerHTML = `
      <div class="profile-hero">
        <div class="avatar lg ${avCls}">${avContent}</div>
        <div style="min-width:0;flex:1;">
          <h2 class="profile-name">${escapeHtml(m.fullName)}</h2>
          ${m.courtesyName ? `<div class="profile-alias">${escapeHtml(m.courtesyName)}</div>` : ''}
          <div class="profile-badges">
            <span class="badge badge-gold">${escapeHtml(t('genLabel'))} ${gen}</span>
            <span class="badge ${m.role === 'spouse' ? 'badge-gold' : (m.gender === 'female' ? 'badge-female' : 'badge-male')}">${escapeHtml(m.role === 'spouse' ? (m.gender === 'female' ? 'Con dâu' : 'Con rể') : (m.gender === 'female' ? 'Nữ chính tộc' : 'Nam chính tộc'))}</span>
            <span class="badge ${m.isDeceased ? 'badge-sepia' : 'badge-green'}">${escapeHtml(m.isDeceased ? t('deceased') : t('living'))}</span>
          </div>
        </div>
      </div>

      <div class="quick-actions">
        <button class="btn btn-outline btn-sm" data-auth-edit id="qaAddChild">${escapeHtml(t('addChild'))}</button>
        <button class="btn btn-outline btn-sm" data-auth-edit id="qaAddSpouse">${escapeHtml(t('addSpouse'))}</button>
        ${!parent && m.role !== 'spouse' ? `<button class="btn btn-outline btn-sm" data-auth-edit id="qaAddParent">${escapeHtml(t('addParent'))}</button>` : ''}
        <button class="btn btn-outline btn-sm" id="qaFocusSubtree">${escapeHtml(t('focusSubtree'))}</button>
      </div>

      <div class="detail-group">
        <div class="detail-group-title">Thông tin cơ bản</div>
        <div class="detail-grid">
          <div class="detail-key">Ngày sinh</div>
          <div class="detail-val">${m.birthDate ? Lunar.formatIsoToDMY(m.birthDate) : (m.birthYear || 'Chưa rõ')}${birthCanChi ? ` (${birthCanChi})` : ''}</div>
          ${m.isDeceased ? `
            <div class="detail-key">Ngày mất</div>
            <div class="detail-val">${m.deathDate ? Lunar.formatIsoToDMY(m.deathDate) : (m.deathYear || 'Chưa rõ')}</div>
            <div class="detail-key">Ngày giỗ (ÂL)</div>
            <div class="detail-val" style="color:var(--cinnabar);font-weight:600;">${deathLunar ? `Ngày ${deathLunar.day} tháng ${deathLunar.month} Âm lịch` : 'Chưa ghi nhận'}</div>
          ` : ''}
          ${age !== null ? `
            <div class="detail-key">${m.isDeceased ? (age >= 60 ? 'Hưởng thọ' : 'Hưởng dương') : 'Tuổi'}</div>
            <div class="detail-val">${age} tuổi</div>
          ` : ''}
          <div class="detail-key">Chi / Nhánh</div>
          <div class="detail-val">${escapeHtml(m.branch || '—')}</div>
          <div class="detail-key">Thứ tự con</div>
          <div class="detail-val">Con thứ ${m.birthOrder || 1}</div>
          <div class="detail-key">Nghề nghiệp</div>
          <div class="detail-val">${escapeHtml(m.occupation || '—')}</div>
          <div class="detail-key">Nơi ở / Quê</div>
          <div class="detail-val">${escapeHtml(m.location || '—')}</div>
          ${m.isDeceased && m.burialPlace ? `
            <div class="detail-key">Mộ phần</div>
            <div class="detail-val">${escapeHtml(m.burialPlace)}</div>
          ` : ''}
        </div>
      </div>

      ${m.bio ? `
        <div class="detail-group">
          <div class="detail-group-title">Tiểu sử & Ghi chép</div>
          <div class="bio-box">${escapeHtml(m.bio)}</div>
        </div>
      ` : ''}

      <div class="detail-group">
        <div class="detail-group-title">Quan hệ gia đình</div>
        <div class="rel-chip-list">
          ${parent ? relItem(parent, 'Cha / Mẹ') : ''}
          ${spouses.map((sp) => relItem(sp, sp.gender === 'female' ? 'Vợ' : 'Chồng')).join('')}
          ${children.map((ch) => relItem(ch, ch.gender === 'female' ? 'Con gái' : 'Con trai')).join('')}
          ${(!parent && spouses.length === 0 && children.length === 0) ? '<div style="font-size:12.5px;color:var(--ink-muted);">Chưa liên kết quan hệ nào.</div>' : ''}
        </div>
      </div>

      <div class="drawer-footer-actions" data-auth-edit>
        <button class="btn btn-primary" style="flex:1;" id="btnDrawerEdit">${escapeHtml(t('edit'))}</button>
        <button class="btn btn-danger" id="btnDrawerDelete">${escapeHtml(t('delete'))}</button>
      </div>

      <div class="readonly-banner" data-auth-guest>
        <span>${escapeHtml(t('readOnlyNotice'))}</span>
        <button type="button" class="btn btn-outline btn-xs" id="btnDrawerLogin">${escapeHtml(t('loginBtn'))}</button>
      </div>
    `;

    document.getElementById('memberDrawer').classList.remove('hidden');

    document.getElementById('drawerBody').querySelectorAll('[data-jump-id]').forEach((el) => {
      el.addEventListener('click', () => openDrawer(el.getAttribute('data-jump-id')));
    });
    const btnDrawerLogin = document.getElementById('btnDrawerLogin');
    if (btnDrawerLogin) {
      btnDrawerLogin.addEventListener('click', () => openLoginModal(() => openDrawer(m.id)));
    }
    const qaChild = document.getElementById('qaAddChild');
    if (qaChild) qaChild.addEventListener('click', () => {
      const targetParentId = m.role === 'spouse' ? (spouses.find((s) => s.role !== 'spouse')?.id || m.id) : m.id;
      openMemberModal({ mode: 'create', presetParentId: targetParentId, presetBranch: m.branch });
    });
    const qaSpouse = document.getElementById('qaAddSpouse');
    if (qaSpouse) qaSpouse.addEventListener('click', () => {
      openMemberModal({ mode: 'create', presetSpouseId: m.id, presetBranch: m.branch, presetGender: m.gender === 'male' ? 'female' : 'male' });
    });
    const qaParent = document.getElementById('qaAddParent');
    if (qaParent) {
      qaParent.addEventListener('click', () => openMemberModal({ mode: 'create', presetChildId: m.id, presetBranch: m.branch }));
    }
    document.getElementById('qaFocusSubtree').addEventListener('click', () => {
      const rootTarget = m.role === 'spouse' ? (spouses.find((s) => s.role !== 'spouse')?.id || m.id) : m.id;
      state.focusRootId = rootTarget;
      state.collapsedIds.delete(rootTarget);
      state.hasFittedOnce = false;
      closeDrawer();
      switchView('tree');
      renderTree();
    });
    const btnEdit = document.getElementById('btnDrawerEdit');
    if (btnEdit) btnEdit.addEventListener('click', () => openMemberModal({ mode: 'edit', member: m }));
    const btnDel = document.getElementById('btnDrawerDelete');
    if (btnDel) btnDel.addEventListener('click', () => confirmDeleteMember(m));
  }

  function closeDrawer() {
    document.getElementById('memberDrawer').classList.add('hidden');
    state.selectedId = null;
    document.querySelectorAll('.tree-node.selected').forEach((n) => n.classList.remove('selected'));
  }

  // ==================== MODALS ====================
  function openModal(title, htmlContent) {
    document.getElementById('modalTitle').textContent = title;
    document.getElementById('modalBody').innerHTML = htmlContent;
    document.getElementById('modalOverlay').classList.remove('hidden');
  }

  function closeModal() {
    document.getElementById('modalOverlay').classList.add('hidden');
  }

  function compressImageFile(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const img = new Image();
        img.onload = () => {
          const max = 220;
          const scale = Math.min(1, max / Math.max(img.width, img.height));
          const canvas = document.createElement('canvas');
          canvas.width = Math.round(img.width * scale);
          canvas.height = Math.round(img.height * scale);
          const ctx = canvas.getContext('2d');
          ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
          resolve(canvas.toDataURL('image/jpeg', 0.78));
        };
        img.onerror = reject;
        img.src = reader.result;
      };
      reader.onerror = reject;
      reader.readAsDataURL(file);
    });
  }

  function openMemberModal(opts) {
    if (!requireAuth(() => openMemberModal(opts))) return;
    const { mode, member = null, presetParentId = '', presetSpouseId = '', presetChildId = '', presetBranch = '', presetGender = 'male' } = opts;
    const isEdit = mode === 'edit' && member;
    const m = isEdit ? member : {
      fullName: '',
      courtesyName: '',
      gender: presetGender,
      role: presetSpouseId ? 'spouse' : 'blood',
      branch: presetBranch || 'Chi Trưởng',
      birthOrder: 1,
      birthDate: '',
      birthYear: '',
      isDeceased: false,
      deathDate: '',
      deathYear: '',
      deathLunar: null,
      parentId: presetParentId || null,
      spouseIds: presetSpouseId ? [presetSpouseId] : [],
      occupation: '',
      location: '',
      burialPlace: '',
      bio: '',
      photo: ''
    };

    const parentOptions = state.data.members
      .filter((x) => x.role !== 'spouse' && (!isEdit || x.id !== m.id))
      .map((x) => `<option value="${escapeHtml(x.id)}" ${m.parentId === x.id ? 'selected' : ''}>${escapeHtml(x.fullName)}</option>`)
      .join('');

    let title = isEdit ? `Chỉnh sửa: ${m.fullName}` : 'Thêm thành viên mới';
    if (presetSpouseId) {
      const sp = memberMap().get(presetSpouseId);
      title = `Thêm vợ/chồng cho ${sp ? sp.fullName : ''}`;
    } else if (presetParentId) {
      const pr = memberMap().get(presetParentId);
      title = `Thêm con cho ${pr ? pr.fullName : ''}`;
    } else if (presetChildId) {
      const ch = memberMap().get(presetChildId);
      title = `Thêm cha/mẹ cho ${ch ? ch.fullName : ''}`;
    }

    let currentPhoto = m.photo || '';

    openModal(title, `
      <form id="memberForm">
        <div class="form-grid">
          <div class="form-field full">
            <label class="field-label">Ảnh chân dung (tùy chọn)</label>
            <div class="avatar-upload-row">
              <div class="avatar lg ${m.gender}" id="previewAvatar">${currentPhoto ? `<img src="${escapeHtml(currentPhoto)}" alt="" />` : escapeHtml(initials(m.fullName || 'GV'))}</div>
              <div style="display:flex;gap:8px;flex-wrap:wrap;">
                <label class="btn btn-outline btn-sm" style="cursor:pointer;">
                  Chọn ảnh
                  <input type="file" id="mfPhotoInput" accept="image/*" class="hidden" />
                </label>
                <button type="button" class="btn btn-ghost btn-sm" id="mfClearPhoto">Gỡ ảnh</button>
              </div>
            </div>
          </div>

          <div class="form-field">
            <label class="field-label">Họ và tên *</label>
            <input required class="input-field" id="mfFullName" value="${escapeHtml(m.fullName)}" placeholder="VD: Nguyễn Văn An" />
          </div>
          <div class="form-field">
            <label class="field-label">Tên húy / Tự / Hiệu</label>
            <input class="input-field" id="mfCourtesy" value="${escapeHtml(m.courtesyName || '')}" placeholder="VD: Tự Phúc An" />
          </div>

          <div class="form-field">
            <label class="field-label">Giới tính</label>
            <select class="input-field" id="mfGender">
              <option value="male" ${m.gender === 'male' ? 'selected' : ''}>Nam</option>
              <option value="female" ${m.gender === 'female' ? 'selected' : ''}>Nữ</option>
            </select>
          </div>
          <div class="form-field">
            <label class="field-label">Vai trò trong dòng họ</label>
            <select class="input-field" id="mfRole">
              <option value="blood" ${m.role !== 'spouse' ? 'selected' : ''}>Chính tộc (sinh ra trong họ)</option>
              <option value="spouse" ${m.role === 'spouse' ? 'selected' : ''}>Dâu / Rể</option>
            </select>
          </div>

          <div class="form-field">
            <label class="field-label">Chi / Nhánh</label>
            <input class="input-field" id="mfBranch" value="${escapeHtml(m.branch || '')}" placeholder="VD: Chi Trưởng" />
          </div>
          <div class="form-field">
            <label class="field-label">Con thứ mấy</label>
            <input type="number" min="1" max="30" class="input-field" id="mfOrder" value="${m.birthOrder || 1}" />
          </div>

          <div class="form-field full" id="mfParentWrap">
            <label class="field-label">Cha / Mẹ (thuộc chính tộc)</label>
            <select class="input-field" id="mfParentId">
              <option value="">— Không (Tổ gốc / Chưa liên kết) —</option>
              ${parentOptions}
            </select>
          </div>

          <div class="form-field">
            <label class="field-label">Ngày sinh (Dương lịch)</label>
            <input type="date" class="input-field" id="mfBirthDate" value="${escapeHtml(m.birthDate || '')}" />
          </div>
          <div class="form-field">
            <label class="field-label">Hoặc chỉ năm sinh</label>
            <input type="number" class="input-field" id="mfBirthYear" value="${m.birthYear || ''}" placeholder="VD: 1965" />
          </div>

          <div class="form-field full">
            <label class="toggle-chip" style="width:fit-content;">
              <input type="checkbox" id="mfDeceased" ${m.isDeceased ? 'checked' : ''} />
              <span>Đã mất (ghi nhận ngày giỗ)</span>
            </label>
          </div>

          <div class="form-field ${m.isDeceased ? '' : 'hidden'}" data-deceased-field>
            <label class="field-label">Ngày mất (Dương lịch)</label>
            <input type="date" class="input-field" id="mfDeathDate" value="${escapeHtml(m.deathDate || '')}" />
          </div>
          <div class="form-field ${m.isDeceased ? '' : 'hidden'}" data-deceased-field>
            <label class="field-label">Năm mất</label>
            <input type="number" class="input-field" id="mfDeathYear" value="${m.deathYear || ''}" placeholder="VD: 2018" />
          </div>
          <div class="form-field ${m.isDeceased ? '' : 'hidden'}" data-deceased-field>
            <label class="field-label">Ngày giỗ (Ngày Âm lịch)</label>
            <input type="number" min="1" max="30" class="input-field" id="mfLunarDay" value="${m.deathLunar?.day || ''}" placeholder="1–30" />
          </div>
          <div class="form-field ${m.isDeceased ? '' : 'hidden'}" data-deceased-field>
            <label class="field-label">Ngày giỗ (Tháng Âm lịch)</label>
            <input type="number" min="1" max="12" class="input-field" id="mfLunarMonth" value="${m.deathLunar?.month || ''}" placeholder="1–12" />
          </div>
          <div class="form-field full ${m.isDeceased ? '' : 'hidden'}" data-deceased-field>
            <label class="field-label">Nơi an táng / Mộ phần</label>
            <input class="input-field" id="mfBurial" value="${escapeHtml(m.burialPlace || '')}" placeholder="VD: Nghĩa trang Đồi Đền, Đường Lâm" />
          </div>

          <div class="form-field">
            <label class="field-label">Nghề nghiệp / Học vấn</label>
            <input class="input-field" id="mfOccupation" value="${escapeHtml(m.occupation || '')}" placeholder="VD: Kỹ sư, Giáo viên..." />
          </div>
          <div class="form-field">
            <label class="field-label">Quê quán / Nơi ở hiện tại</label>
            <input class="input-field" id="mfLocation" value="${escapeHtml(m.location || '')}" placeholder="VD: Cầu Giấy, Hà Nội" />
          </div>

          <div class="form-field full">
            <label class="field-label">Tiểu sử & Ghi chú</label>
            <textarea class="input-field" id="mfBio" placeholder="Ghi chép kỷ niệm, công đức, thành tựu...">${escapeHtml(m.bio || '')}</textarea>
          </div>
        </div>

        <div class="modal-actions">
          <button type="button" class="btn btn-outline" id="mfCancel">${escapeHtml(t('cancel'))}</button>
          <button type="submit" class="btn btn-primary">${escapeHtml(t('save'))}</button>
        </div>
      </form>
    `);

    const decBox = document.getElementById('mfDeceased');
    decBox.addEventListener('change', () => {
      document.querySelectorAll('[data-deceased-field]').forEach((el) => el.classList.toggle('hidden', !decBox.checked));
    });

    document.getElementById('mfDeathDate').addEventListener('change', (e) => {
      const p = Lunar.parseIsoDate(e.target.value);
      if (p) {
        document.getElementById('mfDeathYear').value = p.year;
        const l = Lunar.solarToLunar(p.day, p.month, p.year);
        document.getElementById('mfLunarDay').value = l.day;
        document.getElementById('mfLunarMonth').value = l.month;
      }
    });

    document.getElementById('mfBirthDate').addEventListener('change', (e) => {
      const p = Lunar.parseIsoDate(e.target.value);
      if (p) document.getElementById('mfBirthYear').value = p.year;
    });

    document.getElementById('mfPhotoInput').addEventListener('change', async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      try {
        currentPhoto = await compressImageFile(file);
        document.getElementById('previewAvatar').innerHTML = `<img src="${escapeHtml(currentPhoto)}" alt="" />`;
      } catch {
        toast('Không đọc được file ảnh.', 'error');
      }
    });

    document.getElementById('mfClearPhoto').addEventListener('click', () => {
      currentPhoto = '';
      document.getElementById('previewAvatar').textContent = initials(document.getElementById('mfFullName').value || 'GV');
    });

    document.getElementById('mfCancel').addEventListener('click', closeModal);

    document.getElementById('memberForm').addEventListener('submit', (e) => {
      e.preventDefault();
      const fullName = document.getElementById('mfFullName').value.trim();
      if (!fullName) return;

      const isDeceased = decBox.checked;
      const birthDate = document.getElementById('mfBirthDate').value;
      const birthYearRaw = document.getElementById('mfBirthYear').value;
      const birthYear = birthYearRaw ? Number(birthYearRaw) : (birthDate ? Number(birthDate.slice(0, 4)) : null);

      const deathDate = isDeceased ? document.getElementById('mfDeathDate').value : '';
      const deathYearRaw = isDeceased ? document.getElementById('mfDeathYear').value : '';
      const deathYear = isDeceased ? (deathYearRaw ? Number(deathYearRaw) : (deathDate ? Number(deathDate.slice(0, 4)) : null)) : null;

      const ld = Number(document.getElementById('mfLunarDay').value);
      const lm = Number(document.getElementById('mfLunarMonth').value);
      const deathLunar = isDeceased && ld >= 1 && ld <= 30 && lm >= 1 && lm <= 12 ? { day: ld, month: lm } : null;

      const payload = {
        fullName,
        courtesyName: document.getElementById('mfCourtesy').value.trim(),
        gender: document.getElementById('mfGender').value,
        role: document.getElementById('mfRole').value,
        branch: document.getElementById('mfBranch').value.trim() || 'Chính tộc',
        birthOrder: Number(document.getElementById('mfOrder').value) || 1,
        birthDate,
        birthYear,
        isDeceased,
        deathDate,
        deathYear,
        deathLunar,
        parentId: document.getElementById('mfParentId').value || null,
        occupation: document.getElementById('mfOccupation').value.trim(),
        location: document.getElementById('mfLocation').value.trim(),
        burialPlace: isDeceased ? document.getElementById('mfBurial').value.trim() : '',
        bio: document.getElementById('mfBio').value.trim(),
        photo: currentPhoto
      };

      if (isEdit) {
        Object.assign(member, payload);
        toast(`Đã cập nhật thông tin ${fullName}.`, 'success');
        saveData();
        closeModal();
        refreshAll();
        openDrawer(member.id);
      } else {
        const newId = uid('m');
        const newMember = {
          id: newId,
          ...payload,
          spouseIds: presetSpouseId ? [presetSpouseId] : []
        };
        state.data.members.push(newMember);

        if (presetSpouseId) {
          const sp = state.data.members.find((x) => x.id === presetSpouseId);
          if (sp) {
            sp.spouseIds = Array.isArray(sp.spouseIds) ? sp.spouseIds : [];
            if (!sp.spouseIds.includes(newId)) sp.spouseIds.push(newId);
          }
        }
        if (presetChildId) {
          const ch = state.data.members.find((x) => x.id === presetChildId);
          if (ch) ch.parentId = newId;
          newMember.role = 'blood';
        }
        if (presetParentId) {
          state.collapsedIds.delete(presetParentId);
        }

        toast(`Đã thêm ${fullName} vào gia phả.`, 'success');
        saveData();
        closeModal();
        refreshAll();
        openDrawer(newId);
      }
    });
  }

  function confirmDeleteMember(member) {
    if (!requireAuth(() => confirmDeleteMember(member))) return;
    const kids = getChildren(member.id);
    openModal('Xác nhận xóa thành viên', `
      <p style="margin-top:0;">Bạn có chắc chắn muốn xóa <strong>${escapeHtml(member.fullName)}</strong> khỏi gia phả?</p>
      ${kids.length > 0 ? `<p style="font-size:13px;color:var(--cinnabar);background:var(--cinnabar-soft);padding:10px 12px;border-radius:8px;">Lưu ý: Thành viên này đang có ${kids.length} người con. Nếu xóa, các con sẽ được giữ lại và chuyển lên làm nhánh gốc (hoặc bạn có thể chỉnh lại cha/mẹ sau).</p>` : ''}
      <div class="modal-actions">
        <button class="btn btn-outline" id="delCancel">Hủy</button>
        <button class="btn btn-danger" id="delConfirm">Xóa thành viên</button>
      </div>
    `);
    document.getElementById('delCancel').addEventListener('click', closeModal);
    document.getElementById('delConfirm').addEventListener('click', () => {
      state.data.members = state.data.members.filter((m) => m.id !== member.id);
      state.data.members.forEach((m) => {
        if (m.parentId === member.id) m.parentId = null;
        if (Array.isArray(m.spouseIds)) {
          m.spouseIds = m.spouseIds.filter((sid) => sid !== member.id);
        }
      });
      if (state.focusRootId === member.id) state.focusRootId = null;
      saveData();
      closeModal();
      closeDrawer();
      refreshAll();
      toast(`Đã xóa ${member.fullName}.`);
    });
  }

  function openClanModal() {
    if (!requireAuth(() => openClanModal())) return;
    const { clan } = state.data;
    openModal('Thông tin dòng họ & Phả ký', `
      <form id="clanForm">
        <div class="form-grid">
          <div class="form-field full">
            <label class="field-label">Tên gia phả *</label>
            <input required class="input-field" id="cfName" value="${escapeHtml(clan.name || '')}" />
          </div>
          <div class="form-field full">
            <label class="field-label">Dòng phụ đề</label>
            <input class="input-field" id="cfSubtitle" value="${escapeHtml(clan.subtitle || '')}" />
          </div>
          <div class="form-field">
            <label class="field-label">Nguyên quán</label>
            <input class="input-field" id="cfOrigin" value="${escapeHtml(clan.origin || '')}" />
          </div>
          <div class="form-field">
            <label class="field-label">Chữ ấn triện (1 chữ)</label>
            <input maxlength="2" class="input-field" id="cfSeal" value="${escapeHtml(clan.sealChar || '譜')}" />
          </div>
          <div class="form-field">
            <label class="field-label">Năm khởi lập phả ký</label>
            <input type="number" class="input-field" id="cfYear" value="${escapeHtml(clan.foundedYear || '')}" />
          </div>
          <div class="form-field full">
            <label class="field-label">Gia huấn ngắn (Khẩu hiệu)</label>
            <input class="input-field" id="cfMotto" value="${escapeHtml(clan.motto || '')}" />
          </div>
          <div class="form-field full">
            <label class="field-label">Lời tựa dòng họ</label>
            <textarea class="input-field" id="cfPreface" style="min-height:110px;">${escapeHtml(clan.preface || '')}</textarea>
          </div>
          <div class="form-field full">
            <label class="field-label">Các điều Gia huấn (mỗi dòng 1 điều)</label>
            <textarea class="input-field" id="cfPrecepts" style="min-height:100px;">${escapeHtml((clan.precepts || []).join('\n'))}</textarea>
          </div>
          <div class="form-field full">
            <label class="field-label">Ghi chú biên soạn</label>
            <textarea class="input-field" id="cfNotes">${escapeHtml(clan.notes || '')}</textarea>
          </div>
        </div>
        <div class="modal-actions">
          <button type="button" class="btn btn-outline" id="cfCancel">Hủy</button>
          <button type="submit" class="btn btn-primary">Lưu thông tin</button>
        </div>
      </form>
    `);

    document.getElementById('cfCancel').addEventListener('click', closeModal);
    document.getElementById('clanForm').addEventListener('submit', (e) => {
      e.preventDefault();
      state.data.clan = {
        name: document.getElementById('cfName').value.trim() || 'Gia Phả',
        subtitle: document.getElementById('cfSubtitle').value.trim(),
        origin: document.getElementById('cfOrigin').value.trim(),
        sealChar: document.getElementById('cfSeal').value.trim() || '譜',
        foundedYear: document.getElementById('cfYear').value ? Number(document.getElementById('cfYear').value) : '',
        motto: document.getElementById('cfMotto').value.trim(),
        preface: document.getElementById('cfPreface').value.trim(),
        precepts: document.getElementById('cfPrecepts').value.split('\n').map((s) => s.trim()).filter(Boolean),
        notes: document.getElementById('cfNotes').value.trim()
      };
      saveData();
      closeModal();
      refreshAll();
      toast('Đã cập nhật thông tin dòng họ.', 'success');
    });
  }

  function openEventModal() {
    if (!requireAuth(() => openEventModal())) return;
    openModal('Thêm sự kiện dòng họ', `
      <form id="eventForm">
        <div class="form-grid">
          <div class="form-field full">
            <label class="field-label">Tên sự kiện *</label>
            <input required class="input-field" id="efTitle" placeholder="VD: Họp mặt dòng họ đầu xuân" />
          </div>
          <div class="form-field">
            <label class="field-label">Ngày Âm lịch *</label>
            <input required type="number" min="1" max="30" class="input-field" id="efDay" value="10" />
          </div>
          <div class="form-field">
            <label class="field-label">Tháng Âm lịch *</label>
            <input required type="number" min="1" max="12" class="input-field" id="efMonth" value="3" />
          </div>
          <div class="form-field full">
            <label class="field-label">Địa điểm</label>
            <input class="input-field" id="efLoc" placeholder="VD: Nhà thờ họ" />
          </div>
          <div class="form-field full">
            <label class="field-label">Ghi chú</label>
            <textarea class="input-field" id="efNotes"></textarea>
          </div>
        </div>
        <div class="modal-actions">
          <button type="button" class="btn btn-outline" id="efCancel">Hủy</button>
          <button type="submit" class="btn btn-primary">Thêm sự kiện</button>
        </div>
      </form>
    `);
    document.getElementById('efCancel').addEventListener('click', closeModal);
    document.getElementById('eventForm').addEventListener('submit', (e) => {
      e.preventDefault();
      state.data.events.push({
        id: uid('ev'),
        title: document.getElementById('efTitle').value.trim(),
        lunarDay: Number(document.getElementById('efDay').value),
        lunarMonth: Number(document.getElementById('efMonth').value),
        location: document.getElementById('efLoc').value.trim(),
        notes: document.getElementById('efNotes').value.trim()
      });
      saveData();
      closeModal();
      renderCalendar();
      toast('Đã thêm sự kiện mới.', 'success');
    });
  }

  // ==================== EXPORT / IMPORT ====================
  function exportJson() {
    const blob = new Blob([JSON.stringify(state.data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const slug = normalizeText(state.data.clan.name || 'giapha').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    a.href = url;
    a.download = `${slug || 'giapha'}-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    toast('Đã xuất file sao lưu JSON.', 'success');
  }

  function handleImportFile(file) {
    if (!requireAuth()) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result));
        if (!parsed || !parsed.clan || !Array.isArray(parsed.members)) {
          throw new Error('Invalid format');
        }
        state.data = {
          clan: parsed.clan,
          members: parsed.members,
          events: Array.isArray(parsed.events) ? parsed.events : []
        };
        state.focusRootId = null;
        state.collapsedIds.clear();
        state.hasFittedOnce = false;
        saveData();
        refreshAll();
        toast(`Đã nhập ${parsed.members.length} thành viên.`, 'success');
      } catch {
        toast('File JSON không hợp lệ.', 'error');
      }
    };
    reader.readAsText(file);
  }

  // ==================== VIEW SWITCHING & REFRESH ====================
  function switchView(viewName) {
    state.activeView = viewName;
    document.querySelectorAll('.nav-tab').forEach((tab) => {
      const active = tab.getAttribute('data-view') === viewName;
      tab.classList.toggle('active', active);
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    document.querySelectorAll('.view-section').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });
    if (viewName === 'tree') {
      renderTree();
      if (!state.hasFittedOnce) {
        state.hasFittedOnce = true;
        requestAnimationFrame(() => fitTreeToScreen());
      }
    } else if (viewName === 'directory') {
      renderDirectory();
    } else if (viewName === 'calendar') {
      renderCalendar();
    } else if (viewName === 'kinship') {
      renderKinshipSelectors();
    } else if (viewName === 'chronicle') {
      renderChronicle();
    }
  }

  function refreshAll() {
    applyI18n();
    renderHeader();
    populateFilterDropdowns();
    renderTree();
    if (state.activeView === 'directory') renderDirectory();
    if (state.activeView === 'calendar') renderCalendar();
    if (state.activeView === 'kinship') renderKinshipSelectors();
    if (state.activeView === 'chronicle') renderChronicle();
  }

  // ==================== EVENT BINDING ====================
  function bindEvents() {
    // Tabs
    document.querySelectorAll('.nav-tab').forEach((tab) => {
      tab.addEventListener('click', () => switchView(tab.getAttribute('data-view')));
    });

    // Header actions
    document.getElementById('btnClanSettings').addEventListener('click', () => {
      if (isAuthenticated()) openClanModal();
      else switchView('chronicle');
    });
    document.getElementById('btnEditClanInline').addEventListener('click', openClanModal);
    document.getElementById('btnAddMemberTop').addEventListener('click', () => openMemberModal({ mode: 'create' }));
    document.getElementById('btnAddMemberDir').addEventListener('click', () => openMemberModal({ mode: 'create' }));
    document.getElementById('btnAddEvent').addEventListener('click', openEventModal);
    document.getElementById('btnEditChronicle').addEventListener('click', openClanModal);
    document.getElementById('btnPrintChronicle').addEventListener('click', () => window.print());
    document.getElementById('btnLoginTop').addEventListener('click', () => openLoginModal());
    document.getElementById('btnLogoutTop').addEventListener('click', logout);

    document.getElementById('btnLangToggle').addEventListener('click', () => {
      state.lang = state.lang === 'vi' ? 'en' : 'vi';
      localStorage.setItem('giapha_lang', state.lang);
      refreshAll();
    });

    // Data menu popover
    const popover = document.getElementById('dataMenuPopover');
    document.getElementById('btnDataMenu').addEventListener('click', (e) => {
      e.stopPropagation();
      const rect = e.currentTarget.getBoundingClientRect();
      popover.style.top = `${rect.bottom + 8}px`;
      popover.style.right = `${Math.max(12, window.innerWidth - rect.right)}px`;
      popover.classList.toggle('hidden');
    });
    document.addEventListener('click', (e) => {
      if (!e.target.closest('#dataMenuPopover') && !e.target.closest('#btnDataMenu')) {
        popover.classList.add('hidden');
      }
    });

    document.getElementById('actExportJson').addEventListener('click', () => {
      popover.classList.add('hidden');
      exportJson();
    });
    document.getElementById('actImportJson').addEventListener('click', () => {
      popover.classList.add('hidden');
      if (!requireAuth()) return;
      document.getElementById('hiddenImportInput').click();
    });
    document.getElementById('hiddenImportInput').addEventListener('change', (e) => {
      const f = e.target.files?.[0];
      if (f) handleImportFile(f);
      e.target.value = '';
    });
    document.getElementById('actPrintTree').addEventListener('click', () => {
      popover.classList.add('hidden');
      window.print();
    });
    document.getElementById('actClanInfo').addEventListener('click', () => {
      popover.classList.add('hidden');
      openClanModal();
    });
    document.getElementById('actChangePassword').addEventListener('click', () => {
      popover.classList.add('hidden');
      openChangePasswordModal();
    });
    document.getElementById('actResetSample').addEventListener('click', () => {
      popover.classList.add('hidden');
      if (!requireAuth()) return;
      state.data = clone(window.DEFAULT_GIAPHA_DATA);
      state.focusRootId = null;
      state.collapsedIds.clear();
      state.hasFittedOnce = false;
      saveData();
      refreshAll();
      toast('Đã khôi phục gia phả mẫu Họ Nguyễn Văn.', 'success');
    });
    document.getElementById('actClearAll').addEventListener('click', () => {
      popover.classList.add('hidden');
      if (!requireAuth()) return;
      openModal('Tạo gia phả mới', `
        <p style="margin-top:0;">Bạn có muốn xóa dữ liệu mẫu hiện tại để bắt đầu tạo gia phả riêng của gia đình bạn?</p>
        <p style="font-size:12.5px;color:var(--ink-muted);">Mẹo: Bạn có thể chọn "Xuất file sao lưu (.json)" trước khi xóa.</p>
        <div class="modal-actions">
          <button class="btn btn-outline" id="clrCancel">Hủy</button>
          <button class="btn btn-danger" id="clrConfirm">Xóa & Tạo mới</button>
        </div>
      `);
      document.getElementById('clrCancel').addEventListener('click', closeModal);
      document.getElementById('clrConfirm').addEventListener('click', () => {
        state.data = {
          clan: {
            name: 'Gia Phả Dòng Họ ...',
            subtitle: 'Uống nước nhớ nguồn',
            origin: '',
            motto: 'Hiếu kính tổ tiên — Đoàn kết gia tộc',
            sealChar: '譜',
            foundedYear: new Date().getFullYear(),
            preface: '',
            precepts: [],
            notes: ''
          },
          members: [],
          events: []
        };
        state.focusRootId = null;
        state.collapsedIds.clear();
        saveData();
        closeModal();
        closeDrawer();
        refreshAll();
        openClanModal();
      });
    });

    // Tree controls
    const searchInput = document.getElementById('treeSearch');
    const searchDrop = document.getElementById('treeSearchResults');
    searchInput.addEventListener('input', () => {
      const q = normalizeText(searchInput.value.trim());
      if (!q) {
        searchDrop.classList.add('hidden');
        return;
      }
      const genMap = computeGenerations();
      const matches = state.data.members.filter((m) =>
        normalizeText(`${m.fullName} ${m.courtesyName || ''} ${m.branch || ''} ${m.occupation || ''}`).includes(q)
      ).slice(0, 8);
      if (matches.length === 0) {
        searchDrop.innerHTML = `<div style="padding:10px 12px;color:var(--ink-muted);font-size:12.5px;">Không tìm thấy</div>`;
      } else {
        searchDrop.innerHTML = matches.map((m) => `
          <div class="search-result-item" data-pick-id="${escapeHtml(m.id)}">
            <div>
              <div class="search-result-name">${escapeHtml(m.fullName)}</div>
              <div class="search-result-meta">Đời ${genMap.get(m.id) || 1} · ${escapeHtml(m.branch || '')}</div>
            </div>
            <span style="font-size:11.5px;color:var(--ink-muted);">${escapeHtml(formatYearRange(m))}</span>
          </div>
        `).join('');
        searchDrop.querySelectorAll('.search-result-item').forEach((item) => {
          item.addEventListener('click', () => {
            const id = item.getAttribute('data-pick-id');
            searchDrop.classList.add('hidden');
            searchInput.value = '';
            focusAndHighlightNode(id);
            openDrawer(id);
          });
        });
      }
      searchDrop.classList.remove('hidden');
    });
    document.addEventListener('click', (e) => {
      if (!e.target.closest('.search-group')) searchDrop.classList.add('hidden');
    });

    document.getElementById('treeBranchFilter').addEventListener('change', (e) => {
      state.treeBranchFilter = e.target.value;
      renderTree();
    });
    document.getElementById('treeGenFilter').addEventListener('change', (e) => {
      state.treeGenFilter = e.target.value;
      renderTree();
    });
    document.getElementById('toggleSpouses').addEventListener('change', (e) => {
      state.showSpouses = e.target.checked;
      renderTree();
    });
    document.getElementById('toggleCompact').addEventListener('change', (e) => {
      state.compactMode = e.target.checked;
      renderTree();
    });
    document.getElementById('btnFocusClear').addEventListener('click', () => {
      state.focusRootId = null;
      state.hasFittedOnce = false;
      renderTree();
    });
    document.getElementById('btnExpandAll').addEventListener('click', () => {
      state.collapsedIds.clear();
      renderTree();
    });
    document.getElementById('btnCollapseGen2').addEventListener('click', () => {
      const genMap = computeGenerations();
      state.collapsedIds.clear();
      state.data.members.forEach((m) => {
        if ((genMap.get(m.id) || 1) >= 2 && getChildren(m.id).length > 0) {
          state.collapsedIds.add(m.id);
        }
      });
      renderTree();
      fitTreeToScreen();
    });
    document.getElementById('btnZoomIn').addEventListener('click', () => {
      state.zoom = Math.min(2.2, state.zoom * 1.15);
      updateStageTransform();
    });
    document.getElementById('btnZoomOut').addEventListener('click', () => {
      state.zoom = Math.max(0.28, state.zoom / 1.15);
      updateStageTransform();
    });
    document.getElementById('btnFitScreen').addEventListener('click', fitTreeToScreen);

    // Directory filters & sort
    ['dirSearch', 'dirGenFilter', 'dirBranchFilter', 'dirGenderFilter', 'dirStatusFilter', 'dirRoleFilter'].forEach((id) => {
      document.getElementById(id).addEventListener(id === 'dirSearch' ? 'input' : 'change', renderDirectory);
    });
    document.querySelectorAll('.data-table th.sortable').forEach((th) => {
      th.addEventListener('click', () => {
        const key = th.getAttribute('data-sort');
        if (state.sortKey === key) state.sortDir *= -1;
        else { state.sortKey = key; state.sortDir = 1; }
        renderDirectory();
      });
    });

    // Calendar converter
    document.getElementById('converterSolarInput').addEventListener('change', updateLunarConverter);

    // Kinship controls
    document.getElementById('kinPersonA').addEventListener('change', renderKinshipResult);
    document.getElementById('kinPersonB').addEventListener('change', renderKinshipResult);
    document.getElementById('btnSwapKin').addEventListener('click', () => {
      const selA = document.getElementById('kinPersonA');
      const selB = document.getElementById('kinPersonB');
      const tmp = selA.value;
      selA.value = selB.value;
      selB.value = tmp;
      renderKinshipResult();
    });

    // Drawer & Modal close
    document.getElementById('btnCloseDrawer').addEventListener('click', closeDrawer);
    document.getElementById('drawerBackdrop').addEventListener('click', closeDrawer);
    document.getElementById('btnCloseModal').addEventListener('click', closeModal);
    document.getElementById('modalOverlay').addEventListener('click', (e) => {
      if (e.target.id === 'modalOverlay') closeModal();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeModal();
        closeDrawer();
        popover.classList.add('hidden');
      }
    });

    window.addEventListener('resize', () => {
      if (state.activeView === 'tree') updateStageTransform();
    });
  }

  // ==================== INIT ====================
  function init() {
    initTreePanZoom();
    bindEvents();
    applyAuthUI();
    refreshAll();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
