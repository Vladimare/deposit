/* ── State ── */
let allEntries = [];
let viewingEntry = null;
const SWIPE_DETECT_THRESHOLD = 12;
const SWIPE_LEFT_OPEN_THRESHOLD = -50;
const SWIPE_RIGHT_CLOSE_THRESHOLD = 30;

/* ── DOM refs ── */
const loginScreen = document.getElementById('login-screen');
const appScreen = document.getElementById('app-screen');
const loginForm = document.getElementById('login-form');
const loginError = document.getElementById('login-error');
const loginSubtitle = document.getElementById('login-subtitle');
const masterPasswordInput = document.getElementById('master-password');

const searchInput = document.getElementById('search-input');
const entriesList = document.getElementById('entries-list');
const emptyState = document.getElementById('empty-state');

const addBtn = document.getElementById('add-btn');
const importBtn = document.getElementById('import-btn');
const exportBtn = document.getElementById('export-btn');
const exportFormatSelect = document.getElementById('export-format');
const importFileInput = document.getElementById('import-file');
const changePasswordBtn = document.getElementById('change-password-btn');
const logoutBtn = document.getElementById('logout-btn');
const menuToggleBtn = document.getElementById('menu-toggle');
const appHeader = document.querySelector('.app-header');

const entryModal = document.getElementById('entry-modal');
const entryForm = document.getElementById('entry-form');
const modalTitle = document.getElementById('modal-title');
const modalClose = document.getElementById('modal-close');
const modalSaveMobile = document.getElementById('modal-save-mobile');
const entryError = document.getElementById('entry-error');
const togglePassword = document.getElementById('toggle-password');
const entryPasswordInput = document.getElementById('entry-password');
const generatePasswordBtn = document.getElementById('generate-password-btn');
const generatorLengthInput = document.getElementById('generator-length');
const generatorLowercaseInput = document.getElementById('generator-lowercase');
const generatorUppercaseInput = document.getElementById('generator-uppercase');
const generatorNumbersInput = document.getElementById('generator-numbers');
const generatorSymbolsInput = document.getElementById('generator-symbols');

const viewModal = document.getElementById('view-modal');
const viewClose = document.getElementById('view-close');
const viewTitle = document.getElementById('view-title');
const viewEditBtn = document.getElementById('view-edit-btn');
const viewEditMobileBtn = document.getElementById('view-edit-mobile-btn');
const viewTogglePassword = document.getElementById('view-toggle-password');

const changePasswordModal = document.getElementById('change-password-modal');
const changePasswordForm = document.getElementById('change-password-form');
const changePasswordClose = document.getElementById('change-password-close');
const changePasswordCancel = document.getElementById('change-password-cancel');
const changePasswordError = document.getElementById('change-password-error');
const changePasswordSuccess = document.getElementById('change-password-success');
const currentMasterPasswordInput = document.getElementById('current-master-password');
const newMasterPasswordInput = document.getElementById('new-master-password');

/* ── API helpers ── */
/** Read a cookie value by name from document.cookie. */
function getCookie(name) {
  const match = document.cookie.split(';').find((c) => c.trim().startsWith(name + '='));
  return match ? decodeURIComponent(match.trim().slice(name.length + 1)) : '';
}

async function apiFetch(path, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...options.headers };
  if (options.method && options.method !== 'GET') {
    // Double-submit cookie CSRF pattern: echo the xsrf-token cookie value back
    // as a header so the server can verify same-origin intent without relying
    // on the session cookie being present.
    headers['X-CSRF-Token'] = getCookie('xsrf-token');
  }
  const res = await fetch(path, { ...options, headers });
  if (res.status === 401) {
    showLoginScreen();
    return null;
  }
  return res;
}

/* ── Init ── */
async function init() {
  // Fetch status — this also sets the xsrf-token cookie used for CSRF protection
  const res = await fetch('/api/auth/status');
  if (!res.ok) {
    showLoginScreen();
    loginSubtitle.textContent = 'Vault unavailable';
    loginError.textContent = 'Could not read vault status. Check the server and reload this page.';
    loginError.classList.remove('hidden');
    loginForm.querySelector('button[type="submit"]').disabled = true;
    return;
  }
  const { authenticated, initialized } = await res.json();

  if (!initialized) {
    loginSubtitle.textContent = 'Choose a master password to protect your vault';
  }

  if (authenticated) {
    showAppScreen();
    await loadEntries();
  } else {
    showLoginScreen();
  }
}

/* ── Screen helpers ── */
function showLoginScreen() {
  // A 401 after password rotation is also a lock. Discard the cached vault
  // and any secret held in a modal, rather than merely hiding the screen.
  allEntries = [];
  closeEntryModal();
  closeViewModal();
  closeChangePasswordModal();
  for (const id of ['view-title', 'view-url', 'view-login', 'view-password',
    'view-password-actual', 'view-notes']) {
    document.getElementById(id).textContent = '';
  }
  renderEntries([]);
  loginScreen.classList.remove('hidden');
  appScreen.classList.add('hidden');
  closeMobileMenu();
}

function showAppScreen() {
  loginScreen.classList.add('hidden');
  appScreen.classList.remove('hidden');
  closeMobileMenu();
}

/* ── Login ── */
loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  loginError.classList.add('hidden');
  const password = masterPasswordInput.value;

  // Use fetch() directly (not apiFetch) so that a 401 "wrong password"
  // response is shown as an error instead of being silently intercepted.
  let res;
  try {
    res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': getCookie('xsrf-token'),
      },
      body: JSON.stringify({ password }),
    });
  } catch {
    loginError.textContent = 'Network error — please try again.';
    loginError.classList.remove('hidden');
    return;
  }

  if (res.ok) {
    // The session was updated in-place (no session.regenerate) so the browser's
    // existing connect.sid cookie already points to the authenticated session.
    // Call showAppScreen()+loadEntries() directly — no page navigation — so
    // there is no Chrome cookie-commit race where a reload could land on a
    // new, unauthenticated session before the authenticated one is visible.
    masterPasswordInput.value = '';
    showAppScreen();
    await loadEntries();
  } else {
    let errorMsg = 'Invalid password';
    try {
      const body = await res.json();
      errorMsg = body.error || errorMsg;
    } catch { /* ignore parse errors */ }
    loginError.textContent = errorMsg;
    loginError.classList.remove('hidden');
    masterPasswordInput.focus();
  }
});

/* ── Logout ── */
logoutBtn.addEventListener('click', async () => {
  await apiFetch('/api/auth/logout', { method: 'POST' });
  allEntries = [];
  closeChangePasswordModal();
  showLoginScreen();
  masterPasswordInput.focus();
});

/* ── Load & render entries ── */
async function loadEntries() {
  const res = await apiFetch('/api/entries');
  if (!res) return;
  if (!res.ok) {
    showLoginScreen();
    loginError.textContent = 'Could not read the vault. Check the server and unlock again.';
    loginError.classList.remove('hidden');
    return;
  }
  allEntries = await res.json();
  renderEntries(allEntries);
}

function renderEntries(entries) {
  // Remove existing cards
  entriesList.querySelectorAll('.entry-card').forEach((el) => el.remove());

  if (entries.length === 0) {
    emptyState.classList.remove('hidden');
    return;
  }
  emptyState.classList.add('hidden');

  entries.forEach((entry) => {
    const card = document.createElement('div');
    card.className = 'entry-card';
    card.dataset.id = entry.id;

    const initial = (entry.name || '?')[0].toUpperCase();

    const iconEl = document.createElement('div');
    iconEl.className = 'entry-icon';
    iconEl.textContent = initial;

    const infoEl = document.createElement('div');
    infoEl.className = 'entry-info';

    const nameEl = document.createElement('div');
    nameEl.className = 'entry-name';
    nameEl.textContent = entry.name || '';
    if (entry.duplicateAlert) {
      const duplicateEl = document.createElement('span');
      duplicateEl.className = 'duplicate-alert';
      duplicateEl.textContent = entry.duplicateAlert;
      duplicateEl.title = entry.duplicateHint || 'Duplicate detected';
      nameEl.appendChild(duplicateEl);
    }

    const metaEl = document.createElement('div');
    metaEl.className = 'entry-meta';
    metaEl.textContent = entry.login || entry.url || '';

    infoEl.appendChild(nameEl);
    infoEl.appendChild(metaEl);

    const actionsEl = document.createElement('div');
    actionsEl.className = 'entry-actions';

    const editBtn = document.createElement('button');
    editBtn.className = 'btn-icon edit-btn';
    editBtn.title = 'Edit';
    editBtn.dataset.id = entry.id;
    editBtn.textContent = '✏️';

    const deleteBtn = document.createElement('button');
    deleteBtn.className = 'btn-icon delete-btn';
    deleteBtn.title = 'Delete';
    deleteBtn.dataset.id = entry.id;
    deleteBtn.textContent = '🗑';

    actionsEl.appendChild(editBtn);
    actionsEl.appendChild(deleteBtn);

    const cardMain = document.createElement('div');
    cardMain.className = 'entry-card-main';
    cardMain.appendChild(iconEl);
    cardMain.appendChild(infoEl);
    cardMain.appendChild(actionsEl);

    const swipeDeleteBtn = document.createElement('button');
    swipeDeleteBtn.className = 'entry-swipe-delete';
    swipeDeleteBtn.type = 'button';
    swipeDeleteBtn.dataset.id = entry.id;
    swipeDeleteBtn.textContent = 'Delete';

    card.appendChild(cardMain);
    card.appendChild(swipeDeleteBtn);

    card.addEventListener('click', (e) => {
      if (e.target.closest('.entry-swipe-delete')) { confirmDelete(entry.id); return; }
      if (e.target.closest('.edit-btn')) { openEditModal(entry); return; }
      if (e.target.closest('.delete-btn')) { confirmDelete(entry.id); return; }
      if (card.classList.contains('swiped')) {
        card.classList.remove('swiped');
        return;
      }
      openViewModal(entry);
    });

    let touchStartX = 0;
    let touchStartY = 0;
    let touchEndX = 0;
    let hasHorizontalSwipe = false;

    card.addEventListener('touchstart', (e) => {
      const touch = e.changedTouches[0];
      touchStartX = touch.clientX;
      touchStartY = touch.clientY;
      touchEndX = touchStartX;
      hasHorizontalSwipe = false;
    }, { passive: true });

    card.addEventListener('touchmove', (e) => {
      const touch = e.changedTouches[0];
      touchEndX = touch.clientX;
      const deltaX = touchEndX - touchStartX;
      const deltaY = touch.clientY - touchStartY;
      if (Math.abs(deltaX) > SWIPE_DETECT_THRESHOLD && Math.abs(deltaX) > Math.abs(deltaY)) {
        hasHorizontalSwipe = true;
        if (e.cancelable) e.preventDefault();
      }
    }, { passive: false });

    card.addEventListener('touchend', (e) => {
      if (!hasHorizontalSwipe) return;
      const deltaX = touchEndX - touchStartX;
      if (e.cancelable) e.preventDefault();
      if (deltaX < SWIPE_LEFT_OPEN_THRESHOLD) {
        entriesList.querySelectorAll('.entry-card.swiped').forEach((el) => {
          if (el !== card) el.classList.remove('swiped');
        });
        card.classList.add('swiped');
      } else if (deltaX > SWIPE_RIGHT_CLOSE_THRESHOLD) {
        card.classList.remove('swiped');
      }
    }, { passive: false });

    entriesList.appendChild(card);
  });
}

/* ── Search ── */
searchInput.addEventListener('input', () => {
  const q = searchInput.value.toLowerCase();
  if (!q) { renderEntries(allEntries); return; }
  const filtered = allEntries.filter((e) =>
    [e.name, e.url, e.login, e.notes].some((v) => v && v.toLowerCase().includes(q))
  );
  renderEntries(filtered);
});

/* ── Add/Edit modal ── */
addBtn.addEventListener('click', () => openAddModal());
changePasswordBtn.addEventListener('click', () => openChangePasswordModal());
modalClose.addEventListener('click', closeEntryModal);
entryModal.addEventListener('click', (e) => { if (e.target === entryModal) closeEntryModal(); });
changePasswordClose.addEventListener('click', closeChangePasswordModal);
changePasswordCancel.addEventListener('click', closeChangePasswordModal);
changePasswordModal.addEventListener('click', (e) => {
  if (e.target === changePasswordModal) closeChangePasswordModal();
});

function closeMobileMenu() {
  appHeader.classList.remove('mobile-menu-open');
  menuToggleBtn.setAttribute('aria-expanded', 'false');
}

function toggleMobileMenu() {
  const opening = !appHeader.classList.contains('mobile-menu-open');
  appHeader.classList.toggle('mobile-menu-open', opening);
  menuToggleBtn.setAttribute('aria-expanded', opening ? 'true' : 'false');
}

menuToggleBtn.addEventListener('click', (e) => {
  e.stopPropagation();
  toggleMobileMenu();
});

document.addEventListener('click', (e) => {
  if (window.matchMedia('(max-width: 768px)').matches && !e.target.closest('.app-header')) {
    closeMobileMenu();
  }
});

window.addEventListener('resize', () => {
  if (!window.matchMedia('(max-width: 768px)').matches) {
    closeMobileMenu();
  }
});

[addBtn, importBtn, exportBtn, changePasswordBtn, logoutBtn].forEach((el) => {
  el.addEventListener('click', () => {
    if (window.matchMedia('(max-width: 768px)').matches) closeMobileMenu();
  });
});

togglePassword.addEventListener('click', () => {
  entryPasswordInput.type = entryPasswordInput.type === 'password' ? 'text' : 'password';
});

generatePasswordBtn.addEventListener('click', async () => {
  const res = await apiFetch('/api/entries/generate-password', {
    method: 'POST',
    body: JSON.stringify({
      length: Number(generatorLengthInput.value) || 20,
      lowercase: generatorLowercaseInput.checked,
      uppercase: generatorUppercaseInput.checked,
      numbers: generatorNumbersInput.checked,
      symbols: generatorSymbolsInput.checked,
    }),
  });
  if (!res) return;
  if (res.ok) {
    const body = await res.json();
    entryPasswordInput.value = body.password || '';
  } else {
    entryError.textContent = 'Could not generate password';
    entryError.classList.remove('hidden');
  }
});

function openAddModal() {
  modalTitle.textContent = 'Add Entry';
  setEntryModalEditMode(false);
  entryForm.reset();
  document.getElementById('entry-id').value = '';
  entryError.classList.add('hidden');
  entryModal.classList.remove('hidden');
  document.getElementById('entry-name').focus();
}

function openEditModal(entry) {
  modalTitle.textContent = 'Edit Entry';
  setEntryModalEditMode(true);
  document.getElementById('entry-id').value = entry.id;
  document.getElementById('entry-name').value = entry.name || '';
  document.getElementById('entry-url').value = entry.url || '';
  document.getElementById('entry-login').value = entry.login || '';
  document.getElementById('entry-password').value = entry.password || '';
  document.getElementById('entry-notes').value = entry.notes || '';
  entryError.classList.add('hidden');
  closeViewModal();
  entryModal.classList.remove('hidden');
  document.getElementById('entry-name').focus();
}

function closeEntryModal() {
  setEntryModalEditMode(false);
  entryModal.classList.add('hidden');
  entryForm.reset();
}

function setEntryModalEditMode(isEditMode) {
  entryModal.classList.toggle('edit-mode', isEditMode);
  modalSaveMobile.classList.toggle('hidden', !isEditMode);
}

function openChangePasswordModal() {
  changePasswordForm.reset();
  changePasswordError.classList.add('hidden');
  changePasswordSuccess.classList.add('hidden');
  changePasswordModal.classList.remove('hidden');
  currentMasterPasswordInput.focus();
}

function closeChangePasswordModal() {
  changePasswordModal.classList.add('hidden');
  changePasswordForm.reset();
  changePasswordError.classList.add('hidden');
  changePasswordSuccess.classList.add('hidden');
}

changePasswordForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  changePasswordError.classList.add('hidden');
  changePasswordSuccess.classList.add('hidden');

  const currentPassword = currentMasterPasswordInput.value;
  const newPassword = newMasterPasswordInput.value;

  if (newPassword.length < 8) {
    changePasswordError.textContent = 'New password must be at least 8 characters long';
    changePasswordError.classList.remove('hidden');
    return;
  }

  if (currentPassword === newPassword) {
    changePasswordError.textContent = 'New password must be different from the current password';
    changePasswordError.classList.remove('hidden');
    return;
  }

  const res = await apiFetch('/api/auth/change-password', {
    method: 'POST',
    body: JSON.stringify({ currentPassword, newPassword }),
  });
  if (!res) return;

  if (res.ok) {
    changePasswordForm.reset();
    changePasswordSuccess.textContent = 'Master password updated.';
    changePasswordSuccess.classList.remove('hidden');
    changePasswordClose.focus();
    return;
  }

  let errorMsg = 'Failed to change master password';
  try {
    const body = await res.json();
    if (body && body.error) errorMsg = body.error;
  } catch { /* ignore parse errors */ }
  changePasswordError.textContent = errorMsg;
  changePasswordError.classList.remove('hidden');
});

entryForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  entryError.classList.add('hidden');

  const id = document.getElementById('entry-id').value;
  const payload = {
    name: document.getElementById('entry-name').value.trim(),
    url: document.getElementById('entry-url').value.trim(),
    login: document.getElementById('entry-login').value.trim(),
    password: document.getElementById('entry-password').value,
    notes: document.getElementById('entry-notes').value.trim(),
  };

  let res;
  if (id) {
    res = await apiFetch(`/api/entries/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
  } else {
    res = await apiFetch('/api/entries', { method: 'POST', body: JSON.stringify(payload) });
  }

  if (!res) return;

  if (res.ok) {
    closeEntryModal();
    await loadEntries();
  } else {
    const { error } = await res.json();
    entryError.textContent = error || 'Failed to save entry';
    entryError.classList.remove('hidden');
  }
});

/* ── View modal ── */
viewClose.addEventListener('click', closeViewModal);
viewModal.addEventListener('click', (e) => { if (e.target === viewModal) closeViewModal(); });

function openViewModal(entry) {
  viewingEntry = entry;
  viewTitle.textContent = entry.name;

  const urlEl = document.getElementById('view-url');
  if (entry.url && isSafeUrl(entry.url)) {
    const a = document.createElement('a');
    a.href = entry.url;
    a.textContent = entry.url;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    urlEl.innerHTML = '';
    urlEl.appendChild(a);
  } else if (entry.url) {
    urlEl.textContent = entry.url;
  } else {
    urlEl.textContent = '—';
  }

  document.getElementById('view-login').textContent = entry.login || '—';
  document.getElementById('view-password').textContent = '••••••••';
  document.getElementById('view-password').classList.add('hidden-password');
  document.getElementById('view-password-actual').textContent = entry.password;
  document.getElementById('view-notes').textContent = entry.notes || '—';

  viewModal.classList.remove('hidden');
}

function closeViewModal() {
  viewModal.classList.add('hidden');
  viewingEntry = null;
}

viewTogglePassword.addEventListener('click', () => {
  const el = document.getElementById('view-password');
  const actual = document.getElementById('view-password-actual').textContent;
  if (el.classList.contains('hidden-password')) {
    el.classList.remove('hidden-password');
    el.textContent = actual;
  } else {
    el.classList.add('hidden-password');
    el.textContent = '••••••••';
  }
});

viewEditBtn.addEventListener('click', () => {
  if (viewingEntry) openEditModal(viewingEntry);
});

viewEditMobileBtn.addEventListener('click', () => {
  if (viewingEntry) openEditModal(viewingEntry);
});

/* ── Copy buttons ── */
document.addEventListener('click', async (e) => {
  const btn = e.target.closest('.btn-copy');
  if (!btn) return;
  const targetId = btn.dataset.target;
  const el = document.getElementById(targetId);
  const text = el ? el.textContent : '';
  if (!text || text === '—') return;
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied!';
    btn.classList.add('copied');
    setTimeout(() => { btn.textContent = 'Copy'; btn.classList.remove('copied'); }, 1500);
  } catch {
    btn.textContent = 'Error';
  }
});

/* ── Delete ── */
async function confirmDelete(id) {
  if (!confirm('Delete this entry? This cannot be undone.')) return;
  const res = await apiFetch(`/api/entries/${id}`, { method: 'DELETE' });
  if (res && res.ok) {
    closeViewModal();
    await loadEntries();
  }
}

/* ── Import / export ── */
importBtn.addEventListener('click', () => importFileInput.click());

importFileInput.addEventListener('change', async () => {
  const file = importFileInput.files && importFileInput.files[0];
  if (!file) return;
  const data = await file.text();
  const res = await apiFetch('/api/entries/import', {
    method: 'POST',
    body: JSON.stringify({ data }),
  });
  importFileInput.value = '';
  if (!res) return;
  if (!res.ok) {
    let errorMsg = 'Import failed. Please check CSV format.';
    try {
      const body = await res.json();
      if (body && body.error) errorMsg = body.error;
    } catch { /* ignore parse errors */ }
    alert(errorMsg);
    return;
  }
  const body = await res.json();
  alert(`Imported ${body.imported} entries.`);
  await loadEntries();
});

exportBtn.addEventListener('click', async () => {
  const format = (exportFormatSelect.value || 'generic').toLowerCase();
  const res = await fetch(`/api/entries/export?format=${encodeURIComponent(format)}`);
  if (res.status === 401) {
    showLoginScreen();
    return;
  }
  if (!res.ok) {
    alert('Export failed');
    return;
  }
  const blob = await res.blob();
  const href = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = href;
  a.download = `deposit-${format}.csv`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(href);
});

/* ── Keyboard shortcuts ── */
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    if (!changePasswordModal.classList.contains('hidden')) { closeChangePasswordModal(); return; }
    if (!entryModal.classList.contains('hidden')) { closeEntryModal(); return; }
    if (!viewModal.classList.contains('hidden')) { closeViewModal(); return; }
  }
  if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
    e.preventDefault();
    if (!appScreen.classList.contains('hidden')) searchInput.focus();
  }
});

/* ── Helpers ── */
function escapeHtml(str) {
  if (!str) return '';
  const div = document.createElement('div');
  div.appendChild(document.createTextNode(str));
  return div.innerHTML;
}

/** Only allow http/https URLs to prevent javascript: XSS */
function isSafeUrl(url) {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

/* ── Start ── */
init();
