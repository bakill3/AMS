// AMS chat client. End-to-end encrypted: every key, decryption and signature lives in this
// module graph (public/assets/chat/*.js); this entry unlocks the identity, wires the page and boots.
import { mountAllNoise } from './noise.js';
import * as C from './crypto.js';
import * as Vault from './vault.js';
import * as Passkeys from './passkeys.js';
import * as Mls from './mls.js';
import * as Cover from './cover.js';
import * as Calls from './calls.js';
import * as Scheduled from './scheduled.js';
import * as Transfers from './transfers.js';
import * as Folders from './folders.js';
import * as Reauth from './reauth.js';
import { api, setCsrf, startSignOut } from './api.js';
import { avatar, debounce, toast } from './dom.js';
import { attachFile, autosize, clearComposerContext, coverCandidates, coverTransmit, markRead, send, sendTyping, toggleRecording, updateComposer } from './chat/composer.js';
import { loadCommunities, loadConversations, openCommunities, renderList } from './chat/conversations.js';
import { closeDrawer, openEntropyDrawer, openKeyDrawer, refreshEntropy } from './chat/drawers.js';
import { drainWelcomes } from './chat/envelopes.js';
import { runAudit } from './chat/membership.js';
import { openDocComposer, openPollComposer, openScheduler, openTimerPicker, sendScheduled, sweepExpired } from './chat/payloads.js';
import { hideResults, openNewGroup, runSearch } from './chat/people.js';
import { applySync, connect, refreshPresence } from './chat/realtime.js';
import { openSettings } from './chat/settings.js';
import { closeModal, current, els, me, state, thread } from './chat/state.js';
import { closeThread, loadHistory, openConversation, renderMessages, setCipher } from './chat/thread.js';

async function unlockFlow() {
  els.unlock.hidden = false;
  mountAllNoise(els.unlock);
  els.unlockPasskey.hidden = !Passkeys.supported();
  const fail = (msg) => { els.unlockError.querySelector('span').textContent = msg; els.unlockError.hidden = false; };

  return new Promise((resolve) => {
    els.unlockForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      els.unlockError.hidden = true;
      const button = els.unlockForm.querySelector('button[type="submit"]');
      button.disabled = true;
      button.textContent = 'Deriving keys…';
      await new Promise((r) => setTimeout(r, 30));
      try {
        const { vault } = await api('/api/me');
        let authKey = null;
        const identity = Vault.unlockWithPassword(me, vault, els.unlockForm.elements.password.value, (auth) => { authKey = auth; });
        // The password is right: prove it to the server as well, so this tab can register
        // its device without asking for it again. Unlocking does not depend on it.
        await Reauth.withAuthKey(authKey).catch(() => {});
        resolve(identity);
      } catch {
        fail('That password does not unlock your keys.');
      }
      button.disabled = false;
      button.textContent = 'Unlock';
    });
    els.unlockPasskey.addEventListener('click', async () => {
      try {
        const { options } = await api('/passkeys/login/options', { method: 'POST', body: {} });
        const { payload, prf } = await Passkeys.get(options);
        const result = await api('/passkeys/login', { method: 'POST', body: payload });
        setCsrf(result.csrf);
        if (result.user.id !== me.id) return fail('That passkey belongs to another account.');
        if (!prf || !result.wrapped_identity) return fail('This passkey can sign in but not unlock keys. Use your password.');
        const identity = C.openIdentity(C.unb64(result.wrapped_identity), C.prfWrapKey(prf), C.passkeyContext(me.username));
        Vault.save(me, identity);
        resolve(Vault.load(me.id));
      } catch (err) {
        if (err.name !== 'NotAllowedError') fail(err.message);
      }
    });
  });
}

// Escape closes the topmost layer: the modal, then the drawer, then a pending reply or edit.
function closeTopLayer() {
  if (!els.modal.hidden) closeModal();
  else if (els.drawer.classList.contains('open')) closeDrawer();
  else if (state.replyTo || state.editing) clearComposerContext();
}

function wire() {
  els.meAvatar.replaceChildren(avatar(me.username, me.display_name, 'sm'));
  els.composer.addEventListener('submit', (e) => { e.preventDefault(); send(); });
  // Send later: right-click Send (a long press, where the browser maps it to a context
  // menu), or Ctrl/Cmd+Shift+Enter in the composer.
  els.send.addEventListener('contextmenu', (e) => { e.preventDefault(); if (!els.send.disabled) openScheduler(); });
  els.input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.shiftKey && (e.ctrlKey || e.metaKey)) { e.preventDefault(); e.stopImmediatePropagation(); openScheduler(); } });
  els.send.title = 'Send. Right-click, or Ctrl+Shift+Enter, to send later.';
  els.input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); send(); }
  });
  els.input.addEventListener('input', () => { autosize(); updateComposer(); sendTyping(); });
  els.attachBtn.addEventListener('click', () => els.fileInput.click());
  els.micBtn.addEventListener('click', toggleRecording);
  els.pollBtn.addEventListener('click', openPollComposer);
  els.docBtn.addEventListener('click', openDocComposer);
  els.callVoice.addEventListener('click', () => current() && Calls.start(current().id, false));
  els.callVideo.addEventListener('click', () => current() && Calls.start(current().id, true));
  els.timerBtn.addEventListener('click', () => { const c = current(); if (c) openTimerPicker(c); });
  setInterval(sweepExpired, 15000);
  els.fileInput.addEventListener('change', () => attachFile(els.fileInput.files[0]));
  els.thread.addEventListener('dragover', (e) => { e.preventDefault(); els.thread.classList.add('dropping'); });
  els.thread.addEventListener('dragleave', () => els.thread.classList.remove('dropping'));
  els.thread.addEventListener('drop', (e) => { e.preventDefault(); els.thread.classList.remove('dropping'); attachFile(e.dataTransfer.files[0]); });
  els.input.addEventListener('paste', (e) => {
    const file = [...(e.clipboardData?.files ?? [])][0];
    if (file) { e.preventDefault(); attachFile(file); }
  });

  els.messages.addEventListener('scroll', async () => {
    const id = state.activeId;
    if (id === null) return;
    const t = thread(id);
    if (els.messages.scrollTop < 80 && t.hasMore && !t.loading && t.messages.length) {
      await loadHistory(id, t.messages[0].id);
      if (state.activeId === id) renderMessages({ scroll: 'preserve' });
    }
  });

  els.search.addEventListener('input', debounce(runSearch, 150));
  els.search.addEventListener('focus', runSearch);
  els.search.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); els.results.querySelector('.row')?.click(); }
    else if (e.key === 'Escape') { els.search.value = ''; hideResults(); els.search.blur(); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); els.results.querySelector('.row')?.focus(); }
  });
  els.results.addEventListener('keydown', (e) => {
    const rows = [...els.results.querySelectorAll('.row')];
    const i = rows.indexOf(document.activeElement);
    if (e.key === 'ArrowDown' && i < rows.length - 1) { e.preventDefault(); rows[i + 1].focus(); }
    if (e.key === 'ArrowUp') { e.preventDefault(); (i > 0 ? rows[i - 1] : els.search).focus(); }
    if (e.key === 'Escape') hideResults();
  });
  document.addEventListener('pointerdown', (e) => { if (!e.target.closest('.search, .search-results')) hideResults(); });

  els.cipherToggle.addEventListener('click', () => setCipher(!state.cipher));
  els.keyChip.addEventListener('click', openKeyDrawer);
  els.pill.addEventListener('click', openEntropyDrawer);
  els.meButton.addEventListener('click', openSettings);
  els.trustBar.addEventListener('click', openSettings);
  els.newGroup.addEventListener('click', openNewGroup);
  els.communitiesBtn.addEventListener('click', openCommunities);
  els.drawerClose.addEventListener('click', closeDrawer);
  els.scrim.addEventListener('click', closeDrawer);
  els.modalClose.addEventListener('click', closeModal);
  els.modal.addEventListener('click', (e) => { if (e.target === els.modal) closeModal(); });
  els.back.addEventListener('click', closeThread);
  els.logout.addEventListener('submit', () => { startSignOut(); Vault.clear(); });

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); els.search.focus(); }
    else if (e.altKey && e.key.toLowerCase() === 'c' && state.activeId !== null) { e.preventDefault(); setCipher(!state.cipher); }
    else if (e.key === 'Escape') closeTopLayer();
  });
  document.addEventListener('visibilitychange', () => { if (!document.hidden && state.activeId !== null) markRead(state.activeId); });
}

(async () => {
  await C.ready();
  mountAllNoise(els.empty);
  state.identity = Vault.load(me.id) ?? await unlockFlow();
  els.unlock.hidden = true;

  if (C.b64(state.identity.boxPublic) !== me.box_public || C.b64(state.identity.signPublic) !== me.sign_public) {
    toast('Warning: the server reports different public keys than the ones you unlocked.');
  }

  Reauth.install();
  wire();
  try { if (localStorage.getItem('ams.cipher') === '1') setCipher(true, false); } catch { /* storage unavailable: the cipher view starts off */ }
  Cover.start({ candidates: coverCandidates, transmit: coverTransmit });
  state.mls = await Mls.init(me, state.identity).catch((e) => { console.warn('MLS init failed', e); return false; });
  Scheduled.init(me, state.identity, sendScheduled);
  Transfers.init(me, state.identity);
  try { state.folder = localStorage.getItem(`ams.folder.${me.id}`) || 'all'; } catch { /* storage unavailable */ }
  Folders.init(state.identity, renderList).catch((e) => console.warn('folders unavailable', e));
  if (state.mls) await drainWelcomes().catch(() => []);
  if (state.mls) await applySync().catch(() => {}); // the next device.sync event or load tries again
  await Promise.all([loadConversations().catch((e) => toast(e.message)), loadCommunities().catch(() => {}), refreshEntropy(), refreshPresence()]);
  connect();
  runAudit().then(refreshEntropy);
  const match = location.hash.match(/^#c(\d+)$/);
  if (match && state.conversations.has(Number(match[1]))) openConversation(Number(match[1]));

  setInterval(refreshPresence, 20000);
  setInterval(refreshEntropy, 30000);
  setInterval(() => { if (state.activeId === null) renderList(); }, 60000);
})();
