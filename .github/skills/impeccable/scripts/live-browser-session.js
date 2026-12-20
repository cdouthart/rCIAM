/**
 * Browser-side durable session helpers for Impeccable live mode.
 *
 * Kept separate from live-browser.js so recovery state can be tested without
 * booting the full overlay UI. Served before live-browser.js and attached to
 * window.__IMPECCABLE_LIVE_SESSION__.
 */
(function (root) {
  'use strict';

  // crypto.randomUUID() exists only in secure contexts (HTTPS, localhost), so a
  // dev site on a LAN IP, a Tailscale address, or a custom hostname over plain
  // HTTP has no randomUUID at all (issue #1055). getRandomValues() is available
  // in every context; Math.random() covers runtimes with no crypto. Live ids
  // only have to be unique per session, not unguessable.
  function randomUUID(cryptoImpl) {
    const c = cryptoImpl === undefined ? root.crypto : cryptoImpl;
    try {
      if (c && typeof c.randomUUID === 'function') return c.randomUUID();
    } catch { /* fall through to getRandomValues */ }
    const bytes = new Uint8Array(16);
    let filled = false;
    try {
      if (c && typeof c.getRandomValues === 'function') {
        c.getRandomValues(bytes);
        filled = true;
      }
    } catch { /* fall through to Math.random */ }
    if (!filled) {
      for (let i = 0; i < 16; i++) bytes[i] = Math.floor(Math.random() * 256);
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    return hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' + hex.slice(12, 16)
      + '-' + hex.slice(16, 20) + '-' + hex.slice(20);
  }

  function randomId8(cryptoImpl) {
    return randomUUID(cryptoImpl).replace(/-/g, '').slice(0, 8);
  }

  function createLiveBrowserSessionState({ prefix, storage, idFactory, onStale }) {
    if (!prefix) throw new Error('prefix required');
    let store = storage;
    if (!store) {
      try { store = root.localStorage; } catch { store = null; /* storage denied */ }
    }
    const makeId = idFactory || function () { return randomId8(); };
    const sessionKey = prefix + '-session';
    const handledKey = sessionKey + '-handled';
    const scrollKey = sessionKey + '-scroll';
    let checkpointRevision = 0;
    let cachedSession = null;
    let version = 0;
    let database = null;
    let stale = false;
    let pending = Promise.resolve();
    const owner = makeId();

    function safeRead(key) {
      try { return store.getItem(key); } catch { return null; }
    }

    function safeWrite(key, value) {
      try { store.setItem(key, value); } catch { /* quota exceeded or private mode */ }
    }

    function safeRemove(key) {
      try { store.removeItem(key); } catch { /* unavailable storage */ }
    }

    function legacySession() {
      try {
        const raw = safeRead(sessionKey);
        return raw ? JSON.parse(raw) : null;
      } catch { return null; }
    }

    function openDatabase() {
      return new Promise((resolve) => {
        let request;
        try { request = root.indexedDB.open('impeccable-live-sessions', 1); }
        catch { resolve(null); return; }
        let settled = false;
        const timer = setTimeout(() => {
          if (!settled) { settled = true; resolve(null); }
        }, 2000);
        request.onupgradeneeded = () => request.result.createObjectStore('sessions');
        request.onsuccess = () => {
          if (settled) { request.result.close(); return; }
          settled = true;
          clearTimeout(timer);
          resolve(request.result);
        };
        request.onerror = request.onblocked = () => {
          if (!settled) { settled = true; clearTimeout(timer); resolve(null); }
        };
      });
    }

    async function initialize() {
      database = await openDatabase();
      if (!database) {
        cachedSession = legacySession();
        if (Number.isInteger(cachedSession?.checkpointRevision)) {
          checkpointRevision = cachedSession.checkpointRevision;
        }
        console.warn('[impeccable] IndexedDB unavailable; live session recovery is disabled.');
        return;
      }
      database.onversionchange = () => { database.close(); database = null; };
      const legacy = legacySession();
      try {
        const record = await new Promise((resolve, reject) => {
          const tx = database.transaction('sessions', 'readwrite');
          const objectStore = tx.objectStore('sessions');
          const request = objectStore.get(sessionKey);
          let current;
          request.onsuccess = () => {
            current = request.result;
            if (!current) {
              current = {
                version: 0,
                session: legacy?.id ? legacy : null,
                revision: Number.isInteger(legacy?.checkpointRevision) ? legacy.checkpointRevision : 0,
              };
              objectStore.put(current, sessionKey);
            }
          };
          tx.oncomplete = () => resolve(current);
          tx.onabort = tx.onerror = () => reject(tx.error);
        });
        version = record.version;
        checkpointRevision = record.revision;
        cachedSession = record.session;
        safeRemove(sessionKey);
      } catch {
        database?.close();
        database = null;
        cachedSession = legacy;
        if (Number.isInteger(legacy?.checkpointRevision)) {
          checkpointRevision = legacy.checkpointRevision;
        }
        console.warn('[impeccable] IndexedDB unavailable; live session recovery is disabled.');
      }
    }

    const ready = initialize();

    function mutate(update, revisionOnly = false) {
      const operation = pending.then(async () => {
        await ready;
        if (!database || (stale && !revisionOnly)) return null;
        try {
          return await new Promise((resolve, reject) => {
            const tx = database.transaction('sessions', 'readwrite');
            const objectStore = tx.objectStore('sessions');
            const request = objectStore.get(sessionKey);
            let result = null;
            request.onsuccess = () => {
              const record = request.result;
              if (!record || (!revisionOnly && record.version !== version)) {
                stale = true;
                cachedSession = record?.session || null;
                console.warn('[impeccable] Ignoring a stale live session checkpoint; reload this tab to resume persistence.');
                if (typeof onStale === 'function') {
                  try { onStale(); } catch { /* notification must not abort the transaction */ }
                }
                return;
              }
              result = update(record);
              if (!revisionOnly) record.version += 1;
              objectStore.put(record, sessionKey);
            };
            tx.oncomplete = () => {
              if (!revisionOnly && !stale) version += 1;
              resolve(result);
            };
            tx.onabort = tx.onerror = () => reject(tx.error);
          });
        } catch {
          console.warn('[impeccable] Could not persist live session checkpoint.');
          return null;
        }
      });
      pending = operation.then(() => undefined);
      return operation;
    }

    function loadSession() {
      return cachedSession;
    }

    function saveSession(session) {
      if (!session || !session.id || stale) return Promise.resolve(null);
      const snapshot = JSON.parse(JSON.stringify(session));
      cachedSession = { ...snapshot, checkpointRevision };
      return mutate((record) => {
        record.session = { ...snapshot, checkpointRevision: record.revision };
        return true;
      });
    }

    function clearSession() {
      if (!cachedSession || stale) return Promise.resolve(null);
      cachedSession = null;
      return mutate((record) => {
        record.session = null;
        return true;
      });
    }

    function allocateCheckpointRevision(revisionOnly) {
      return mutate((record) => {
        record.revision = Math.max(record.revision, checkpointRevision) + 1;
        checkpointRevision = record.revision;
        if (record.session) record.session.checkpointRevision = record.revision;
        if (cachedSession) cachedSession.checkpointRevision = record.revision;
        return record.revision;
      }, revisionOnly).then((revision) => {
        if (revision == null && !database && (!stale || revisionOnly)) return ++checkpointRevision;
        return revision;
      });
    }

    function nextCheckpointRevision() {
      return allocateCheckpointRevision(false);
    }

    function nextSteerCheckpointRevision() {
      return allocateCheckpointRevision(true);
    }

    function seedCheckpointRevision(value) {
      if (Number.isInteger(value)) checkpointRevision = Math.max(checkpointRevision, value);
      return checkpointRevision;
    }

    function currentCheckpointRevision() {
      return checkpointRevision;
    }

    function readHandledIds() {
      const raw = safeRead(handledKey);
      if (!raw) return [];
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          return parsed.filter(id => typeof id === 'string' && id);
        }
        if (typeof parsed === 'string' && parsed) return [parsed];
      } catch { /* legacy values were stored as a plain session id */ }
      return [raw];
    }

    function markHandled(id) {
      if (!id) return;
      const ids = readHandledIds().filter(existing => existing !== id);
      ids.push(id);
      safeWrite(handledKey, JSON.stringify(ids.slice(-8)));
    }

    function isHandled(id) {
      return !!id && readHandledIds().includes(id);
    }

    function clearHandled(id) {
      if (!id) {
        safeRemove(handledKey);
        return;
      }
      const remaining = readHandledIds().filter(existing => existing !== id);
      if (remaining.length > 0) safeWrite(handledKey, JSON.stringify(remaining));
      else safeRemove(handledKey);
    }

    function writeScrollY(y) {
      safeWrite(scrollKey, String(y));
    }

    function readScrollY() {
      const raw = safeRead(scrollKey);
      if (raw == null) return null;
      const n = parseFloat(raw);
      return isFinite(n) ? n : null;
    }

    function clearScrollY() {
      safeRemove(scrollKey);
    }

    return {
      owner,
      sessionKey,
      handledKey,
      scrollKey,
      ready,
      saveSession,
      loadSession,
      clearSession,
      nextCheckpointRevision,
      nextSteerCheckpointRevision,
      seedCheckpointRevision,
      currentCheckpointRevision,
      markHandled,
      isHandled,
      clearHandled,
      writeScrollY,
      readScrollY,
      clearScrollY,
    };
  }

  root.__IMPECCABLE_LIVE_SESSION__ = { createLiveBrowserSessionState, randomUUID, randomId8 };
})(typeof window !== 'undefined' ? window : globalThis);
