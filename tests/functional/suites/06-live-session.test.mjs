import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { launchBrowser } from "../lib/browser.mjs";

const script = fileURLToPath(new URL("../../../.github/skills/impeccable/scripts/live-browser-session.js", import.meta.url));
const domScript = fileURLToPath(new URL("../../../.github/skills/impeccable/scripts/live-browser-dom.js", import.meta.url));
const liveScript = fileURLToPath(new URL("../../../.github/skills/impeccable/scripts/live-browser.js", import.meta.url));

describe("06 - Live session checkpoint persistence", () => {
  let browser;
  let server;
  let url;

  before(async () => {
    server = createServer((_req, res) => res.end("<!doctype html><title>Live session</title>"));
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    url = `http://127.0.0.1:${server.address().port}/`;
    browser = await launchBrowser();
  });

  after(async () => {
    await browser?.close();
    if (server) await new Promise((resolve) => server.close(resolve));
  });

  async function openPage(context, legacy) {
    const page = await context.newPage();
    await page.goto(url);
    if (legacy) await page.evaluate((value) => localStorage.setItem("test-session", JSON.stringify(value)), legacy);
    await page.addScriptTag({ path: script });
    await page.evaluate(async () => {
      window.staleCount = 0;
      window.session = window.__IMPECCABLE_LIVE_SESSION__.createLiveBrowserSessionState({
        prefix: "test",
        onStale: () => { window.staleCount++; },
      });
      await window.session.ready;
    });
    return page;
  }

  it("migrates existing checkpoints and preserves revisions across reloads", async () => {
    const context = await browser.newContext();
    try {
      const page = await openPage(context, { id: "legacy", visible: 2, checkpointRevision: 7 });
      assert.equal(await page.evaluate(() => window.session.loadSession().visible), 2);
      assert.equal(await page.evaluate(() => localStorage.getItem("test-session")), null);
      assert.equal(await page.evaluate(() => window.session.nextCheckpointRevision()), 8);
      assert.equal(await page.evaluate(() => window.session.saveSession({ id: "legacy", visible: 3 })), true);
      const reloaded = await openPage(context);
      assert.deepEqual(await reloaded.evaluate(() => window.session.loadSession()), {
        id: "legacy", visible: 3, checkpointRevision: 8,
      });
    } finally {
      await context.close();
    }
  });

  it("rejects concurrent stale saves, revisions, and clears without resurrecting sessions", async () => {
    const context = await browser.newContext();
    try {
      const first = await openPage(context);
      const second = await openPage(context);
      const results = await Promise.all([
        first.evaluate(() => window.session.saveSession({ id: "first", visible: 1 })),
        second.evaluate(() => window.session.saveSession({ id: "second", visible: 2 })),
      ]);
      assert.deepEqual(results.filter(Boolean), [true]);
      const winner = results[0] ? first : second;
      const loser = results[0] ? second : first;
      assert.equal(await loser.evaluate(() => window.staleCount), 1);
      assert.equal(await loser.evaluate(() => window.session.loadSession().id), results[0] ? "first" : "second");
      assert.equal(await loser.evaluate(() => window.session.nextCheckpointRevision()), null);
      assert.equal(await loser.evaluate(() => window.session.clearSession()), null);
      assert.equal(await loser.evaluate(() => window.session.nextSteerCheckpointRevision()), 1);
      const current = await openPage(context);
      assert.equal(await current.evaluate(() => window.session.loadSession().id), results[0] ? "first" : "second");
      assert.equal(await winner.evaluate(() => window.session.nextCheckpointRevision()), 2);
      assert.equal(await winner.evaluate(() => window.session.clearSession()), true);
      assert.equal(await loser.evaluate(() => window.session.saveSession({ id: "old", visible: 0 })), null);
      const empty = await openPage(context, { id: "legacy-stale", checkpointRevision: 5 });
      assert.equal(await empty.evaluate(() => window.session.loadSession()), null);
      assert.equal(await empty.evaluate(() => window.session.nextCheckpointRevision()), 3);
    } finally {
      await context.close();
    }
  });

  it("serializes queued saves, clears, and revisions in one tab", async () => {
    const context = await browser.newContext();
    try {
      const page = await openPage(context);
      assert.deepEqual(await page.evaluate(async () => {
        const first = window.session.saveSession({ id: "old", visible: 1 });
        const revision = window.session.nextCheckpointRevision();
        const clear = window.session.clearSession();
        const last = window.session.saveSession({ id: "new", visible: 2 });
        return Promise.all([first, revision, clear, last]);
      }), [true, 1, true, true]);
      const restored = await openPage(context);
      assert.deepEqual(await restored.evaluate(() => window.session.loadSession()), {
        id: "new", visible: 2, checkpointRevision: 1,
      });
    } finally {
      await context.close();
    }
  });

  it("keeps revisions usable without persisting when IndexedDB is unavailable", async () => {
    const context = await browser.newContext();
    try {
      const page = await context.newPage();
      await page.goto(url);
      await page.evaluate(() => localStorage.setItem("test-session", JSON.stringify({ id: "legacy", checkpointRevision: 7 })));
      await page.evaluate(() => Object.defineProperty(window, "indexedDB", { value: null }));
      await page.addScriptTag({ path: script });
      assert.deepEqual(await page.evaluate(async () => {
        const state = window.__IMPECCABLE_LIVE_SESSION__.createLiveBrowserSessionState({ prefix: "test" });
        await state.ready;
        const recovered = state.loadSession().id;
        await state.saveSession({ id: "memory-only" });
        return [recovered, state.loadSession().id, await state.nextCheckpointRevision(), JSON.parse(localStorage.getItem("test-session")).id];
      }), ["legacy", "memory-only", 8, "legacy"]);
    } finally {
      await context.close();
    }
  });

  it("hydrates a saved session before the live overlay resumes", async () => {
    const context = await browser.newContext();
    try {
      const seed = await openPage(context);
      await seed.evaluate(async () => {
        const state = window.__IMPECCABLE_LIVE_SESSION__.createLiveBrowserSessionState({ prefix: "impeccable-live" });
        await state.ready;
        await state.saveSession({
          id: "active", state: "CYCLING", expected: 2, arrived: 2, visible: 2, pageUrl: "/",
        });
      });
      const page = await context.newPage();
      await page.goto(url);
      await page.evaluate(() => {
        document.body.innerHTML = '<div data-impeccable-variants="active" data-impeccable-variant-count="2"><div data-impeccable-variant="1">One</div><div data-impeccable-variant="2">Two</div></div>';
        window.__IMPECCABLE_TOKEN__ = "test";
        window.__IMPECCABLE_PORT__ = 1;
        window.EventSource = class { close() {} };
        window.fetch = async () => ({ ok: true, json: async () => ({}) });
      });
      await page.addScriptTag({ path: script });
      await page.addScriptTag({ path: domScript });
      await page.addScriptTag({ path: liveScript });
      await page.waitForFunction(() => window.__IMPECCABLE_LIVE_CHROME_CORE__?.debugState().currentSessionId === "active");
      assert.equal(await page.evaluate(() => window.__IMPECCABLE_LIVE_CHROME_CORE__.debugState().visibleVariant), 2);
    } finally {
      await context.close();
    }
  });
});
