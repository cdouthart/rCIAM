import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chromium } from "playwright-core";
import {
  ADMIN_CREDENTIALS,
  BFF_BASE_URL,
  CHROMIUM_PATH,
  TIMEOUTS,
} from "./config.mjs";

function isWritableDir(dirPath) {
  if (!dirPath) return false;
  try {
    fs.accessSync(dirPath, fs.constants.W_OK | fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function buildChromiumEnv() {
  const homeDir = os.homedir();
  const xdgConfig = process.env.XDG_CONFIG_HOME;
  const xdgData = process.env.XDG_DATA_HOME;
  const homeWritable = isWritableDir(homeDir);
  const configWritable = xdgConfig
    ? isWritableDir(xdgConfig)
    : isWritableDir(path.join(homeDir, ".config")) || homeWritable;
  const dataWritable = xdgData
    ? isWritableDir(xdgData)
    : isWritableDir(path.join(homeDir, ".local", "share")) || homeWritable;

  if (homeWritable && configWritable && dataWritable) {
    return { env: process.env, tempDir: null };
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "rciam-chromium-"));
  const configDir = path.join(tempDir, "config");
  const dataDir = path.join(tempDir, "data");
  const cacheDir = path.join(tempDir, "cache");
  fs.mkdirSync(configDir, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(cacheDir, { recursive: true });

  return {
    tempDir,
    env: {
      ...process.env,
      HOME: homeWritable ? homeDir : tempDir,
      XDG_CONFIG_HOME: configWritable && xdgConfig ? xdgConfig : configDir,
      XDG_DATA_HOME: dataWritable && xdgData ? xdgData : dataDir,
      XDG_CACHE_HOME: cacheDir,
    },
  };
}

export async function launchBrowser(options = {}) {
  const { env, tempDir } = buildChromiumEnv();
  const browser = await chromium.launch({
    executablePath: CHROMIUM_PATH,
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
    env,
    ...options,
  });

  if (tempDir) {
    const origClose = browser.close.bind(browser);
    browser.close = async (...args) => {
      try {
        return await origClose(...args);
      } finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
      }
    };
  }

  return browser;
}

export async function newIsolatedContext(
  browser,
  { timeoutMs = TIMEOUTS.browser, ...contextOptions } = {},
) {
  const context = await browser.newContext(contextOptions);
  context.setDefaultTimeout(timeoutMs);
  context.setDefaultNavigationTimeout(timeoutMs);
  const page = await context.newPage();
  return {
    context,
    page,
    async close() {
      await context.close();
    },
  };
}

export async function submitLocalLogin(page, { email, password }) {
  await page.waitForSelector('input[name="email"]#email, #email');
  await page.fill("#email", email);
  await page.fill("#password", password);
  await Promise.all([
    page.waitForNavigation({ waitUntil: "load" }),
    page.click('button[type="submit"]'),
  ]);
}

export async function loginAdminBff(
  page,
  {
    baseUrl = BFF_BASE_URL,
    email = ADMIN_CREDENTIALS.email,
    password = ADMIN_CREDENTIALS.password,
  } = {},
) {
  await page.goto(baseUrl, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("#loginGateBtn", { state: "visible" });
  await Promise.all([
    page.waitForURL(/\/t\/admin\/auth\/login/),
    page.click("#loginGateBtn"),
  ]);
  await submitLocalLogin(page, { email, password });
  await page.waitForURL(/\/console/);
  await page.waitForSelector("#appShell", { state: "visible" });
  await page.waitForSelector("#tenantSwitcher option", { state: "attached" });
}

export async function switchAdminTenant(page, tenantSlug) {
  await page.waitForSelector("#tenantSwitcher", { state: "visible" });
  await page.waitForSelector(
    `#tenantSwitcher option[value="${tenantSlug}"]`,
    { state: "attached" },
  );
  await page.selectOption("#tenantSwitcher", tenantSlug);
  await page.waitForFunction(
    (slug) => {
      const switcher = document.getElementById("tenantSwitcher");
      const link = document.getElementById("discoveryLink");
      const quickEndpoints = document.getElementById("quickEndpoints");
      const expectedDiscovery = `/t/${slug}/.well-known/openid-configuration`;
      return (
        switcher?.value === slug &&
        link?.getAttribute("href")?.includes(expectedDiscovery) &&
        quickEndpoints?.textContent?.includes(expectedDiscovery)
      );
    },
    tenantSlug,
  );
}
