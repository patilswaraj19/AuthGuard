/**
 * Zero-dependency headless Chrome CDP screenshot script (Node.js 24 built-in WebSocket + fetch).
 * Usage: node scripts/capture_screenshots.mjs <baseUrl> <outputDir>
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const baseUrl = process.argv[2];
const outDir = process.argv[3];
if (!baseUrl || !outDir) {
  console.error("Usage: node capture_screenshots.mjs <baseUrl> <outputDir>");
  process.exit(1);
}
fs.mkdirSync(outDir, { recursive: true });

const chromePaths = [
  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium-browser",
  "/usr/bin/chromium",
];
const chromeExe = chromePaths.find((p) => fs.existsSync(p));
if (!chromeExe) {
  console.error("No Chromium/Chrome/Edge browser executable found.");
  process.exit(1);
}

const debugPort = 9229;
const userDataDir = path.join(outDir, "_chrome_tmp_profile");
fs.mkdirSync(userDataDir, { recursive: true });

const chrome = spawn(
  chromeExe,
  [
    `--remote-debugging-port=${debugPort}`,
    "--remote-debugging-address=127.0.0.1",
    `--user-data-dir=${userDataDir}`,
    "--headless=new",
    "--no-sandbox",
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--no-first-run",
    "--no-default-browser-check",
    "--proxy-server=direct://",
    "--proxy-bypass-list=*",
    "--window-size=1440,900",
    "about:blank",
  ],
  { stdio: ["ignore", "ignore", "pipe"] }
);
chrome.stderr.on("data", (chunk) => {
  const s = chunk.toString().trim();
  if (s) console.error("[chrome]", s.slice(0, 300));
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitForDevTools() {
  for (let i = 0; i < 40; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${debugPort}/json/list`);
      if (res.ok) {
        const list = await res.json();
        const page = list.find((t) => t.type === "page");
        if (page?.webSocketDebuggerUrl) return page.webSocketDebuggerUrl;
      }
    } catch {
      // retry
    }
    await sleep(250);
  }
  throw new Error("Timed out waiting for Chrome DevTools endpoint");
}

class CDP {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve);
      this.ws.addEventListener("error", reject);
    });
    this.ws.addEventListener("message", (evt) => {
      const msg = JSON.parse(String(evt.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
      }
    });
  }
  async send(method, params = {}) {
    await this.ready;
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(`Eval error: ${JSON.stringify(res.exceptionDetails)}`);
    }
    return res.result?.value;
  }
  async screenshot(filename) {
    const { data } = await this.send("Page.captureScreenshot", {
      format: "png",
      fromSurface: true,
    });
    const full = path.join(outDir, filename);
    fs.writeFileSync(full, Buffer.from(data, "base64"));
    console.log(`Saved ${filename}`);
  }
  close() {
    this.ws.close();
  }
}

let cdp;
try {
  const wsUrl = await waitForDevTools();
  cdp = new CDP(wsUrl);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width: 1440,
    height: 900,
    deviceScaleFactor: 1.5,
    mobile: false,
  });

  // 1. Login Page (Homepage)
  await cdp.send("Page.navigate", { url: baseUrl });
  await sleep(800);
  await cdp.screenshot("01_login_homepage.png");

  // 2. Registration Form with Live Password Strength Meter
  await cdp.eval(`
    document.getElementById('tab-register').click();
    document.getElementById('reg-fullname').value = 'Priya Deshmukh';
    document.getElementById('reg-username').value = 'priya_sec';
    document.getElementById('reg-email').value = 'priya@example.com';
    const pw = document.getElementById('reg-password');
    pw.value = 'Cobalt!Vault#2026';
    pw.dispatchEvent(new Event('input', { bubbles: true }));
    document.getElementById('reg-confirm').value = 'Cobalt!Vault#2026';
  `);
  await sleep(600);
  await cdp.screenshot("02_register_password_strength.png");

  // 3. Brute-Force Lockout Alert Banner Demonstration
  await cdp.eval(`
    document.getElementById('tab-login').click();
    document.getElementById('login-identifier').value = 'swaraj@authguard.local';
    document.getElementById('login-password').value = 'WrongPass!999';
  `);
  for (let i = 0; i < 5; i++) {
    await cdp.eval(`document.getElementById('login-submit-btn').click();`);
    await sleep(450);
  }
  await sleep(500);
  await cdp.screenshot("03_bruteforce_lockout_alert.png");

  // 4. Sign in as Admin -> Overview Dashboard
  await cdp.eval(`
    document.getElementById('fill-admin-btn').click();
    document.getElementById('login-submit-btn').click();
  `);
  await sleep(1100);
  await cdp.screenshot("04_admin_dashboard_overview.png");

  // 5. Security Alerts Console
  await cdp.eval(`document.querySelector('[data-view="alerts"]').click();`);
  await sleep(700);
  await cdp.screenshot("05_security_alerts.png");

  // 6. Audit Logs Trail
  await cdp.eval(`document.querySelector('[data-view="audit"]').click();`);
  await sleep(700);
  await cdp.screenshot("06_audit_logs.png");

  // 7. Security Settings (TOTP 2FA Enrollment)
  await cdp.eval(`document.querySelector('[data-view="settings"]').click();`);
  await sleep(500);
  await cdp.eval(`document.querySelector('#mfa-settings-body button')?.click();`);
  await sleep(700);
  await cdp.screenshot("07_totp_2fa_setup.png");

  // 8. Backend & Users Inspector (SQLite Proof of Work + Salted scrypt Hashes + SIEM log)
  await cdp.eval(`document.querySelector('[data-view="backend"]').click();`);
  await sleep(800);
  await cdp.screenshot("08_backend_database_proof.png");
} finally {
  if (cdp) cdp.close();
  chrome.kill("SIGKILL");
  await sleep(300);
  fs.rmSync(userDataDir, { recursive: true, force: true });
}
