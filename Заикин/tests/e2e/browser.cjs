const { spawn } = require("node:child_process");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const http = require("node:http");
const { chromium } = require("playwright");

const root = fs.mkdtempSync(path.join(os.tmpdir(), "coursework-ui-"));
const python = process.env.PYTHON || "python";
const password = "browser-fixture-password";
const token = "browser-agent-fixture";
const env = { ...process.env, ADMIN_PASSWORD: password, JWT_SECRET: "browser-fixture-signing-key",
  AGENT_TOKEN: token, LAB_DB: path.join(root, "lab.sqlite"), AGENT_STATE: path.join(root, "agent"),
  LAB_PORT: "18081", CONTROL_URL: "http://127.0.0.1:18081", NO_PROXY: "127.0.0.1" };
const processes = [];
const start = module => {
  const proc = spawn(python, ["-m", module], { env, stdio: "inherit", windowsHide: true });
  processes.push(proc);
  return proc;
};

async function main() {
  let browser;
  try {
    start("control.http");
    const base = env.CONTROL_URL;
    for (let i = 0; i < 50; i++) {
      const ready = await new Promise(resolve => {
        http.get(base, res => { res.resume(); resolve(res.statusCode === 200); })
          .on("error", () => resolve(false));
      });
      if (ready) break;
      if (i === 49) throw new Error("backend failed to start");
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    start("agent.main");
    browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || undefined,
      args: ["--disable-gpu"] });
    const page = await browser.newPage();
    await page.goto(base);
    await page.locator("#login input[type=password]").fill(password);
    await page.getByRole("button", { name: "Войти", exact: true }).click();
    await page.locator("#user input[name=name]").fill("Browser Student");
    await page.getByRole("button", { name: "Добавить", exact: true }).click();
    await page.getByRole("cell", { name: "Browser Student", exact: true }).waitFor();
    await page.locator("#device select[name=protocol]").selectOption("vless");
    await page.getByRole("button", { name: "Выдать доступ", exact: true }).click();
    await page.locator("#devices tr").filter({ hasText: "vless" })
      .getByRole("cell", { name: "active", exact: true }).nth(1).waitFor();
    await page.getByRole("button", { name: "Отозвать", exact: true }).click();
    await page.locator("#devices tr").filter({ hasText: "vless" })
      .getByRole("cell", { name: "revoked", exact: true }).nth(1).waitFor();
    await page.getByRole("cell", { name: "task.remove", exact: true }).waitFor();
    assert.equal((await page.locator("#error").textContent()).trim(), "");
    console.log("Browser E2E: login, create, provision, revoke, audit passed.");
  } finally {
    if (browser) await browser.close();
    for (const proc of processes) {
      if (proc.pid && proc.exitCode === null && proc.signalCode === null) {
        const closed = new Promise(resolve => proc.once("close", resolve));
        proc.kill();
        await closed;
      }
    }
    assert.equal(path.dirname(fs.realpathSync(root)), fs.realpathSync(os.tmpdir()));
    fs.rmSync(root, { recursive: true, force: true });
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });