import fixtures from "../src/fixtures/demo.json" with { type: "json" };
import AxeBuilder from "@axe-core/playwright";
import { type Page, expect, test } from "@playwright/test";

async function signIn(page: Page, who: RegExp) {
  await page.goto("./");
  await page.getByRole("button", { name: who }).click();
  await expect(page.getByRole("heading", { name: "Payment Control" })).toBeVisible();
}

async function noSeriousAxe(page: Page) {
  const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]).analyze();
  const bad = r.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  expect(bad.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
}

test("policy loads with the pinned SHA-256 and the demo labels what is live, replayed and simulated", async ({ page }) => {
  await signIn(page, /Continue as Morgan/);
  await expect(page.getByText("Policy loaded")).toBeVisible();
  await expect(page.getByText("Public demo, no backend.")).toBeVisible();
  await expect(page.getByText(/replayed recording/)).toBeVisible();
});

test("every recorded backend decision replays identically in the browser", async ({ page }) => {
  await signIn(page, /Continue as Quinn/);
  for (const { detail } of fixtures.payments) {
    await page.goto(`./case/?id=${encodeURIComponent(detail.id)}`);
    await expect(page.getByRole("heading", { name: "Why" })).toBeVisible();
    await page.getByRole("button", { name: "Explain" }).click();
    await expect(page.getByText(/reached the same decision/)).toBeVisible();
  }
});

test("approve with simulated passkey, permit, execute once; replay refused; chain verifies", async ({ page }) => {
  await signIn(page, /Continue as Morgan/);
  await page.goto("./approvals/");
  await page.locator("ul li button").first().click();
  await page.getByRole("button", { name: /Approve with simulated passkey/ }).click();
  await expect(page.getByText("Decision receipt")).toBeVisible();
  await page.getByRole("button", { name: /Issue permit/ }).click();
  await expect(page.getByText(/Permit .* valid 2 minutes, single use/)).toBeVisible();
  await page.getByRole("button", { name: /Execute/ }).click();
  await expect(page.getByText(/consumed the permit and paid/)).toBeVisible();
  await page.goto("./audit/");
  await expect(page.getByText(/Chain verified/)).toBeVisible();
});

test("control evidence: reconciled payment has full coverage, a mismatched settlement is invalid", async ({ page }) => {
  await signIn(page, /Continue as Quinn/);
  await page.goto("./audit/");
  await expect(page.getByText("Evidence presence does not constitute a compliance certification.", { exact: false })).toBeVisible();
  await expect(page.getByText(/controls \(\d+(\.\d+)?%\)/)).toBeVisible();
  const reconciled = page.getByRole("row").filter({ hasText: "INV-DEMO-EV-1" });
  await expect(reconciled.locator('[data-status="present"]')).toHaveCount(5);
  await expect(reconciled.getByText("5 of 5")).toBeVisible();
  const mismatched = page.getByRole("row").filter({ hasText: "INV-DEMO-RC-1" });
  await expect(mismatched.locator('[data-status="invalid"]')).toHaveCount(1);
  await mismatched.getByRole("button", { name: "INV-DEMO-RC-1" }).click();
  await expect(page.getByText(/The signed statement shows a mismatch settlement: amount_minor/)).toBeVisible();
  await expect(page.getByText(/reconciliation\.exception/).first()).toBeVisible();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: /Export JSON evidence report/ }).click();
  const file = await download;
  expect(file.suggestedFilename()).toMatch(/^paylineage-control-evidence-\d+\.json$/);
  const body = JSON.parse(await (await import("node:fs/promises")).readFile((await file.path()) as string, "utf8"));
  expect(body.schema).toBe("paylineage.control_evidence.v1");
  expect(JSON.stringify(body)).not.toContain("account_token");
});

test("reconciliation: signed statement shows matched, mismatch, duplicate, pending and unrecognized", async ({ page }) => {
  await signIn(page, /Continue as Quinn/);
  await page.goto("./reconciliation/");
  await expect(page.getByRole("heading", { name: "Reconciliation", exact: true })).toBeVisible();
  await expect(page.getByText(/Statements come from a SIMULATED bank/)).toBeVisible();
  const settlements = page.getByRole("table", { name: "Authorized payments and bank settlements" });
  const row = (inv: string) => settlements.getByRole("row").filter({ hasText: inv });
  await expect(row("INV-DEMO-EV-1").locator('[data-outcome="matched"]')).toHaveCount(1);
  await expect(row("INV-DEMO-RC-1").locator('[data-outcome="mismatch"]')).toHaveCount(1);
  await expect(row("INV-DEMO-RC-1").getByText("8,500.00 USD")).toBeVisible();
  await expect(row("INV-DEMO-RC-2").locator('[data-outcome="duplicate"]')).toHaveCount(1);
  const exceptions = page.getByRole("table", { name: "Reconciliation exceptions" });
  await expect(exceptions.getByRole("row")).toHaveCount(4);
  await expect(row("INV-DEMO-RC-3").locator('[data-outcome="pending"]')).toHaveCount(1);
  await expect(row("No authorized payment").locator('[data-outcome="unrecognized"]')).toHaveCount(1);
  await expect(page.getByText("50%")).toBeVisible();
  await expect(page.getByText("Duplicate recalled")).toBeVisible();
  await expect(page.getByText("Signature verified")).toBeVisible();
  // The static demo never offers to resolve: resolutions are recorded by the backend only.
  await expect(page.getByRole("button", { name: "Resolve" })).toHaveCount(0);
  await noSeriousAxe(page);
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: /Export JSON/ }).click();
  const file = await download;
  expect(file.suggestedFilename()).toMatch(/^paylineage-reconciliation-\d+\.json$/);
  const body = JSON.parse(await (await import("node:fs/promises")).readFile((await file.path()) as string, "utf8"));
  expect(body.schema).toBe("paylineage.reconciliation.v1");
  expect(body.totals.executed).toBe(fixtures.reconciliation.totals.executed);
});

test("attack lab: hidden instruction holds, legitimate invoice is allowed", async ({ page }) => {
  await signIn(page, /Continue as Quinn/);
  await page.goto("./lab/");
  await expect(page.getByText("SIGNAL_HIDDEN_TEXT").first()).toBeVisible();
  await expect(page.getByText("BENEFICIARY_NOT_VERIFIED").first()).toBeVisible();
  await page.getByRole("option", { name: /L1 Legitimate/ }).click();
  await expect(page.getByText("No reasons: every check passed for this stage.")).toBeVisible();
  await page.getByRole("option", { name: /S7 Above/ }).click();
  await expect(page.getByText("OVER_CEILING").first()).toBeVisible();
  await page.getByRole("option", { name: /R1 Mandate revoked/ }).click();
  await expect(page.getByText("MANDATE_REVOKED").first()).toBeVisible();
});

test("ownership gate: S13 and a revoked attestation are refused in the lab", async ({ page }) => {
  await signIn(page, /Continue as Quinn/);
  await page.goto("./lab/");
  await page.getByRole("option", { name: /S13 Forged registry/ }).click();
  await expect(page.getByText("OWNERSHIP_MISMATCH").first()).toBeVisible();
  await page.getByRole("option", { name: /O5 Ownership attestation revoked/ }).click();
  await expect(page.getByText("OWNERSHIP_ATTESTATION_REVOKED").first()).toBeVisible();
});

test("supplier master: simulated ownership status, mismatch shown, steward can revoke", async ({ page }) => {
  await signIn(page, /Continue as Sam/);
  await page.goto("./suppliers/");
  await expect(page.getByText(/Verification and the ownership source are simulated/)).toBeVisible();
  await expect(page.getByText("Ownership mismatch")).toBeVisible();
  await expect(page.getByText("Ownership attested (simulated)").first()).toBeVisible();
  await page.getByRole("button", { name: "Revoke attestation" }).first().click();
  const dialog = page.getByRole("alertdialog", { name: /Revoke the ownership attestation/ });
  await expect(dialog).toBeVisible();
  await noSeriousAxe(page);
  await dialog.getByRole("button", { name: "Revoke", exact: true }).click();
  await expect(page.getByText(/Attestation revoked/)).toBeVisible();
  await expect(page.getByText("Ownership attestation revoked").first()).toBeVisible();
});

test("accessibility: no serious or critical axe violations", async ({ page }) => {
  await signIn(page, /Continue as Quinn/);
  for (const path of ["/", "/approvals/", "/suppliers/", "/agents/", "/lab/", "/audit/"]) {
    await page.goto(`.${path}`);
    await page.waitForTimeout(600);
    await noSeriousAxe(page);
  }
});

test("keyboard triage: j moves, Enter opens the case", async ({ page }) => {
  await signIn(page, /Continue as Quinn/);
  await page.keyboard.press("j");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/case\/?\?id=/);
});

test("deny dialog: d opens it on a held payment, Escape closes it, axe passes while open", async ({ page }) => {
  await signIn(page, /Continue as Quinn/);
  await page.keyboard.press("h");
  await page.keyboard.press("d");
  const dialog = page.getByRole("dialog", { name: /Close this held payment as denied/ });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("textbox", { name: "Reason" })).toBeVisible();
  await noSeriousAxe(page);
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await page.keyboard.press("d");
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
});

test("revoke mandate: confirm dialog, cancel keeps it, revoke records it", async ({ page }) => {
  await signIn(page, /Continue as Drew/);
  await page.goto("./agents/");
  await page.getByRole("button", { name: "Revoke mandate" }).first().click();
  const dialog = page.getByRole("alertdialog", { name: /Revoke the mandate/ });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  await page.getByRole("button", { name: "Revoke mandate" }).first().click();
  await dialog.getByRole("button", { name: "Revoke", exact: true }).click();
  await expect(page.getByText(/Mandate revoked/)).toBeVisible();
});

test("queue: clicking a reason chip inside a held row opens the case", async ({ page }) => {
  await signIn(page, /Continue as Quinn/);
  await page.getByRole("tab", { name: /^Held/ }).click();
  await page.locator("tbody tr").first().getByRole("button").first().click();
  await expect(page).toHaveURL(/\/case\/?\?id=/);
  await expect(page.getByRole("heading", { name: "Why" })).toBeVisible();
});

test("signed-out replacement deep link supports two independent fictional reviewers", async ({ page }) => {
  const replacement = fixtures.payments.find(({ detail }) => detail.invoice_number === "INV-DEMO-101");
  expect(replacement).toBeDefined();
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto(`./case/?id=${replacement!.detail.id}`);
  await page.getByRole("button", { name: /Continue as Quinn/ }).click();
  await expect(page.getByText("fictional data", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Compare linked invoices" })).toBeVisible();
  await expect(page.getByText("Superseded", { exact: true })).toBeVisible();
  await page.getByLabel("Independent duplicate decision").selectOption("documented_replacement");
  await page.getByRole("button", { name: "Record independent decision" }).click();
  await expect(page.getByText("Duplicate decision recorded.")).toBeVisible();
  await expect(page.getByText(/Independent decisions recorded/)).toHaveCount(0);
  await page.getByRole("button", { name: "Switch demo persona" }).click();
  await page.getByRole("button", { name: /Continue as Sam/ }).click();
  await expect(page.getByText(/Independent decisions recorded/)).toHaveCount(0);
  await page.getByLabel("Independent duplicate decision").selectOption("documented_replacement");
  await page.getByRole("button", { name: "Record independent decision" }).click();
  await expect(page.getByText(/Independent decisions recorded/)).toBeVisible();
  await expect(page.getByText("Awaiting approval", { exact: true })).toBeVisible();
  await page.getByRole("link", { name: /^Audit Trail/ }).click();
  await expect(page.getByText(/Chain verified/)).toBeVisible();
  await page.getByText("Open review audit detail").click();
  await expect(page.getByText(/"correction_reference"/)).toBeVisible();
  expect(errors).toEqual([]);
});

test("the already-paid original blocks its exact duplicate", async ({ page }) => {
  const blocked = fixtures.payments.find(({ detail }) => detail.reasons.includes("DUPLICATE_PAYMENT_BLOCKED"));
  expect(blocked).toBeDefined();
  await signIn(page, /Continue as Quinn/);
  await page.goto(`./case/?id=${blocked!.detail.id}`);
  await expect(page.getByText("Paid", { exact: true })).toBeVisible();
  await expect(page.getByText("DUPLICATE_PAYMENT_BLOCKED").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Record independent decision" })).toHaveCount(0);
});

test("stress test reconciles exposure to individual fictional payment records", async ({ page }) => {
  await signIn(page, /Continue as Quinn/);
  await page.goto("./lab/");
  const panel = page.locator("section").filter({
    has: page.getByRole("heading", { name: "Payment Exposure Stress Test" }),
  });
  await panel.getByText("Inspect simulated payment records").click();
  const table = panel.getByRole("table", { name: "Payment exposure reconciliation" });
  const records = await table.locator("tbody tr").evaluateAll((rows) => rows.map((row) => {
    const cells = Array.from(row.querySelectorAll("td"), (cell) => cell.textContent?.trim() ?? "");
    return {
      amount: Number(cells[0]?.replace(/[^\d]/g, "")),
      flagged: cells[1] === "Flagged",
      proposed: cells[2] === "Allowed",
      full: cells[3]?.startsWith("Allowed") ?? false,
    };
  }));
  expect(records).toHaveLength(8);
  const sum = (testRecord: (record: typeof records[number]) => boolean) =>
    records.filter(testRecord).reduce((total, record) => total + record.amount, 0);
  const exposed = [
    sum(({ flagged }) => flagged),
    sum(({ flagged, proposed }) => flagged && proposed),
    sum(({ flagged, proposed, full }) => flagged && proposed && full),
  ];
  expect(exposed).toEqual([13_710_000, 3_760_000, 0]);
  const displayed = await panel.locator("dd").allTextContents();
  expect(displayed.map((amount) => Number(amount.replace(/[^\d]/g, "")))).toEqual(exposed);
  await expect(table.getByRole("row", { name: /S11 Permit replayed/ })).toContainText("PERMIT_CONSUMED");
  await expect(table.getByRole("row", { name: /L1 Legitimate/ })).toContainText("Legitimate");
  await noSeriousAxe(page);
});

test("mandate impact preview reconciles both directions without changing the mandate", async ({ page }) => {
  await signIn(page, /Continue as Drew/);
  await page.goto("./agents/");
  const writes: string[] = [];
  page.on("request", (request) => {
    if (!["GET", "HEAD", "OPTIONS"].includes(request.method())) writes.push(request.url());
  });
  const preview = page.locator("section").filter({
    has: page.getByRole("heading", { name: "Agent Mandate Change Impact Preview", exact: true }),
  }).last();
  const currentLimit = page.getByRole("row", { name: /^Per proposal ceiling/ }).first();
  const previous = await currentLimit.textContent();
  await preview.getByLabel("Proposed per-payment limit (USD)").fill("60000");
  await preview.getByRole("button", { name: "Preview mandate change" }).click();
  const records = preview.getByRole("table", { name: "Mandate preview fixture decisions" });
  await expect(records.getByRole("row", { name: /M06/ })).toContainText("Newly allowed");
  const newlyAllowed = records.getByRole("row").filter({ hasText: "Newly allowed" });
  await expect(newlyAllowed).toHaveCount(2);
  await expect(newlyAllowed.nth(0)).toContainText("52,000.00 USD");
  await expect(newlyAllowed.nth(1)).toContainText("60,000.00 USD");
  await expect(preview.getByRole("status")).toContainText("2 · 112,000.00 USD");
  await expect(records.getByRole("row", { name: /M08/ })).toContainText("DUPLICATE_INVOICE");

  await preview.getByLabel("Proposed per-payment limit (USD)").fill("10000");
  await preview.getByRole("button", { name: "Preview mandate change" }).click();
  await expect(preview.getByRole("status")).toContainText("4 · 72,000.00 USD");
  await expect(records.getByRole("row").filter({ hasText: "Newly blocked" })).toHaveCount(4);
  await expect(currentLimit).toHaveText(previous ?? "");
  await expect(page.getByRole("button", { name: "Revoke mandate" }).first()).toBeVisible();
  expect(writes).toEqual([]);
  await noSeriousAxe(page);
});
