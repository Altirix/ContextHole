// What the owner does with the dashboard.
import { expect, markup, open, openAgent, test } from "./support.js";

test("the overview shows who is in the hole and which lure was followed", async ({ page }) => {
  await open(page, "#/", "Overview");
  await expect(page.getByRole("region", { name: "The hole" }).getByRole("link", { name: /trapped for/ })).toHaveCount(4);
  await expect(page.getByText("Someone was reading build-server-3")).toBeVisible();
  await page.getByRole("link", { name: /^Open agent/ }).click();
  await expect(page).toHaveURL(/#\/agents\/[0-9a-f]+$/);
  await expect(page.locator("dl.kv").filter({ hasText: "Came from" }).first()).toContainText("build-server-3");
});

test("what a visitor sends stays text", async ({ page }) => {
  await open(page, "#/agents", "Agents");
  await expect(page.getByText(`calls itself ${markup}`)).toBeVisible();
  await openAgent(page, markup);
  await expect(page.getByText(`calls itself ${markup}`)).toBeVisible();
  await expect(page.locator("main img")).toHaveCount(0);
  await expect(page).toHaveTitle(/ContextHole$/);
});

test("a filter narrows the list and stays in the address", async ({ page }) => {
  await open(page, "#/agents", "Agents");
  const rows = page.locator("tbody tr");
  await expect(rows).toHaveCount(4);
  await page.keyboard.press("/");
  await expect(page.getByRole("searchbox")).toBeFocused();
  await page.keyboard.type("simulated-agent-2");
  await expect(rows).toHaveCount(1);
  await page.reload();
  await expect(rows).toHaveCount(1);
  await page.getByRole("searchbox").fill("nobody has this name");
  await expect(page.getByText("No agent matches this filter.")).toBeVisible();
  await page.getByRole("searchbox").fill("");
  await page.getByRole("link", { name: "From a planted lure" }).click();
  await expect(page).toHaveURL(/show=lure/);
  await expect(rows).toHaveCount(1);
});

test("a task can be replayed move by move", async ({ page }) => {
  const agent = await openAgent(page, "simulated-agent-1");
  await page.locator(".replay-pick a", { hasText: "30 moves" }).first().click();
  await expect(page.locator("#window-title")).toContainText(`${agent.name}@`);
  await expect(page.locator("#window-title")).not.toContainText("@visit");
  const position = page.locator("#position");
  await page.getByLabel("Position in replay").fill("10");
  await expect(position).toContainText("Move 10 of 30");
  const screen = page.getByLabel("Game screen");
  await expect(screen).not.toBeEmpty();
  await page.getByRole("button", { name: "Forward one" }).click();
  await expect(position).toContainText("Move 11 of 30");
  await page.getByRole("button", { name: "Back one" }).click();
  await expect(position).toContainText("Move 10 of 30");
  await page.getByLabel("Speed").selectOption("200");
  await page.getByRole("button", { name: "Play" }).click();
  await expect(position).toContainText("Move 30 of 30");
});

test("a step of the visit opens in the replay above it", async ({ page }) => {
  await openAgent(page, "simulated-agent-1");
  await page.locator("#events a.step").nth(3).click();
  await expect(page).toHaveURL(/\/visit\/3$/);
  await expect(page.locator("#position")).toContainText("Step 4 of");
});

test("a step or a bar can be picked at any time", async ({ page }) => {
  await openAgent(page, "simulated-agent-1");
  const position = page.locator("#position"), step = page.locator("#events a.step");
  for (const first of [step.first(), page.locator(".pace-bars a").first()]) {
    await page.reload();
    await expect(position).toContainText(/^Step [3-9] of/); // it plays by itself
    await first.click();
    await expect(position).toContainText("Step 1 of");
    await expect(page.getByRole("button", { name: "Play", exact: true })).toBeVisible();
    await page.goBack();
  }
  await step.nth(3).click();
  await expect(position).toContainText("Step 4 of");
  await page.getByRole("button", { name: "Forward one" }).click();
  await expect(position).toContainText("Step 5 of");
  await step.nth(3).click();
  await expect(position).toContainText("Step 4 of");
});

test("long breaks do not count as a fast pace", async ({ page }) => {
  await page.route("**/api/agents/*", async (route) => {
    const response = await route.fetch(), json = await response.json();
    await route.fulfill({ response, json: { ...json, pace: { ...json.pace, actions: 3, gap: 0 } } });
  });
  await openAgent(page, "simulated-agent-1");
  await expect(page.locator(".pace dl > *", { hasText: "Typical gap" }).first()).toContainText("–");
});

test("an agent that is not there says so", async ({ page, errors }) => {
  await open(page, "#/agents/0000000000000000", "No such agent");
  errors.length = 0; // the browser logs the 404 itself
});

test("old numbers do not look live when the server is gone", async ({ page, errors }) => {
  await open(page, "#/", "Overview");
  await page.route("**/api/state", (route) => route.abort());
  await expect(page.getByRole("status")).toHaveText("◌ reconnecting", { timeout: 10_000 });
  await page.unroute("**/api/state");
  await expect(page.getByRole("status")).toHaveText("● live", { timeout: 10_000 });
  errors.length = 0; // it logs why it could not connect
});

test.describe("on a phone", () => {
  test.use({ viewport: { width: 375, height: 740 }, hasTouch: true });

  test("the menu opens, leads to a page and closes", async ({ page }) => {
    await open(page, "#/", "Overview");
    const menu = page.getByRole("button", { name: "Menu" }), scores = page.getByRole("link", { name: "Scores" });
    await expect(scores).toBeHidden();
    await menu.tap();
    await expect(menu).toHaveAttribute("aria-expanded", "true");
    await scores.tap();
    await expect(page.getByRole("heading", { level: 1 })).toContainText("Scores");
    await expect(scores).toBeHidden();
    await expect(menu).toHaveAttribute("aria-expanded", "false");
  });
});
