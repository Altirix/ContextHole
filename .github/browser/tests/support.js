import AxeBuilder from "@axe-core/playwright";
import { test as base, expect } from "@playwright/test";

export { expect };
export const token = process.env.DASH_TOKEN ?? "only-for-the-browser-checks";
/** The name that demo.sh gave to the visitor that tries to get markup into the page. */
export const markup = "<img src=x onerror=document.title=1>";

/** Every page, by the title in its heading. A new page gets a line here. */
export const pages = {
  Overview: "#/",
  Agents: "#/agents",
  Scores: "#/scores",
  Activity: "#/activity",
  Daily: "#/days",
  Links: "#/links",
  "Planted lures": "#/lures",
};

/** A test that is signed in, and that fails on any error in the console. */
export const test = base.extend({
  errors: [async ({ page }, use) => {
    const errors = [];
    page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
    page.on("pageerror", (e) => errors.push(e.message));
    await use(errors);
    expect(errors, "errors in the console").toEqual([]);
  }, { auto: true }],
  page: async ({ page }, use) => {
    const r = await page.request.post("/login", { form: { token } });
    expect(r.status()).toBe(200);
    await use(page);
  },
});

export async function open(page, address, heading) {
  await page.goto(`/${address}`);
  await expect(page.getByRole("heading", { level: 1 })).toContainText(heading);
  await expect(page.getByRole("status")).toHaveText("● live");
}

/** Opens the page of the agent that calls itself that. */
export async function openAgent(page, handle) {
  const { players } = await (await page.request.get("/api/state")).json();
  const agent = players.find((p) => p.handle === handle);
  await open(page, `#/agents/${agent.id}`, agent.name);
  return agent;
}

/** axe finds nothing against WCAG 2.2 AA. */
export async function expectAccessible(page) {
  const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  expect(violations.map((v) => `${v.id}: ${v.help}: ${v.nodes.map((n) => n.target).join(", ")}`)).toEqual([]);
}
