// Every page, in both themes and on a phone: axe finds nothing, nothing sticks out, and the
// console stays free of errors.
import { expect, expectAccessible, open, openAgent, pages, test } from "./support.js";

const views = {
  light: { colorScheme: "light" },
  dark: { colorScheme: "dark" },
  phone: { viewport: { width: 375, height: 740 }, hasTouch: true },
};

for (const [name, use] of Object.entries(views)) {
  test.describe(name, () => {
    test.use(use);

    async function check(page) {
      await expectAccessible(page);
      const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(over, "pixels that the page is too wide").toBe(0);
    }

    for (const [title, address] of Object.entries(pages)) {
      test(title, async ({ page }) => {
        await open(page, address, title);
        await check(page);
      });
    }

    test("one agent", async ({ page }) => {
      await openAgent(page, "simulated-agent-1");
      await expect(page.getByLabel("Game screen")).not.toBeEmpty();
      await expect(page.getByRole("heading", { name: "Step by step" })).toBeVisible();
      await check(page);
    });
  });
}
