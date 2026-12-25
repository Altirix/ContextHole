// Signing in and out. The server takes ten tries a minute or so from one address, and signing
// out ends every session, so this is one test that runs last.
import { expect, test } from "@playwright/test";
import { expectAccessible, token } from "./support.js";

test("only the token opens the dashboard, and signing out closes it", async ({ page }) => {
  await page.goto("/");
  const field = page.getByLabel("Dashboard token"), enter = page.getByRole("button", { name: "Sign in" });
  await expect(field).toBeVisible();
  await expect(page.getByRole("navigation")).toBeHidden();
  await expectAccessible(page);

  await field.fill("not-the-right-token");
  await enter.click();
  await expect(page.getByRole("alert")).toHaveText("That token is not right.");
  await expectAccessible(page);

  await field.fill(token);
  await enter.click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Overview");
  const old = await page.context().cookies();

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(field).toBeVisible();
  await expect(page.locator("main")).toBeEmpty();
  // A copy of the cookie is worth nothing now either.
  await page.context().addCookies(old);
  expect((await page.request.get("/api/state")).status()).toBe(401);
});
