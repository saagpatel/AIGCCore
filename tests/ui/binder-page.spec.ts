import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";

const fixture = fileURLToPath(new URL("./fixtures/binder-long-claim.html", import.meta.url));

test("@visual binder page fits its screen even with an unbroken claim", async ({ page }) => {
  await page.goto(`file://${fixture}`);
  for (const width of [390, 768, 1280]) {
    await page.setViewportSize({ width, height: 800 });
    const { scrollWidth, clientWidth } = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    expect(scrollWidth, `page is wider than ${width}px`).toBeLessThanOrEqual(clientWidth);
  }
  // The long claim is still there, and the unsupported list is not hidden.
  await expect(page.getByRole("heading", { name: /Claims with no support \(1\)/ })).toBeVisible();
});
