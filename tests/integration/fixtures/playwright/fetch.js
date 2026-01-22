// Fetches a URL using headless Chromium and prints the response body.
// Also see: https://playwright.dev/docs/library

const { chromium } = require("playwright");

(async () => {
  let timeoutId;
  const timeoutPromise = new Promise((_, reject) => {
    timeoutId = setTimeout(
      () => reject(new Error("Global timeout exceeded")),
      15000,
    );
  });

  const mainTask = async () => {
    const browser = await chromium.launch({ timeout: 7500 });

    try {
      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      const page = await context.newPage();
      const response = await page.goto(process.argv[2], { timeout: 7500 });
      console.log(await response.text());
    } finally {
      await browser.close();
      clearTimeout(timeoutId);
    }
  };

  await Promise.race([mainTask(), timeoutPromise]);
})();
