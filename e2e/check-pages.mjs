// Report paging (design v4, C2): opens a paged report from file:// and checks the summary, its index,
// a class page and a heatmap link to a board. Everything expected is read from the pages' own
// embedded data and markup. Usage: node check-pages.mjs <folder holding report.html and details/>
import { chromium } from "playwright";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const dir = path.resolve(process.argv[2]);
const details = fs.readdirSync(path.join(dir, "details")).filter((f) => /^class-.*\.html$/.test(f)).sort();
assert.ok(details.length > 0, "the report is paged");
const browser = await chromium.launch();
const problems = [];
let passed = 0;
const ok = (name) => { passed += 1; console.log("ok -", name); };
const page = await browser.newPage();
page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
page.on("console", (m) => { if (m.type() === "error") problems.push(`console error: ${m.text()}`); });

// The summary: its index lists exactly the class pages on disk.
await page.goto("file://" + path.join(dir, "report.html"));
await page.click("#tab-details");
const links = await page.locator("#page-index a").evaluateAll((els) => els.map((e) => e.getAttribute("href")));
assert.deepEqual(links.map((h) => h.replace("details/", "")).sort(), details);
assert.equal(await page.locator("#outcomes-body").count(), 0, "the summary has no row table");
ok(`the summary's index lists the ${details.length} class pages on disk, and the summary has no row table`);

// Follow the first index link: the class page's Details table draws its rows, and a filter narrows them.
await page.click("#page-index a >> nth=0");
await page.waitForURL(/details\/class-/);
await page.click("#tab-details");
const count = await page.locator("#outcomes-count").textContent();
const all = Number(count.split(" ")[0]);
assert.ok(all > 0, count);
const firstUser = await page.locator("#outcomes-body tr >> nth=0 >> td >> nth=0").textContent();
await page.fill("#f-user", "zzzz-no-such-account");
assert.ok((await page.locator("#outcomes-count").textContent()).startsWith("0 rows match"));
await page.fill("#f-user", firstUser);
assert.ok(Number((await page.locator("#outcomes-count").textContent()).split(" ")[0]) > 0);
assert.ok(await page.locator("#class-note").count() === 1);
ok(`a class page draws its ${all} rows and the user filter narrows them`);

// A heatmap cell on the summary opens its class page on the Pachinko tab with a board showing.
await page.goto("file://" + path.join(dir, "report.html"));
await page.click("#tab-details");
const href = await page.locator("#heatmap td.oc a >> nth=0").getAttribute("href");
assert.match(href, /^details\/class-[^#]+\.html(#board-\d+)?$/);
await page.click("#heatmap td.oc a >> nth=0");
await page.waitForURL(/details\/class-/);
if (href.includes("#board-")) {
  const id = href.split("#")[1];
  assert.equal(await page.locator("[role=tab][aria-selected=true]").getAttribute("id"), "tab-pachinko");
  assert.ok(await page.locator(`#${id}`).isVisible(), `${id} is shown`);
  ok(`a heatmap link opens ${href} on the Pachinko tab with its board shown`);
} else {
  ok(`a heatmap link opens ${href} (no embedded board for that cell)`);
}

await browser.close();
if (problems.length) {
  console.error("page problems:\n" + problems.join("\n"));
  process.exit(1);
}
console.log(`${passed} paging checks passed`);
