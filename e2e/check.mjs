// Headless check of report.html opened from file://, scripts on and off. Every expected count is
// read from the embedded data the library wrote (and report.json next to the page), never from
// the page's own text. Usage: node check.mjs <path to report.html>
import { chromium } from "playwright";
import fs from "node:fs";
import path from "node:path";
import assert from "node:assert/strict";

const file = path.resolve(process.argv[2]);
const html = fs.readFileSync(file, "utf8");
const url = "file://" + file;

function embed(id) {
  const open = `<script type="application/json" id="${id}">`;
  const start = html.indexOf(open);
  assert.ok(start >= 0, `embed ${id} present`);
  const text = html.slice(start + open.length, html.indexOf("</script>", start));
  assert.ok(!text.includes("<"), `embed ${id} holds no literal <`);
  return JSON.parse(text);
}
// A page written with sign-ins carries report.json (the rehearsal view); one written from a
// snapshot without sign-ins carries the coverage view only.
const rep = html.includes('id="report-data"') ? embed("report-data") : null;
const cov = embed("coverage-data");
if (rep) {
  const reportJson = JSON.parse(fs.readFileSync(path.join(path.dirname(file), "report.json"), "utf8"));
  assert.deepEqual(rep, reportJson, "the embed equals report.json");
}

const browser = await chromium.launch();
const problems = [];
let passed = 0;
let nothingRequiredRows = 0;
function ok(name) { passed += 1; console.log("ok -", name); }

// ---- Scripts on.
{
  const page = await browser.newPage();
  page.on("console", (m) => { if (m.type() === "error" || m.type() === "warning") problems.push(`console ${m.type()}: ${m.text()}`); });
  page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
  await page.goto(url);

  // The hashed script ran under the policy: the controls the script draws are there.
  const shown = Math.min(cov.outcomes.length, 2000);
  assert.equal(await page.locator("#outcomes-count").textContent(), `${cov.outcomes.length} rows match; ${shown} shown (the CSV holds every row)`);
  if (rep) {
    assert.equal(await page.locator("#groups-count").textContent(), `${rep.groups.length} of ${rep.groups.length} groups shown`);
  }
  assert.ok((await page.locator("#f-policy option").count()) === cov.policies.length + 1, "policy options filled");
  ok("the pinned script executes under the policy (counts drawn, policy options filled)");

  const visibleRows = (sel) => page.locator(`${sel} tr:not(.detail):not(.hide)`).count();
  assert.equal(await visibleRows("#outcomes-body"), Math.min(cov.outcomes.length, 2000));
  assert.equal(await visibleRows("#matrix-body"), Math.min(cov.matrix.length, 2000));
  ok("every outcome row and matrix cell is drawn before a filter");

  // Filter by a user: the text of the first outcome row's sign-in name.
  const user = cov.outcomes[0].name;
  const matchesUser = (r) => [r.user, r.name, r.userId].some((s) => String(s).toLowerCase().includes(user.toLowerCase()));
  await page.fill("#f-user", user);
  assert.equal(await visibleRows("#outcomes-body"), cov.outcomes.filter(matchesUser).length);
  assert.equal(await visibleRows("#matrix-body"), cov.matrix.filter(matchesUser).length);
  ok(`filter by user narrows both coverage tables to the data's rows for that user`);

  // Filter by "nothing required" (the user filter cleared first, so the set is not empty): the
  // option's value names the field and value to compare.
  await page.fill("#f-user", "");
  const optionValue = await page.locator("#f-outcome option", { hasText: /^nothing required$/ }).getAttribute("value");
  const [field, values] = [optionValue.slice(0, optionValue.indexOf("=")), optionValue.slice(optionValue.indexOf("=") + 1).split("|")];
  await page.selectOption("#f-outcome", { label: "nothing required" });
  const expected = cov.outcomes.filter((r) => values.includes(String(r[field])));
  assert.equal(await visibleRows("#outcomes-body"), expected.length);
  const shownOutcomes = await page.locator("#outcomes-body tr:not(.detail) td:nth-child(6)").allTextContents();
  assert.deepEqual(new Set(shownOutcomes), new Set(expected.map((r) => r.outcome)));
  ok(`filter by "nothing required" shows ${expected.length} of ${cov.outcomes.length} rows, each with the data's outcome text`);
  nothingRequiredRows += expected.length;

  await page.selectOption("#f-outcome", { value: "" });
  assert.equal(await visibleRows("#outcomes-body"), Math.min(cov.outcomes.length, 2000));

  if (rep && rep.groups.length > 0) {
  // Sort the groups by their sign-in count: ascending, then descending.
  const headers = await page.locator("#groups-table thead th").allTextContents();
  const col = headers.indexOf("signIns") + 1;
  const signInsShown = () => page.locator(`#groups-body tr:not(.detail):not(.hide) td:nth-child(${col})`).allTextContents().then((a) => a.map(Number));
  const data = rep.groups.map((g) => g.signIns);
  await page.locator("#groups-table thead th", { hasText: /^signIns$/ }).click();
  assert.deepEqual(await signInsShown(), [...data].sort((a, b) => a - b));
  await page.locator("#groups-table thead th", { hasText: /^signIns$/ }).click();
  assert.deepEqual(await signInsShown(), [...data].sort((a, b) => b - a));
  ok("groups sort by sign-in count, ascending then descending, matching report.json");

  // Filter the groups by the first group's user name.
  const gUser = rep.groups[0].key.userName;
  await page.fill("#g-user", gUser);
  const gExpected = rep.groups.filter((g) => [g.key.userName, g.key.userId].some((s) => s.toLowerCase().includes(gUser.toLowerCase())));
  assert.equal(await visibleRows("#groups-body"), gExpected.length);
  assert.equal(await page.locator("#groups-count").textContent(), `${gExpected.length} of ${rep.groups.length} groups shown`);
  await page.fill("#g-user", "");
  ok("groups filter by user matches report.json");

  // Expand one group row: a detail row with every column as name and value.
  const firstGroup = page.locator("#groups-body tr:not(.detail)").first();
  await firstGroup.click();
  const dts = await page.locator("#groups-body tr.detail dt").allTextContents();
  assert.deepEqual(dts, headers);
  await firstGroup.click();
  assert.equal(await page.locator("#groups-body tr.detail").count(), 0);
  ok("a group row opens to a name/value list and closes again");
  }

  // Expand one sign-in trace: the first outcome row's trace, from the coverage data.
  const first = cov.outcomes[0];
  const trace = cov.traces[first.trace];
  await page.locator("#outcomes-body tr:not(.detail)").first().click();
  const detail = page.locator("#outcomes-body tr.detail").first();
  assert.equal(await detail.count(), 1);
  assert.ok((await detail.textContent()).includes(trace.combination));
  assert.equal(await detail.locator("table tr").count(), trace.policies.length + 1);
  const results = await detail.locator("table tr td:nth-child(6)").allTextContents();
  assert.deepEqual(results.slice(1), trace.policies.map((p) => p.result));
  const dds = await detail.locator("dd").allTextContents();
  assert.deepEqual(dds, [trace.outcome, trace.canBeMet, trace.alternative]);
  ok(`the first sign-in trace expands with ${trace.policies.length} policy rows and the data's combined outcome`);

  // Sort the outcomes by the outcome column.
  await page.locator("#outcomes-table thead th", { hasText: /^outcome$/ }).click();
  const sortedShown = await page.locator("#outcomes-body tr:not(.detail) td:nth-child(6)").allTextContents();
  const expectedSorted = cov.outcomes.map((r) => r.outcome).sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()));
  assert.deepEqual(sortedShown.map((s) => s.toLowerCase()), expectedSorted.map((s) => s.toLowerCase()));
  ok("outcomes sort by the outcome column");

  // ---- The overview: the headline card, the legend, the heatmap rows and the Pachinko boards,
  // every count against the overview the library embedded.
  const ov = cov.overview;
  assert.equal((await page.locator("#ov-headline .big").textContent()).trim(), `${ov.headline.symbol} ${ov.headline.big}`);
  assert.equal(await page.locator("#ov-headline p").count(), 1 + ov.headline.sentences.length);
  assert.equal(await page.locator("#ov-users article.card").count(), ov.users.length);
  assert.equal(await page.locator("#ov-heatmap ul.legend li").count(), ov.heatmap.legend.length);
  assert.equal(await page.locator("#heatmap tbody tr").count(), ov.heatmap.rows.length);
  assert.equal(await page.locator("#heatmap tbody tr:first-child td.oc").count(), ov.heatmap.groups.length);
  const firstCells = await page.locator("#heatmap tbody tr:first-child td.oc").allTextContents();
  assert.deepEqual(firstCells.map((t) => t.trim()), ov.heatmap.rows[0].cells.map((c) => `${c.symbol} ${c.short}`));
  ok(`overview renders: headline, ${ov.users.length} user cards, legend of ${ov.heatmap.legend.length}, heatmap ${ov.heatmap.rows.length} x ${ov.heatmap.groups.length}`);

  // The worst board is visible first; the count line names the embedded boards.
  const visibleBoards = () => page.locator("#boards .board:not([hidden])").evaluateAll((els) => els.map((e) => e.id));
  assert.deepEqual(await visibleBoards(), ["board-0"]);
  assert.equal(await page.locator("#boards .board").count(), ov.pachinko.boardsEmbedded);
  assert.ok((await page.locator("#p-count").textContent()).startsWith(`${ov.pachinko.boardsEmbedded} of ${ov.pachinko.boardsTotal} boards embedded`));
  // Select another account and case: the board for that row's trace is the one shown.
  const other = cov.outcomes.find((r) => r.board !== "" && r.board !== "0") || cov.outcomes.find((r) => r.board !== "");
  await page.selectOption("#p-user", { value: other.userId });
  await page.selectOption("#p-case", { value: `${other.caseId}|${other.row}` });
  assert.deepEqual(await visibleBoards(), [`board-${other.board}`]);
  const caption = await page.locator("#p-caption").textContent();
  assert.ok(caption.includes(other.caseId), caption);
  const endings = await page.locator(`#board-${other.board} text.etext:not(.esub)`).allTextContents();
  assert.equal(endings.length, 2);
  const board = ov.pachinko.boards[Number(other.board)];
  assert.ok(endings[0].startsWith(board.enforced.symbol), endings[0]);
  assert.ok(endings[1].startsWith(board.withReportOnly.symbol), endings[1]);
  assert.equal(await page.locator(`#board-${other.board} circle.peg`).count(), board.pegs.length);
  ok(`selecting an account and case redraws the Pachinko board (board ${other.board}, ${board.pegs.length} pegs, two endings)`);
  // A heatmap cell click selects its account and worst case.
  const cell = page.locator("#heatmap tbody tr:last-child td.oc").first();
  const cellUser = await cell.getAttribute("data-user"), cellCase = await cell.getAttribute("data-case");
  await cell.click();
  assert.equal(await page.locator("#p-user").inputValue(), cellUser);
  assert.equal(await page.locator("#p-case").inputValue(), `${cellCase}|at rest`);
  const cellRow = cov.outcomes.find((r) => r.userId === cellUser && r.caseId === cellCase && r.row === "at rest");
  assert.deepEqual(await visibleBoards(), [`board-${cellRow.board}`]);
  ok("a heatmap cell click opens that account's board");

  await page.close();
}

// ---- Scripts off: the static tables render, the script-drawn parts stay empty.
{
  const context = await browser.newContext({ javaScriptEnabled: false });
  const page = await context.newPage();
  await page.goto(url);
  if (rep) {
    assert.equal(await page.locator("#groups-body tr").count(), rep.groups.length);
    assert.equal(await page.locator("#groups-count").textContent(), "");
    assert.ok((await page.locator("p.headline").textContent()).length > 0);
  }
  assert.equal(await page.locator("#outcomes-body tr").count(), 0);
  assert.equal(await page.locator("#outcomes-count").textContent(), "");
  assert.ok((await page.locator("h2", { hasText: "Policies" }).count()) >= 1);
  assert.equal(await page.locator("table tr").count() > cov.policies.length, true);
  assert.equal(await page.locator("#f-policy option").count(), 1);
  const ov = cov.overview;
  assert.equal((await page.locator("#ov-headline .big").textContent()).trim(), `${ov.headline.symbol} ${ov.headline.big}`);
  assert.equal(await page.locator("#ov-users article.card").count(), ov.users.length);
  assert.equal(await page.locator("#heatmap tbody tr").count(), ov.heatmap.rows.length);
  assert.equal(await page.locator("#ov-heatmap ul.legend li").count(), ov.heatmap.legend.length);
  assert.deepEqual(await page.locator("#boards .board:not([hidden])").evaluateAll((els) => els.map((e) => e.id)), ["board-0"]);
  assert.equal(await page.locator("#board-0 circle.peg").count(), ov.pachinko.boards[0].pegs.length);
  assert.equal(await page.locator("#p-caption").textContent(), "");
  ok(`with scripts off the overview's static parts render (headline, ${ov.users.length} cards, heatmap, legend, the worst board)`);
  ok(`with scripts off the static tables render (${rep ? rep.groups.length + " group rows, the headline, " : ""}the policies); nothing is drawn by script`);
  await context.close();
}

await browser.close();
if (problems.length) {
  console.error("page problems:\n" + problems.join("\n"));
  process.exit(1);
}
console.log(`${passed} checks passed; ${nothingRequiredRows} nothing-required rows seen`);
// The caller sums this across pages: at least one page must exercise the filter on real rows.
fs.appendFileSync(process.env.E2E_TALLY || "/dev/null", `${nothingRequiredRows}\n`);
