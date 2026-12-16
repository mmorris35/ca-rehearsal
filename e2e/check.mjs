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
// Report paging design v4, C1: the page carries each account class's rows once (for the account that
// stands for the class) and expands them for every member. The checks below expect what the page
// shows, so the same expansion is applied here.
if (cov.classes) {
  const members = new Map(cov.classes.map((c) => [c.rep, c.members]));
  assert.ok(cov.outcomes.every((r) => members.has(r.userId)), "every class row names its class's account");
  cov.outcomes = cov.outcomes.flatMap((r) =>
    members.get(r.userId).map((m) => ({ ...r, userId: m.userId, user: m.user, name: m.name, account: m.account })));
}
if (rep) {
  const reportJson = JSON.parse(fs.readFileSync(path.join(path.dirname(file), "report.json"), "utf8"));
  assert.deepEqual(rep, reportJson, "the embed equals report.json");
}

// Screenshots (E2E_SHOTS) are named by the page's folder: rehearsal or replay.
const shotPrefix = path.basename(path.dirname(file));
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

  // ---- The tabs: Fixes is selected on load and is the only visible panel; each tab shows its
  // panel and hides the others; arrow keys move the selection; the order is the library's.
  const TABS = ["fixes", "before-after", "people", "policies", "pachinko", "details"];
  const visiblePanels = () => page.locator("section.panel:not([hidden])").evaluateAll((els) => els.map((e) => e.id));
  const selectedTab = () => page.locator("[role=tab][aria-selected=true]").evaluateAll((els) => els.map((e) => e.id));
  assert.ok(await page.locator("[role=tablist]").isVisible(), "the tab bar is shown with scripts on");
  assert.deepEqual(await page.locator("[role=tab]").evaluateAll((els) => els.map((e) => e.id)), TABS.map((t) => `tab-${t}`));
  assert.deepEqual(await selectedTab(), ["tab-fixes"]);
  assert.deepEqual(await visiblePanels(), ["panel-fixes"]);
  assert.ok(await page.locator("#fx-verdict .big").isVisible(), "the verdict is on screen");
  ok("Fixes is selected on load and is the only visible panel");
  for (const t of TABS) {
    await page.click(`#tab-${t}`);
    assert.deepEqual(await selectedTab(), [`tab-${t}`]);
    assert.deepEqual(await visiblePanels(), [`panel-${t}`]);
    if (process.env.E2E_SHOTS && rep) {
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.screenshot({ path: path.join(process.env.E2E_SHOTS, `${shotPrefix}-${TABS.indexOf(t) + 1}-${t}-1280.png`), fullPage: true });
    }
  }
  ok("each tab shows its own panel and hides the other five");
  await page.click("#tab-fixes");
  await page.focus("#tab-fixes");
  await page.keyboard.press("ArrowRight");
  assert.deepEqual(await selectedTab(), ["tab-before-after"]);
  assert.deepEqual(await visiblePanels(), ["panel-before-after"]);
  assert.equal(await page.evaluate(() => document.activeElement.id), "tab-before-after");
  await page.keyboard.press("ArrowLeft");
  await page.keyboard.press("ArrowLeft");
  assert.deepEqual(await selectedTab(), ["tab-details"], "ArrowLeft wraps round");
  await page.keyboard.press("Home");
  assert.deepEqual(await selectedTab(), ["tab-fixes"]);
  await page.keyboard.press("End");
  assert.deepEqual(await selectedTab(), ["tab-details"]);
  ok("arrow keys, Home and End move the selection and the focus between tabs");
  // The Fixes tab prints the library's verdict and one item per fix-list entry; the Policies tab
  // has one row per report-only policy. Every expected value is the embedded overview's.
  const fx = cov.overview.fixes;
  assert.equal((await page.locator("#fx-verdict .big").textContent()).trim(), `${fx.symbol} ${fx.verdict}`);
  if (rep) { assert.equal((await page.locator("#fx-prompt").textContent()).trim(), fx.prompt, "the prompt line is the library's"); }
  assert.equal(await page.locator("#fx-list > ol > li.fixitem.fix-first:not(.prompt-only)").count(), fx.fixFirstItems);
  assert.equal(await page.locator("#fx-list > ol > li.fixitem.prompt-only").count(), fx.promptOnlyItems);
  assert.equal(await page.locator("#fx-list > ol > li.fixitem").count(), fx.items.length);
  assert.equal(await page.locator("#fx-who tbody tr:not(.else)").count(), fx.who.length);
  if (fx.items.length) {
    const firstPeople = await page.locator("#fx-list > ol > li.fixitem").first().locator("ul.who li").allTextContents();
    assert.deepEqual(firstPeople, fx.items[0].people.map((p) => `${p.userName}: ${p.text}`));
  }
  assert.equal(await page.locator("#pol-table tbody tr").count(), cov.overview.policies.length);
  if (rep) { assert.equal(cov.overview.policies.length, rep.policies.length, "one Policies row per report-only policy"); }
  ok(`Fixes prints the library's verdict, ${fx.items.length} items and ${fx.who.length} people; Policies has ${cov.overview.policies.length} rows`);
  // ---- Before / After: every row, ending and count was written by the library
  // (cov.overview.beforeAfter, one row per observed path in report.json); the person filter and
  // the no-change toggle only hide rows.
  const ba = cov.overview.beforeAfter, pp = cov.overview.people;
  if (rep && ba.rows.length === 0) {
    await page.click("#tab-before-after");
    assert.equal(await page.locator("#ba-table").count(), 0, "no table without observed paths");
    assert.ok((await page.locator("#ba-summary").textContent()).includes("no paths to compare"));
    ok("Before / After without sign-ins: the sentence says so and there is no table");
  }
  if (rep && ba.rows.length > 0) {
    await page.click("#tab-before-after");
    assert.equal(await page.locator("#ba-body tr.path").count(), ba.rows.length);
    assert.equal(ba.rows.length, rep.paths.length, "one row per observed path");
    const visibleRows = () => page.locator("#ba-body tr.path:not(.hide)").evaluateAll((els) => els.map((e) => e.getAttribute("data-user")));
    assert.equal((await visibleRows()).length, ba.changedRows, "only the changed rows until asked");
    assert.ok(ba.noChangeRows > 0, "the fixture has paths that do not change");
    await page.check("#ba-all");
    assert.equal((await visibleRows()).length, ba.rows.length);
    const who = ba.people[0][0];
    await page.selectOption("#ba-person", who);
    const shown = await visibleRows();
    assert.ok(shown.length > 0 && shown.every((u) => u === who), "only that person's rows");
    assert.equal(shown.length, ba.rows.filter((r) => r.userId === who).length);
    await page.selectOption("#ba-person", "");
    await page.uncheck("#ba-all");
    assert.equal((await visibleRows()).length, ba.changedRows);
    const cells = await page.locator("#ba-body tr.path").first().locator("td").allTextContents();
    assert.equal(cells[4].trim(), `${ba.rows[0].today.symbol} ${ba.rows[0].today.text}`);
    assert.equal(cells[5].trim(), `${ba.rows[0].withOn.symbol} ${ba.rows[0].withOn.text}`);
    assert.equal((await page.locator("#ba-nochange").textContent()).trim(), ba.noChangeText);
    ok(`Before / After: ${ba.rows.length} path rows, ${ba.changedRows} changed shown first; the toggle and the person filter only hide rows`);

  }
  // ---- People: one section per person and two endings per tile were written by the library
  // (cov.overview.people); the picker shows one section, the switch shows one ending.
  if (rep && pp.persons.some((p) => p.tiles.length > 0)) {
    await page.click("#tab-people");
    const visiblePersons = () => page.locator("#panel-people section.person:not([hidden])").evaluateAll((els) => els.map((e) => e.getAttribute("data-user")));
    assert.equal(await page.locator("#panel-people section.person").count(), pp.persons.length);
    assert.deepEqual(await visiblePersons(), [pp.persons[0].userId]);
    const withTiles = pp.persons.find((p) => p.tiles.length > 0);
    await page.selectOption("#pp-person", withTiles.userId);
    assert.deepEqual(await visiblePersons(), [withTiles.userId]);
    const sec = page.locator(`#panel-people section.person[data-user="${withTiles.userId}"]`);
    assert.equal(await sec.locator("li.tile").count(), withTiles.tiles.length);
    assert.ok(await sec.locator("li.tile .today").first().isVisible());
    assert.equal(await sec.locator("li.tile .withon").first().isVisible(), false);
    assert.ok((await sec.locator("li.tile .today").first().textContent()).includes(withTiles.tiles[0].today.text));
    await page.check("#pp-on");
    assert.equal(await sec.locator("li.tile .today").first().isVisible(), false);
    assert.ok(await sec.locator("li.tile .withon").first().isVisible());
    assert.ok((await sec.locator("li.tile .withon").first().textContent()).includes(withTiles.tiles[0].withOn.text));
    await page.uncheck("#pp-on");
    const none = pp.persons.find((p) => p.tiles.length === 0);
    if (none) {
      await page.selectOption("#pp-person", none.userId);
      assert.deepEqual(await visiblePersons(), [none.userId]);
      assert.ok((await page.locator(`#panel-people section.person[data-user="${none.userId}"] p.none`).textContent()).includes("No sign-ins in the window"));
      assert.equal(await page.locator(`#panel-people section.person[data-user="${none.userId}"] li.tile`).count(), 0);
    }
    ok(`People: ${pp.persons.length} people, ${withTiles.tiles.length} tiles for the first with sign-ins; the picker and the switch only show and hide`);
  }

  // The table checks below act on the Details tab.
  await page.click("#tab-details");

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
  await page.click("#tab-pachinko");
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
  // A heatmap cell click (on the Details tab) selects its account and worst case, and opens the
  // Pachinko tab.
  await page.click("#tab-details");
  const cell = page.locator("#heatmap tbody tr:last-child td.oc").first();
  const cellUser = await cell.getAttribute("data-user"), cellCase = await cell.getAttribute("data-case");
  await cell.click();
  assert.deepEqual(await selectedTab(), ["tab-pachinko"]);
  assert.deepEqual(await visiblePanels(), ["panel-pachinko"]);
  assert.equal(await page.locator("#p-user").inputValue(), cellUser);
  assert.equal(await page.locator("#p-case").inputValue(), `${cellCase}|at rest`);
  const cellRow = cov.outcomes.find((r) => r.userId === cellUser && r.caseId === cellCase && r.row === "at rest");
  assert.deepEqual(await visibleBoards(), [`board-${cellRow.board}`]);
  ok("a heatmap cell click opens the Pachinko tab on that account's board");

  await page.close();
}

// ---- Scripts off: the static tables render, the script-drawn parts stay empty.
{
  const context = await browser.newContext({ javaScriptEnabled: false });
  const page = await context.newPage();
  await page.goto(url);
  assert.equal(await page.locator("[role=tablist]").isVisible(), false, "the tab bar is hidden without scripts");
  const panels = await page.locator("section.panel").evaluateAll((els) => els.map((e) => [e.id, !e.hidden, e.querySelector("h2.panel-title").textContent]));
  assert.deepEqual(panels, [
    ["panel-fixes", true, "Fixes"], ["panel-before-after", true, "Before / After"], ["panel-people", true, "People"],
    ["panel-policies", true, "Policies"], ["panel-pachinko", true, "Pachinko"], ["panel-details", true, "Details"],
  ]);
  for (const id of ["#panel-fixes", "#panel-before-after", "#panel-people", "#panel-policies", "#panel-pachinko", "#panel-details"]) {
    assert.ok(await page.locator(id).isVisible(), `${id} visible with scripts off`);
  }
  if (process.env.E2E_SHOTS && rep) {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.screenshot({ path: path.join(process.env.E2E_SHOTS, `${shotPrefix}-0-no-script-all-tabs-1280.png`), fullPage: true });
  }
  if (rep && cov.overview.beforeAfter.rows.length > 0) {
    const ba = cov.overview.beforeAfter, pp = cov.overview.people;
    assert.equal(await page.locator("#ba-body tr.path").count(), ba.rows.length);
    assert.equal(await page.locator("#ba-body tr.path.hide").count(), 0, "no row is hidden without scripts");
    assert.equal(await page.locator("#panel-people section.person:not([hidden])").count(), pp.persons.length);
    assert.ok(await page.locator("#panel-people li.tile .today").first().isVisible());
    assert.ok(await page.locator("#panel-people li.tile .withon").first().isVisible(), "both endings show without scripts");
  }
  ok("with scripts off every tab's content is on the page, in order, under its plain heading");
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
