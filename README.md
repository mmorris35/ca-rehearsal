# ca-rehearsal

Read-only Microsoft Entra Conditional Access rehearsal: groups report-only would-block sign-ins by cause and fix, and maps policy coverage per account.

Status: early. The matcher, the coverage view (v0.2), its read-only command line and the rehearsal view (P3) are in place.

## What it will do

- **Rehearsal:** for a report-only policy, group the sign-ins it would block or challenge by cause, with a suggested fix and an outcome kind (intended, or fix first). The headline says whether the policy is ready to enforce, with three counts: days of data, unexplained groups and fix-first groups.
- **Coverage:** for every account, what the enabled policies require across device, platform, client and network cases. Accounts that meet nothing are listed first. Honoured exclusions are listed by object id. What the tool does not evaluate is printed in every report and is never counted as covered.

It signs in as you with read-only delegated permissions (no app registration needed), writes a local report, and sends nothing anywhere else.

## Matcher

The matcher reads Graph `conditionalAccessPolicy` JSON and answers two questions:

- per policy, does it require MFA on every sign-in (`requires_mfa_on_every_sign_in`);
- per sign-in case, which policies apply and what they require together (`evaluate`): blocked, MFA
  and a device control, MFA only, a device control only, nothing, or not evaluated. Alongside the
  requirement, `can_be_met` says whether the case can meet it: yes, no (naming the policy, the
  control and why), or unknown (naming the case input that is missing).

`evaluate` takes an `EvaluateOptions`, which holds caller-supplied data such as application suite
membership. The library holds no suite contents. The case may carry the device's `joinType`, and the
account may carry its `homeTenantId`.

When `can_be_met` is no, `alternative` says whether another requirement the policies accept can be
met by the case (naming it), is undecided, or that no other accepted control is available. The case
may carry a `browser` family (`microsoft`, `listedOther`, `unlisted`), which decides device controls
through a browser as the supported-browsers table allows; without it they stay unknown. A case with
`locationKindOnly` gives a network kind but no named location id, so a policy that names a specific
named location stays not evaluated for it.

A condition it does not evaluate is reported by its member path and never counted as covered. The
evaluated members are listed in `data/evaluated_conditions.json`; test vectors are in `vectors/`.
Sources and decisions: [docs/p2-notes.md](docs/p2-notes.md).

## v0.2: coverage

v0.2 maps every user against every Conditional Access policy. For each user and each policy it says whether the user is in scope and through which path (directly, through a group, or through a role), or excluded and through which path. A role the user can only activate counts only while it is active, and the report shows that separately. For every user and every sign-in case it shows the combined outcome and the policies that produce it. Conditional Access applies all matching policies together, and the trace says so. For every pair, the trace lists every policy: the ones that applied, and for the ones that did not, why not. Cells that could not be read are marked "not evaluated", never guessed. Disabled accounts are listed but not counted. Workload identities (service principals) are out of scope for v0.2. v0.2 had no "ready to enforce" answer; the rehearsal view below adds it from sign-in data. The output folder holds every user's sign-in name and group memberships: treat it as sensitive directory data.

The caller builds a `TenantSnapshot` (policies, named locations, users, the memberships of every
group a policy names, active and eligible role assignments, whether each read is complete, partial
or unavailable, and the operator's exception list) and calls `coverage`. The sign-in cases come from
`data/cases.toml`; the default file gives 39 cases. `report` builds the matrix CSV, the outcomes CSV,
the traces JSON, the report JSON and a self-contained HTML report as strings; the library writes no
files. Sources and decisions: [docs/p4-notes.md](docs/p4-notes.md).

## Rehearsal view: is a report-only policy ready to enforce?

The rehearsal view reads the sign-ins of the last days (`data/rehearsal.json`: a 7-day window) with
the Conditional Access result of every policy on each sign-in, and keeps the sign-ins that a
policy in **report-only** mode would have blocked (`reportOnlyFailure`) or challenged
(`reportOnlyInterrupted`). `reportOnlySuccess` and `reportOnlyNotApplied` never count. Microsoft
Graph returns those results only with the request header `Prefer: include-unknown-enum-members`;
the tool always sends it, and a snapshot whose results hold `unknownFutureValue` is refused by
name as "fetched without the header", never read as clean.

The sign-ins are grouped by what they share: policy, user, application, client app used,
interactive or not, device (compliant, managed, trust type, operating system), the compliant
network, sign-in risk level, user risk level and the named-location result. Two sign-ins that
differ in any one of those land in two groups; identical ones merge with a count. A column that
Microsoft's documentation did not confirm at build time is shown as **not read** in every report,
never guessed; today those are the compliant network and the named-location result
(`data/signin_fields.json` says which, and why). The v1.0 sign-ins read lists interactive user
sign-ins; non-interactive, service principal and managed identity sign-ins are not read yet.

Each group gets a cause and a suggested fix from the data table `data/causes.toml`: a predicate
over the group key, the cause text, the fix text and an outcome kind, **intended** (the block is
the goal, such as a legacy client) or **fix-first** (a real user or workload stays blocked until it
is fixed, such as an unmanaged device). Adding a cause is adding a row; no code changes. A group
no row matches is **unexplained**. A group two or more rows match is **ambiguous**: every match
is listed, none is picked by its place in the file. Both count against the headline.

The headline is printed every time, with its three counts:

```
ready to enforce: no (days of data 8 of minimum 7, unexplained or ambiguous groups 1, fix-first groups 3)
```

It says **yes** only with at least the minimum days of data (first to last sign-in, inclusive),
zero unexplained or ambiguous groups and zero fix-first groups. A sign-ins read that was not
complete (capped, throttled, refused) makes it **not decided**. Every report-only policy is listed
with its group count, so a policy that would have blocked nothing reads as ready at a glance.

**Test it on your own tenant.** Create a Conditional Access policy in **report-only** mode (the
state `enabledForReportingButNotEnforced`; in the admin center, "Report-only"). Wait for sign-ins
to accumulate, a week if you can. Run `ca-rehearsal coverage --out <folder>`: it signs in as you
with read-only permissions (`AuditLog.Read.All` is the one the sign-ins read needs), reads the
sign-ins and the policies, and writes `groups.csv`, `report.json` and `report.html` beside the
coverage files. Nothing enforces anything: the tool makes GET requests only, and the policy stays
in report-only mode until you change it yourself. Sources and decisions:
[docs/p3-notes.md](docs/p3-notes.md).

## Command line

`ca-rehearsal` is the read-only command-line tool for the coverage report. Build it with
`cargo build --release`; the binary is `target/release/ca-rehearsal`.

**No app registration is needed.** You sign in with your own work account, in a browser on the
same computer. The tool signs in through Microsoft's own public client, **Microsoft Graph Command
Line Tools** (the app Microsoft Graph PowerShell signs in with), so nothing is registered in your
tenant or anywhere else for this tool. The sign-in and consent pages name Microsoft Graph Command
Line Tools, not this tool. This tool is not made, reviewed or endorsed by Microsoft; it only signs
in the way Microsoft Graph PowerShell does.

It asks for exactly these delegated, read-only Microsoft Graph permissions (the list is data, in
[data/sign_in.json](data/sign_in.json)):

- `Policy.Read.All`: Conditional Access policies, named locations and authentication strengths.
- `User.Read.All`: users (id, display name, sign-in name, userType, externalUserState,
  accountEnabled). The basic-profile permission does not include the last three.
- `GroupMember.Read.All`: the name and the transitive and direct members of every group a policy
  names.
- `RoleManagement.Read.Directory`: role names, and active and eligible directory role
  assignments.

It writes nothing to your tenant: it makes only GET requests to Graph, and it sends nothing
anywhere but Microsoft's sign-in service and Microsoft Graph for the cloud you pick.

```
ca-rehearsal coverage --out <folder> [--tenant <tenant>] [--cloud <cloud>] [--device-code]
                      [--client-id <id>] [--exceptions <file>] [--force]
ca-rehearsal replay <snapshot-folder> --out <folder> [--exceptions <file>] [--force]
```

**Consent, and what it leaves behind.** These permissions need an administrator's consent. At the
first sign-in, the consent page lists whatever has not been granted yet. If you are not an
administrator, the tool stops with one line saying an administrator's consent is needed. An
administrator can then consent once, either for themselves or, by ticking the box to consent on
behalf of the organization, for everyone. Be aware of what that grant is:

- It is granted to Microsoft Graph Command Line Tools, not to this tool. Anything else that signs
  in with that client, Microsoft Graph PowerShell in particular, can use the same permissions for
  any user it covers.
- A grant for the organization applies to every user in the tenant.
- It stays in place after you stop using this tool, until someone revokes it.

To review or revoke it: in the Microsoft Entra admin center (as at least a Cloud Application
Administrator), go to **Entra ID** > **Enterprise apps** > **All applications**, select **Microsoft
Graph Command Line Tools**, then **Permissions**. The **Admin consent** tab lists grants for the
whole organization, which you can revoke there. The **User consent** tab lists grants for single
users; the portal can't revoke those, but Microsoft Graph or PowerShell can (see Microsoft's
"Review permissions granted to enterprise applications"). If your organization prefers
the grant not to be shared, use `--client-id` (below).

**Sign-in.** By default the tool signs in with a browser on the same computer (the authorization
code flow with PKCE). It prints an address to open, and the browser comes back to
`http://localhost` on a port the tool listens on for that one sign-in, on both `127.0.0.1` and
`[::1]`. Microsoft's documentation does not list the redirect addresses that Microsoft Graph
Command Line Tools accepts. If the browser shows an error about the reply address
(`AADSTS50011`), run again with `--device-code`. That flow prints a code to enter at Microsoft's
device sign-in page. Microsoft recommends that tenants block the device code flow with Conditional
Access, and if yours does, the tool says so once and stops. `--browser` is still accepted but has
no effect. `--tenant` takes your tenant id or domain name (default `organizations`). `--cloud`
picks the cloud: `worldwide` (default), `usGovernmentL4`, `usGovernmentL5` or `china`. Each
cloud's login and Graph hosts are data in [data/clouds.json](data/clouds.json).

**When sign-in is refused.** The tool never retries a refused sign-in. It prints one line and exits
non-zero:

- *needs an administrator's consent* (`AADSTS65001`, `AADSTS90094` or `AADSTS90095`): an
  administrator consents once (see above), or you use `--client-id`;
- *your organization blocks Microsoft Graph Command Line Tools* (`AADSTS7000112` or `AADSTS70001`:
  the app is disabled in your tenant; `AADSTS50105`: you are not assigned to it): use
  `--client-id` with your own registration, or ask an administrator;
- *Conditional Access blocked this sign-in* (`AADSTS53003`).

**Your own app registration (`--client-id`).** Only for organizations that block Microsoft's
client, or that don't want to share its grant. Register a public client app (delegated, read-only,
no secret) and pass its id:

1. In the Microsoft Entra admin center, open App registrations and select New registration. Pick
   "Accounts in this organizational directory only".
2. Under Authentication, add the platform "Mobile and desktop applications" with the redirect URI
   `http://localhost` (for the browser sign-in), and set "Allow public client flows" to Yes (for
   `--device-code`).
3. Under API permissions, add the Microsoft Graph **delegated** permissions listed above, and have
   an administrator grant consent. Add no application permissions, and create no client secret or
   certificate.
4. Pass the Application (client) ID as `--client-id` and the Directory (tenant) ID as `--tenant`.

**Your role.** A delegated read also needs a directory role. The least-privileged built-in role the
docs list for all of these reads is **Security Reader**. The docs list it for reading Conditional
Access policies and named locations, authentication strengths, and role assignment and
eligibility schedules. (Global Reader is listed for most of them, but not for authentication
strengths.) A read the role or the permissions do not allow comes back 403. It is marked
unavailable, never guessed, and its line names the permission the read needs.

**What it reads.** Every list is read in full by following `@odata.nextLink`, up to a page cap; a
429 or 503 is retried after Retry-After a bounded number of times. Both limits are in
[data/cli_limits.json](data/cli_limits.json). A read that hits the cap or stays throttled is marked
partial; a 403 or 404 is marked unavailable; the report says which cells that leaves not
evaluated. Group members that are not users (devices, service principals) are dropped and counted.
A role held through a group is not evaluated: the docs don't confirm that Conditional Access
counts it as active. Eligible role assignments are matched to users by their principal id. An
eligibility whose principal is not one of the users read (a group: service principals can't be
eligible) is not counted as a user's role. It is counted in the report notes, and the activated
rows that may depend on it are not evaluated.

**Cases.** The sign-in cases come from your tenant: one case set per named location (naming its id,
and for a country location its countries), one from outside every named location, and the
compliant network cases, each with the device, platform and client dimensions of
[data/cases.toml](data/cases.toml). The case count is in the report header; `maxCases` in
`data/cli_limits.json` caps it, with a message when a tenant passes it.

**What it writes.** In the folder you name with `--out` (refused if it exists and is not empty,
unless `--force`; on Unix created mode 0700, every file 0600): `snapshot.json` (every raw read
with its status, for an offline replay), `groups.csv` and `report.json` (the rehearsal view),
`matrix.csv`, `outcomes.csv`, `traces.json` and `report.html` (both views). It prints the folder, the rehearsal headline ("ready to enforce" with its counts), a
one-line coverage summary (users, policies, cases, not-evaluated cells, bin counts), and one line
per read that was not complete. `--exceptions` names a local file
of object ids you mark as intended exceptions (one per line, `#` for comments), in both modes.
`replay` re-runs the analysis from a `snapshot.json` with no network.

**What it does not do.** It is read-only: it makes only GET requests to Graph. It sends the token
only to the chosen cloud's Graph host, over https, matched exactly (sign-in requests go only to that
cloud's login host); a nextLink to any other host
is refused, and the read is marked partial. It follows no redirects. It sends nothing anywhere
else: no telemetry. It stores no secret and writes no token to disk; errors name the HTTP status
and the Graph error code only. The output folder holds every user's sign-in name and group
memberships: treat it as sensitive directory data.

Sources and decisions: [docs/p5a-notes.md](docs/p5a-notes.md),
[docs/p5b-notes.md](docs/p5b-notes.md) and [docs/p3-notes.md](docs/p3-notes.md).

## Reading the report

report.html is one self-contained page: no server, no network, nothing loaded from outside it,
and it displays only. Every number, outcome, cause and count on it was computed by the library;
the page's script filters, sorts and expands those rows and never derives a value. A
Content-Security-Policy pins the one inline script and the one inline style by hash. With
scripts off, the static tables still render, and the CSV files hold every row.

A large tenant's report is split into pages (over `maxPageBytes` in `data/cli_limits.json`, 8 MB):
open report.html as always. It holds every tab but the rows; the Details tab ends with an index of
`details/class-NNN.html` pages, one per class of accounts with the same outcome in every case, each
holding that class's rows, traces and Pachinko boards. A heatmap cell links to its class page's
board. Every page is self-contained under the same policy and links to the others with plain links.
The HTML can't filter across classes; the CSV files hold every row. `outcomes.csv` is one row per
class and case (`account-classes.csv` names the members); `--expand-outcomes` writes one row per
account. Hand off the whole folder, `details/` included.

The page is six tabs. With scripts off there are no tabs: every section is on the page in
order under its own heading. The keyboard works on the tab bar (arrow keys, Home, End).

- **Fixes** (opens first): one sentence says how many people would lose access (be blocked,
  including blocks the tool cannot explain) when the report-only policies are turned on, and
  how many things to do first. A second sentence says how many people would only get a new
  sign-in prompt (MFA or device check); nobody is counted in both. Under them, the to-do list:
  each fix once, with why it is needed, which policy it belongs to, and every person, app and
  device it unblocks. Fixes that unblock someone come first, then fixes that only remove a
  prompt. Patterns the tool cannot explain are "needs a look" items; blocks that are the point
  of the policy come last as "intended". Then **Who is affected**, each
  person once with their item numbers, and a last row for everyone else. The sentence under the
  verdict says which sign-in fields could not be read.
- **Before / After**: one sentence says how many sign-in paths change for how many people when
  the report-only policies are turned on, and how many of those become a lock-out. Under it, one
  row per sign-in path people actually used (one person, one kind of device, one app, one
  client), with **Today** and **With the report-only policies on** side by side and the fix from
  the Details tables. Rows that change come first; the rows that do not change are counted
  ("3 paths do not change: 2 people see no change", counting each person once) and shown on
  request. A filter narrows the table to one person. When the sign-ins on one path end
  differently (one risky, one not; one compliant device, one not), the row says "mixed" with the
  count per ending and which field decides, never one ending for all. Which policies applied to
  a sign-in comes from the sign-in log; what they add up to comes from the same combination
  the coverage tables use. People with no sign-ins in the window are counted under the table
  and nothing is said about them.
- **People**: pick a person and see one tile per way they sign in (device and app). Green:
  signs in fine. Yellow: asked for MFA or a device check. Red: blocked or cannot be met, with the
  fix. Grey: the tool can't tell, and the tile says which policy or unread field it depends on.
  "Sometimes" marks a path whose sign-ins end differently; the tile shows the worst case. A
  switch shows the same tiles with the report-only policies on. A person with no sign-ins in
  the window says so and is never shown green.
- **Policies**: one row per report-only policy, as if that one policy alone were turned on:
  how many sign-ins it would block or send to MFA and how many people, and of those how many
  are intended, need a fix first, or need a look. A person hit by two policies is in both
  rows; the rows are never added up. There are no switches and no combinations.
- **Pachinko**: pick an account and a case; the sign-in drops down a rail through one peg per
  policy and lands in two endings, today's and with the report-only policies on. Unchanged.
- **Details**: everything the page showed before the tabs, unchanged: the headline card, the
  per-account cards, the coverage heatmap, and every table below.

The Details tab opens with an **overview** meant to be read in a minute, above the tables:

- **Ready to enforce?** One large yes, no or not decided, then the counts as sentences: how
  many days of sign-ins there are against the minimum, how many groups have no single cause,
  how many need a fix first, and how many are the blocks and challenges you intended.
- **Who would be blocked, and how to fix it**: one card per account that a report-only policy
  would have blocked or challenged, the most affected first. Each line is one app on one kind
  of device, with the policy, how often it would block or challenge, the cause and the fix from
  `data/causes.toml`.
- **Coverage by account and kind of sign-in**: a heatmap of enabled accounts (rows) against
  kinds of sign-in (columns: device state and client kind). Each cell is the weakest at-rest
  outcome over that column's cases, coloured and labelled; a legend sits above it. "Required,
  but this case cannot meet it" and "nothing required" are the loudest, and the weakest rows
  come first. Click a cell (or press Enter on it) to open its Pachinko board.
- **Pachinko**: pick an account and a case. The sign-in drops down a rail through one peg per
  policy, on or report-only, each marked applies, does not apply or not evaluated with the
  reason. It lands in two endings: the outcome as enforced today, and the outcome if the
  report-only policies were turned on. Every board is drawn by the library; the page embeds
  the weakest 400 at most and says how many it holds. With scripts off, the weakest board shows.

Below the overview, the tables:

- **Headline and counts**: the readiness verdict as the command line prints it, the days of data,
  and the groups by explanation (unexplained or ambiguous, fix-first, intended).
- **Report-only policies**: one line per policy, with its groups and would-block and
  would-challenge counts.
- **Groups**: one row per would-block or would-challenge group (the same rows as groups.csv).
  Filter by policy, user or explanation; click a column to sort; click a row to open it as a
  name/value list.
- **Users x cases**: one row per user and case (outcomes.csv). Filter by outcome, policy, user
  or "required, but this case cannot meet it"; click a column to sort; click a row to open its
  trace: every policy's scope and result for that sign-in, then the combined outcome.
- **Users x policies**: one row per user and policy cell (matrix.csv), filtered by the same
  user and policy fields and by cell state.

`e2e/run.sh` opens both fixture reports headless from `file://` (Playwright and Chromium
installed inside `e2e/`), scripts on and off, checks the tabs (the default, show and hide,
arrow keys, everything visible without scripts) and compares every visible count to the
embedded data; `tests/report_ui.rs` checks the policy hashes, the inert embeds and the
display-only script, and `tests/tabs.rs` the fix list, the verdict, the Policies rows and the
moved sections (byte for byte against main 0392c4e5), each against a mutant.

## Neutral-name gate

CI refuses a fixed list of names in the tree, the commit messages and the pull request text (`ci/neutral_names.py`). The list is stored as SHA-256 hashes in `ci/denylist.sha256`. That keeps the names out of the plain text; it is not secret, because a short word is easy to recover from its hash.

## License

MIT. See [LICENSE](LICENSE).
