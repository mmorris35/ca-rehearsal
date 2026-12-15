# P3 notes: the rehearsal view

This note records where every rule of the rehearsal view comes from, what Microsoft's
documentation confirmed at build time and what it did not, the decisions taken where it was
silent, the mutants the twins kill, and what is still open. Every such rule in `src/rehearsal.rs`,
`src/causes.rs` and `src/bin/ca-rehearsal/graph.rs` carries a
`// doc: <library id> | <query> | <paraphrase>` comment that points back to one of the calls
below.

## What was built

Library (pure, no I/O):

- `rehearsal::rehearsal(sign_ins, sign_ins_read, policies, causes, fields, minimum_days)`: from
  the sign-ins as Graph returned them (JSON values) and the policies read, the groups of sign-ins
  a report-only policy would have blocked (`reportOnlyFailure`) or challenged
  (`reportOnlyInterrupted`), each with its key, counts, first and last time, and explanation; the
  report-only policies with their group counts; the columns not read; and the headline
  (`Readiness`: verdict yes / no / not decided, days of data, minimum days, unexplained or
  ambiguous groups, fix-first groups, intended groups, the read status).
- `rehearsal::GroupKey`: policy (id and name), user (id and sign-in name), app (id and name),
  `clientAppUsed`, interactive or not, device (compliant, managed, trust type, operating system),
  compliant network, sign-in risk level, user risk level, named-location result. The last four
  are `Column`: `Read(text)` or `NotRead`, decided by `data/signin_fields.json`.
- `rehearsal::RehearsalError::UnknownFutureValue`: a result of `unknownFutureValue` anywhere in
  the window refuses the whole window by name ("fetched without the Prefer:
  include-unknown-enum-members header").
- `causes`: the reader of `data/causes.toml` (`[[cause]]` rows: `id`, `outcome`, `cause`, `fix`,
  `when.<field>` lines) and `Cause::matches`. `causes::PREDICATE_FIELDS` is the one list of fields
  a predicate may name; `GroupKey::field` answers for the same names.
- `rehearsal::explain`: every row is tried; zero matches is `Unexplained`, one is `Cause`, two or
  more is `Ambiguous { matches }` listed by id. The file's order plays no part.
- `report::groups_csv`, `report::rehearsal_json`, `report::rehearsal_html_section`,
  `report::report_html_with_rehearsal` (the rehearsal section first, then the coverage report, in
  one `report.html`). Every CSV cell goes through the existing formula guard; every HTML string
  through the existing escape.
- `SCHEMA_VERSION` is now 2 (the rehearsal report, `report.json` and `groups.csv`, is new). The
  pinned coverage report fixture carries the new number; nothing else in it changed.
- Data: `data/causes.toml` (three rows), `data/signin_fields.json` (the four optional columns and
  whether each is read), `data/rehearsal.json` (`windowDays` 7, `minimumDays` 7).

Binary (`src/bin/ca-rehearsal/`):

- `graph.rs`: the `signIns` read, `GET /auditLogs/signIns?$filter=createdDateTime ge <window
  start>` on v1.0, always with `Prefer: include-unknown-enum-members`; `read_all` and `GraphApi`
  take the per-read header; `Transport::get` takes it too; `Clock::now_unix_seconds` gives the
  window start (`window_start`, `sign_ins_path`).
- `build::sign_ins`: the sign-ins of the read with its status (missing read: unavailable).
- `app::analyse` returns both views. A sign-ins read that is missing or not complete gives
  "not decided", never an error; a hidden result gives `CliError::Rehearsal` (exit 1, after
  `snapshot.json` is written). `write_outputs` adds `groups.csv` and `report.json`, and prints
  the headline before the coverage summary.
- `data/sign_in.json`: `AuditLog.Read.All` for the `signIns` read.
- Tests: `tests/rehearsal.rs` (14), four new tests in `src/bin/ca-rehearsal/tests.rs`, one new
  end-to-end test in `tests/cli.rs` against the committed fixture
  `tests/fixtures/rehearsal-snapshot/snapshot.json` and the goldens
  `tests/fixtures/rehearsal-groups.csv` and `tests/fixtures/rehearsal-report.json`.

No crate was added. The snapshot format version is unchanged (the new read is additive; an older
snapshot replays and reads "not decided").

## Context7 calls

Library id: `/microsoftgraph/microsoft-graph-docs-contrib` (*graph*) for every call.

| # | Query | Used for |
|---|-------|----------|
| 1 | appliedConditionalAccessPolicy resource type result enum values reportOnlySuccess reportOnlyFailure reportOnlyNotApplied reportOnlyInterrupted Prefer include-unknown-enum-members header | the result values; the header |
| 2 | signIn resource type property that marks a sign-in through Global Secure Access compliant network isThroughGlobalSecureAccess globalSecureAccessIpAddress networkLocationDetails networkType networkNames | the compliant-network field (not found: see Not confirmed) |
| 3 | signIn resource riskLevelDuringSignIn riskLevelAggregated riskState riskDetail values none low medium high hidden | the two risk levels |
| 4 | List signIns non-interactive user sign-ins service principal sign-ins $filter signInEventTypes any nonInteractiveUser servicePrincipal managedIdentity permissions AuditLog.Read.All Directory.Read.All | what the v1.0 read covers; the permission |
| 5 | signIn deviceDetail resource type isCompliant isManaged trustType operatingSystem; signIn clientAppUsed isInteractive conditionalAccessStatus appId appDisplayName userId createdDateTime | the key fields |
| 6 | networkLocationDetail resource type networkType networkNames trustedNamedLocation namedLocation intranet extranet; signIn (beta) property isThroughGlobalSecureAccess Global Secure Access service | second try for the network fields (only a changelog line: see Not confirmed) |
| 7 | api-reference beta api signin-list.md Example: list non-interactive sign-ins, service principal sign-ins and managed identity sign-ins using signInEventTypes/any filter | second try for the beta filter (no doc text: see Not confirmed) |

## What the docs say, rule by rule

- **Which results count.** v1.0 `appliedConditionalAccessPolicy.result` is one of `success`,
  `failure`, `notApplied`, `notEnabled`, `unknown`, `unknownFutureValue`, `reportOnlySuccess`,
  `reportOnlyFailure`, `reportOnlyNotApplied`, `reportOnlyInterrupted`; "use the Prefer:
  include-unknown-enum-members request header to get" the four report-only values (call 1). The
  view counts `reportOnlyFailure` (would block) and `reportOnlyInterrupted` (would challenge) and
  nothing else. Without the header the four come back as `unknownFutureValue`, so a window that
  holds that value anywhere is refused by name.
- **The header.** `Prefer: include-unknown-enum-members` makes GET return members after the
  `unknownFutureValue` sentinel of an evolvable enum (call 1, best-practices concept). The CLI
  sends it on the sign-ins read and on no other.
- **Risk levels.** v1.0 `signIn.riskLevelDuringSignIn` and `riskLevelAggregated` are `riskLevel`:
  `none`, `low`, `medium`, `high`, `hidden` (the tenant is not enabled for Microsoft Entra ID
  Protection), `unknownFutureValue` (call 3). Both are key columns, read as text, never
  interpreted.
- **Device.** `deviceDetail` has `isCompliant`, `isManaged`, `operatingSystem`, `trustType`
  (call 5). All four are key fields; `trustType` is kept as text.
- **Client, interactive, app, user, time.** v1.0 `signIn` has `clientAppUsed` ("Modern
  authentication clients include Browser, modern clients. Legacy authentication clients include
  Exchange ActiveSync, IMAP, MAPI, SMTP, POP, and other clients"), `isInteractive`, `appId`,
  `appDisplayName`, `userId`, `userPrincipalName` (always lower case), `userDisplayName`,
  `createdDateTime` (UTC) (call 5). The legacy client names in `data/causes.toml` are the ones
  the doc names, plus the `IMAP4` and `POP3` spellings; a tenant that sees another spelling adds
  it to the row.
- **The read.** v1.0 `GET /auditLogs/signIns`: "sign-ins that are interactive in nature ... and
  successful federated sign-ins are currently included"; the maximum and default page size is
  1,000, most recent first; "apply the $filter parameter with a time range" to avoid a timeout;
  `createdDateTime` supports `$filter` with `ge`; delegated permission `AuditLog.Read.All`
  (call 4). The audit-log overview says the sign-in logs include interactive, non-interactive,
  service principal and managed identity sign-ins; how to ask for the last three was not
  confirmed (below).

## Decisions

1. **Days of data** is the span from the first to the last sign-in in the window, inclusive, in
   UTC calendar days, over every sign-in read (not only the counted ones). A window with no
   datable sign-in has 0 days. The minimum (7) and the window (7) are data
   (`data/rehearsal.json`). A weekend gap does not reduce the count; the design says "days of
   data", not "days with sign-ins".
2. **The window start** is today (UTC) less `windowDays`, at midnight. The clock is behind the
   `Clock` trait so the tests pin it (2026-12-14T12:00:00Z gives a window from 2026-12-07).
3. **Policy names** come from the policies read when it lists the policy (the current name);
   otherwise from the applied entry's `displayName`. Every report-only policy the read lists
   appears in the report with its group count, even with zero groups, and so does any policy a
   counted result names that the read no longer lists as report-only (`listed: false`).
4. **The optional columns are data.** `data/signin_fields.json` says, per column, whether it is
   read and from which top-level sign-in property. A column that is not read is `not read` in the
   CSV, the HTML and the JSON (`"notRead"`), is listed under "Columns not read" with the reason,
   and never splits a group. When a property is confirmed later, the fix is a data edit: set
   `read` to true and name the field. The twin `unconfirmed_columns_are_not_read` does exactly
   that in a copy and sees the column read.
5. **"unknown" is not "not read".** A column that is read but absent from a sign-in (no
   `deviceDetail`, no `clientAppUsed`) is `unknown`; a predicate may match `unknown` by name.
   `not read` means the tool did not look.
6. **Predicates** are AND across `when.*` lines and OR within a list, matched ignoring ASCII
   case. An unknown field name is a parse error (so a typo cannot silently never match), as is
   a row without `id`, `outcome`, `cause`, `fix` or a predicate, or an outcome other than
   `intended` and `fix-first`.
7. **Ambiguous counts with unexplained**, and the headline label is "unexplained or ambiguous
   groups" (the reviewer's build note af283605), so the headline never hides them. The JSON carries the
   count under `unexplainedOrAmbiguous`.
8. **Default cause rows** are the design's examples that the key can decide: legacy client
   (intended), unmanaged device (fix-first), managed-not-compliant device (fix-first). The
   design's "a service sign-in: exclude it or move it to a workload identity" row needs
   service principal sign-ins, which are not read (below), so it is not in the file yet.
9. **The HTML** is one file: the rehearsal section is inserted after `<body>` of the coverage
   report, so the one chrome and the one escape serve both views. No script is added.
10. **An older snapshot** (no `signIns` read) replays: the read is unavailable, the headline is
    "not decided", the files are written. The format version stays 1.
11. **Four existing tests were updated** for the new read, none weakened: the scope string and
    the permission list gain `AuditLog.Read.All`; the written-file count is 7; the live-vs-replay
    test now replays the live run's own `snapshot.json` (which holds the sign-ins read) instead of
    the committed fixture, and compares seven files instead of five.

## Mutants and the twins that kill them

Each mutant was applied on its own, the named test run, the file restored (run on the build
machine; all six killed, the restored suite green).

| Mutant | Change | Killed by |
|--------|--------|-----------|
| count reportOnlySuccess | `reportOnlySuccess` counts as a result | `only_failure_and_interrupted_count` (tests/rehearsal.rs) |
| drop the unexplained branch | an unexplained group counts as intended | `one_unexplained_group_makes_ready_no` |
| ignore the days minimum | the verdict ignores `days >= minimum_days` | `too_few_days_makes_ready_no` |
| skip the header refusal | `unknownFutureValue` is not refused | `unknown_future_value_is_refused_by_name` |
| break the CSV guard | `=` dropped from the guard's first characters | `csv_formula_cell_is_inert_and_html_is_escaped` |
| first match wins | two matching rows give the first, not ambiguous | `two_matching_rows_are_ambiguous_regardless_of_order` |

Other twins: `identical_sign_ins_merge_and_one_field_splits` (each of the eleven key fields alone
splits a group, including risk level only; a not-read column does not);
`unexplained_until_a_row_is_added` (a row added to a temp copy moves the group, no code change);
`only_intended_groups_make_ready_yes`, `one_fix_first_group_makes_ready_no`,
`a_partial_read_is_not_decided`; `grouping_is_independent_of_the_input_order` (200 permutations,
same `groups.csv` and `report.json` bytes); `the_sign_ins_read_sends_the_prefer_header_and_the_window`
(the request builder: the header on the sign-ins read only, the window URL);
`replay_writes_the_rehearsal_files_that_match_the_goldens` (end to end, the formula cell inert,
the script name escaped).

## Not confirmed

- **The compliant-network field.** Two queries (calls 2 and 6) returned no sign-in property that
  marks traffic through the compliant network; the only hit was the beta
  `compliantNetworkNamedLocation` resource (a named location type, not a sign-in field). The
  column `compliantNetwork` is **not read**. Candidate to check when the docs are available:
  the beta `signIn` property `isThroughGlobalSecureAccess`. A data edit turns it on.
- **The named-location result.** Call 6 found `networkLocationDetail` as a beta entity in the
  changelog, with no property text. The column `namedLocation` is **not read**. Candidate: beta
  `signIn.networkLocationDetails` (`networkType`, `networkNames`).
- **Non-interactive, service principal and managed identity sign-ins.** The v1.0 read lists
  interactive user sign-ins (call 4). Calls 4 and 7 returned only an index note that the beta
  endpoint takes a `signInEventTypes/any(...)` filter, not the doc text or an example, so no
  beta read was written. The report says in its header what the read covers
  (`rehearsal::COVERAGE_TEXT`). The service-sign-in cause row waits for that read.
- **`trustType` values** are not interpreted; the column is text.
- **The exact `clientAppUsed` strings** a tenant returns may differ from the doc's words; the
  cause row lists the documented names and two common spellings, and a tenant adds its own.
