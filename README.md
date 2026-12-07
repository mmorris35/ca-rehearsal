# ca-rehearsal

Read-only Microsoft Entra Conditional Access rehearsal: groups report-only would-block sign-ins by cause and fix, and maps policy coverage per account.

Status: early. The matcher, the coverage view (v0.2) and its read-only command line are in place; the rehearsal view is next.

## What it will do

- **Rehearsal:** for a report-only policy, group the sign-ins it would block or challenge by cause, with a suggested fix and an outcome kind (intended, or fix first). The headline says whether the policy is ready to enforce, with three counts: days of data, unexplained groups and fix-first groups.
- **Coverage:** for every account, what the enabled policies require across device, platform, client and network cases. Accounts that meet nothing are listed first. Honoured exclusions are listed by object id. What the tool does not evaluate is printed in every report and is never counted as covered.

It signs in as you with read-only delegated permissions, writes a local report, and sends nothing anywhere else.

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

v0.2 maps every user against every Conditional Access policy. For each user and each policy it says whether the user is in scope and through which path (directly, through a group, or through a role), or excluded and through which path. A role the user can only activate counts only while it is active, and the report shows that separately. For every user and every sign-in case it shows the combined outcome and the policies that produce it. Conditional Access applies all matching policies together, and the trace says so. For every pair, the trace lists every policy: the ones that applied, and for the ones that did not, why not. Cells that could not be read are marked "not evaluated", never guessed. Disabled accounts are listed but not counted. Workload identities (service principals) are out of scope for v0.2. v0.2 has no "ready to enforce" answer: that needs sign-in data and comes in a later release. The output folder holds every user's sign-in name and group memberships: treat it as sensitive directory data.

The caller builds a `TenantSnapshot` (policies, named locations, users, the memberships of every
group a policy names, active and eligible role assignments, whether each read is complete, partial
or unavailable, and the operator's exception list) and calls `coverage`. The sign-in cases come from
`data/cases.toml`; the default file gives 39 cases. `report` builds the matrix CSV, the outcomes CSV,
the traces JSON, the report JSON and a self-contained HTML report as strings; the library writes no
files. Sources and decisions: [docs/p4-notes.md](docs/p4-notes.md).

## Command line

`ca-rehearsal` is the read-only command-line tool for the coverage report. Build it with
`cargo build --release`; the binary is `target/release/ca-rehearsal`.

```
ca-rehearsal coverage --out <folder> --client-id <id> [--tenant <tenant>] [--cloud <cloud>]
                      [--browser] [--exceptions <file>] [--force]
ca-rehearsal replay <snapshot-folder> --out <folder> [--exceptions <file>] [--force]
```

**Sign-in.** It signs in as you, with your own delegated token, through the Microsoft identity
platform's device code flow: it prints a line with the address and the code to enter. Microsoft
recommends that tenants block the device code flow with Conditional Access; if yours does, the tool
says so once and stops (it does not retry), and `--browser` signs in with a browser on the same
computer instead (authorization code flow with PKCE; the browser comes back to `http://localhost`
on a port the tool listens on for that one sign-in). `--tenant` takes your tenant id or domain name
(default `organizations`). `--cloud` picks the cloud: `worldwide` (default), `usGovernmentL4`,
`usGovernmentL5` or `china`; each cloud's login and Graph hosts are data in
[data/clouds.json](data/clouds.json).

**Client id.** Microsoft's documentation does not say that any Microsoft application may be used
by other tools for delegated Graph sign-in, so there is no default: `--client-id` is required. To
register a public client app (delegated, read-only, no secret):

1. In the Microsoft Entra admin center, open App registrations and select New registration. Pick
   "Accounts in this organizational directory only".
2. Under Authentication, add the platform "Mobile and desktop applications" with the redirect URI
   `http://localhost` (needed only for `--browser`), and set "Allow public client flows" to Yes
   (needed for the device code flow).
3. Under API permissions, add Microsoft Graph **delegated** permissions `Policy.Read.All`,
   `Directory.Read.All` and `RoleManagement.Read.Directory`, and have an administrator grant
   consent. Add no application permissions, and create no client secret or certificate.
4. Pass the Application (client) ID as `--client-id` and the Directory (tenant) ID as `--tenant`.

**Scopes, and why.** The tool asks only for these delegated, read-only permissions:

- `Policy.Read.All`: Conditional Access policies, named locations and authentication strengths.
- `Directory.Read.All`: users (id, display name, sign-in name, userType, externalUserState,
  accountEnabled) and the transitive and direct members of every group a policy names.
- `RoleManagement.Read.Directory`: role definitions, and active and eligible directory role
  assignments (role assignment and eligibility schedule instances).

**Your role.** A delegated read also needs a directory role. The least-privileged built-in role the
docs list for all of these reads is **Security Reader**: it is listed for reading Conditional Access
policies and named locations, authentication strengths, and role assignment and eligibility
schedules. (Global Reader is listed for most of them, but not for authentication strengths.) A
read the role does not allow comes back 403 and is marked unavailable, never guessed.

**What it reads.** Every list is read in full by following `@odata.nextLink`, up to a page cap; a
429 or 503 is retried after Retry-After a bounded number of times. Both limits are in
[data/cli_limits.json](data/cli_limits.json). A read that hits the cap or stays throttled is marked
partial; a 403 or 404 is marked unavailable; the report says which cells that leaves not
evaluated. Group members that are not users (devices, service principals) are dropped and counted.
A role held through a group is not evaluated: the docs don't confirm that Conditional Access
counts it as active.

**Cases.** The sign-in cases come from your tenant: one case set per named location (naming its id,
and for a country location its countries), one from outside every named location, and the
compliant network cases, each with the device, platform and client dimensions of
[data/cases.toml](data/cases.toml). The case count is in the report header; `maxCases` in
`data/cli_limits.json` caps it, with a message when a tenant passes it.

**What it writes.** In the folder you name with `--out` (refused if it exists and is not empty,
unless `--force`; on Unix created mode 0700, every file 0600): `snapshot.json` (every raw read
with its status, for an offline replay), `matrix.csv`, `outcomes.csv`, `traces.json` and
`report.html`. It prints the folder and a one-line summary (users, policies, cases, not-evaluated
cells, bin counts), and one line per read that was not complete. `--exceptions` names a local file
of object ids you mark as intended exceptions (one per line, `#` for comments), in both modes.
`replay` re-runs the analysis from a `snapshot.json` with no network.

**What it does not do.** It is read-only: it makes only GET requests to Graph. It sends the token
only to the chosen cloud's Graph host, over https, matched exactly; a nextLink to any other host
is refused, and the read is marked partial. It follows no redirects. It sends nothing anywhere
else: no telemetry. It stores no secret and writes no token to disk; errors name the HTTP status
and the Graph error code only. The output folder holds every user's sign-in name and group
memberships: treat it as sensitive directory data.

Sources and decisions: [docs/p5a-notes.md](docs/p5a-notes.md).

## Neutral-name gate

CI refuses a fixed list of names in the tree, the commit messages and the pull request text (`ci/neutral_names.py`). The list is stored as SHA-256 hashes in `ci/denylist.sha256`. That keeps the names out of the plain text; it is not secret, because a short word is easy to recover from its hash.

## License

MIT. See [LICENSE](LICENSE).
