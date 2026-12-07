# ca-rehearsal

Read-only Microsoft Entra Conditional Access rehearsal: groups report-only would-block sign-ins by cause and fix, and maps policy coverage per account.

Status: early. The matcher and the coverage view (v0.2) are in place; the rehearsal view is next.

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

## Neutral-name gate

CI refuses a fixed list of names in the tree, the commit messages and the pull request text (`ci/neutral_names.py`). The list is stored as SHA-256 hashes in `ci/denylist.sha256`. That keeps the names out of the plain text; it is not secret, because a short word is easy to recover from its hash.

## License

MIT. See [LICENSE](LICENSE).
