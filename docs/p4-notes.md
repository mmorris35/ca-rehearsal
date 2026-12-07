# P4 notes: P2.2 matcher additions and the coverage view

This note records where every new rule comes from, the decisions taken where Microsoft's
documentation was silent or ambiguous, where the task's hypotheses met the docs, the mutants the
twins kill, and what could not be confirmed. Every new rule in `src/` carries a
`// doc: <library id> | <query> | <paraphrase>` comment that points back to one of the calls below
(or, where a P2 rule is reused, to a call listed in [p2-notes.md](p2-notes.md)).

## What was built

Part A (P2.2, matcher):

- `Evaluation.alternative` (`Alternative`): set only when `can_be_met` is No. It names the weakest
  other requirement the applying policies accept that the case can meet (`available`, with the
  requirement and its controls as written), or says it is undecided (`unknown`, naming the case
  input), or that `noneAvailable`. The outcome itself is unchanged.
- `SignInCase.browser` (`BrowserFamily`: `microsoft`, `listedOther`, `unlisted`): decides device
  controls through a browser. Without it they stay `Unknown { path: "case.browser" }` as before.
  `Unmet::UnsupportedBrowser` is the new reason. The family is ignored for other client types.
- `SignInCase.locationKindOnly` (Part B needs it, but it is a matcher rule): a case that gives a
  network kind and no named location id leaves any policy that names a specific named location
  NotEvaluated. Default false, so every existing vector keeps its reading.

Part B (P4, coverage):

- `src/coverage.rs`: the `TenantSnapshot` input, the users x policies matrix (`Cell`: the one
  `state`, the `atRest` state and the `activated` state), the users x cases outcome map
  (`OutcomeRow`), the traces (`Trace`, keyed by sha256 of canonical JSON), the bins and the header.
- `src/cases.rs` and `data/cases.toml`: the case list. **The default file gives 39 cases**
  (browser 3 devices x 6 platforms = 18; mobile apps and desktop clients 3 x 5 = 15; the two legacy
  client kinds = 2; the two other network kinds x 2 device states = 4).
- `src/report.rs`: matrix CSV, outcomes CSV, traces JSON, report JSON, and the HTML report.
- `src/sha256.rs`: a thin wrapper over the `sha2` crate for the trace keys. (The sandboxed writer first wrote SHA-256 by hand because it could not add a crate offline; it was replaced by the crate before review, and the known-digest test was kept.)
- `tests/coverage.rs` (20 tests) and the pinned replay fixture in `tests/fixtures/`.

## Context7 calls

Library ids: `/microsoftdocs/entra-docs` (*entra*) and `/microsoftgraph/microsoft-graph-docs-contrib`
(*graph*).

| # | Tool | Library | Query | Used for |
|---|------|---------|-------|----------|
| 1 | resolve-library-id | Microsoft Entra | Conditional Access supported browsers device state; directory roles eligible PIM activation | confirmed the entra id |
| 2 | query-docs | entra | Conditional Access supported browsers by operating system device policy (four browser product names) device state | browser table (A2). The query named browser products; it is not cited in code, call 15 is |
| 3 | query-docs | entra | Conditional Access directory roles assignment eligible Privileged Identity Management role must be activated policy applies only active role assignments | eligible vs active; activation |
| 4 | query-docs | entra | Conditional Access users and groups exclusions take precedence over inclusions user both included and excluded | exclude wins over include |
| 5 | query-docs | entra | concept-conditional-access-users-groups directory roles include exclude administrative unit scoped role assignments eligible roles not supported | roles: actively assigned, built-in, no admin-unit scope; nested groups |
| 6 | query-docs | entra | Conditional Access guest or external user types internal guest B2B collaboration guest user B2B collaboration member userType Guest Member externalUserState | guest kinds |
| 7 | query-docs | graph | user resource type externalUserState PendingAcceptance Accepted userType Member Guest accountEnabled creationType Invitation | which user fields resolve a guest kind |
| 8 | query-docs | graph | conditionalAccessGuestOrExternalUserTypes values none internalGuest b2bCollaborationGuest b2bCollaborationMember b2bDirectConnectUser otherExternalUser serviceProvider | selector values; conditionalAccessUsers members |
| 9 | query-docs | entra | Exchange ActiveSync legacy authentication require compliant device or multifactor authentication grant controls not supported device state blocked | A1 example |
| 10 | query-docs | graph | group transitiveMembers list direct members nested groups members paging nextLink | group reads |
| 11 | query-docs | graph | roleEligibilityScheduleInstance roleAssignmentScheduleInstance principalId roleDefinitionId directory role template id list eligible active assignments | role reads, directoryScopeId |
| 12 | query-docs | graph | namedLocation ipNamedLocation isTrusted countryNamedLocation displayName id conditional access named locations | named locations |
| 13 | query-docs | entra | Conditional Access policies apply to guest users of B2B direct connect not represented in directory; disabled user account cannot sign in accountEnabled false | direct connect users; cross-tenant trust (not confirmed list) |
| 14 | query-docs | entra | multiple Conditional Access policies apply all policies must be satisfied block access overrides grant combined evaluation no precedence | the trace is a set |
| 15 | query-docs | entra | Conditional Access supported browsers operating systems satisfy device policy compliant device requirement device authentication private mode cookies disabled | browser table (A2), cited in code |

## What the docs say, rule by rule

- **Browsers and device controls** (calls 2, 15). The setting works with all browsers, but to
  satisfy a device policy (such as a compliant device requirement) only the listed operating system
  and browser pairs are supported; they support device authentication. Microsoft's browser is
  listed for every operating system in the table and must be signed in to pass the device
  identity. Other browsers are listed for some operating systems, some only with a setting or an
  extension the notes name. On iOS with a non-Microsoft device management service only Microsoft's
  browser supports device policy. The device check fails in private mode or with cookies disabled
  (out of scope, as the task says).
- **Legacy clients** (call 9). Legacy authentication clients don't support MFA and don't pass
  device state, so grant controls such as MFA or compliant device block them. So for a legacy
  client every MFA or device alternative is No, and the alternative is `noneAvailable`.
- **"Require one of the selected controls"** (P2 call 28): any one selected control satisfies the
  policy, which is what makes another accepted requirement an alternative.
- **Roles** (calls 3, 5). Directory roles in a policy target users *actively assigned* a built-in
  role. An eligible assignment needs the user to activate the role before using it; "during
  activation, the user doesn't have a role yet, so the Conditional Access policy wouldn't apply".
  Roles scoped to an administrative unit or to an object are not supported. **Confirmed**: a role
  counts only while active.
- **Exclude wins over include** (call 4): "When organizations both include and exclude a user or
  group, the user or group is excluded from the policy. The exclude action overrides the include
  action." **Confirmed.**
- **Groups** (call 5): any type of user group; the policy applies to nested users and groups.
  `transitiveMembers` returns a flat list including nested members (call 10).
- **Guest kinds** (calls 6, 7, 8). B2B collaboration guests have an external account and
  `userType` Guest (this includes invited users and self-service sign-ups); B2B collaboration
  members have an external account and `userType` Member; local (internal) guests have credentials
  in the directory and `userType` Guest; B2B direct connect users have no presence in the
  directory. `externalUserState` is `PendingAcceptance` or `Accepted` for users invited through the
  invitation API and null for every other user.
- **All users** (P2 call 27, re-read in call 5): all users in the directory, including B2B guests.
- **Combination** (call 14): multiple policies can apply; all applicable policies must be satisfied;
  a block stops enforcement and the user is blocked; there is no interaction or precedence between
  policies.
- **Named locations** (call 12): IP named locations carry `isTrusted`; country locations don't. A
  network kind ("a trusted named location", "another network") does not say which named location a
  sign-in comes from.
- **Role reads** (call 11): assignment and eligibility schedule instances carry `principalId`,
  `roleDefinitionId` and `directoryScopeId`.

## Decisions

1. **Alternative = another requirement set.** The alternative is searched over the same requirement
   sets the outcome uses (from weakest to strongest), skipping the chosen one, using `can_be_met` on
   each. The first Yes is named with its controls as written. If none is Yes and one is Unknown the
   alternative is `unknown` (naming the first undecided case input); otherwise `noneAvailable`.
   The outcome itself still reports the requirement as before, so every existing vector is unchanged.
2. **Browser families are neutral.** The docs name browsers by product. The task forbids product
   names other than Microsoft's, so the case takes a family: `microsoft` (Microsoft's browser,
   signed in), `listedOther` (another browser the table lists for the device's operating system,
   set up as the notes require: the caller asserts this) and `unlisted`. `microsoft` gives Yes,
   `unlisted` gives No (`UnsupportedBrowser`), and `listedOther` gives Yes except on iOS, where it
   is `Unknown { path: "case.deviceManagement" }` because the case doesn't say which device
   management service the device uses. The platform rules of P2 run first (Linux stays
   `case.platform` for the compliant device control; the hybrid joined control needs Windows).
3. **Guest kind from the users read.** `userType` Member with no `externalUserState`: an internal
   member (not a guest). Member and invited: `b2bCollaborationMember`. Guest and invited:
   `b2bCollaborationGuest`. Guest and not invited: a guest or external user whose kind can't be
   told (a local guest or a self-service sign-up), so any guest-type selector gives "not evaluated:
   users"; the `GuestsOrExternalUsers` keyword still matches it. A missing or unknown `userType`, or
   an `externalUserState` value the docs don't list, gives "not evaluated: users" wherever guest
   status matters. A selector that enumerates tenants is "not evaluated: users" for a guest whose
   type it names, because the users read gives no home tenant.
4. **Reads.** A read is complete, partial or unavailable. What a partial read returned is true;
   what it did not return is unknown. A group a policy names but the snapshot doesn't hold counts
   as unavailable. Group membership is per group; roles have one active read and one eligible read.
5. **Matrix precedence.** Exclusions are tested first (user, the guest keyword, groups, roles, the
   guest selector, as the matcher does), then inclusions. Any decided exclusion gives "excluded"
   (keeping the first decided include path as `includedVia`). Otherwise an undecided exclusion gives
   "not evaluated" (it could move the cell to excluded, the highest state). Otherwise a decided
   inclusion gives "in scope", an undecided one "not evaluated", and nothing "not in scope". The one
   state then follows excluded > in scope at rest > in scope only when activated > not in scope; a
   missing read wins only when it could move the cell up.
6. **Activated rows.** Only when the eligible read is complete and the user holds at least one
   eligible role that is not also active. One activated row per case, with every eligible role
   active at once. If the eligible read is partial or unavailable, no activated row is computed,
   every cell's `activated` is `notComputed`, the at-rest cells and rows stay decided, and the
   report notes "eligible roles not read: activated rows not computed" (or "partial").
7. **Pairs with a missing read.** For a policy whose cell (at rest or activated, matching the row)
   is not evaluated because of a read, the policy is re-evaluated with every user in scope. If a
   condition then fails, membership can't change the result, and the trace shows that condition.
   If the policy would apply, the trace shows `notEvaluatedRead` naming the read, and if the policy
   is counted the pair is not evaluated. The pair is never passed off as decided.
8. **Which not-evaluated the pair names.** The lowest policy id among the matcher's NotEvaluated
   outcome and the read-dependent policies, so the choice does not depend on input order.
9. **Network kinds.** The case's kind sets the flags: `compliantNetwork` = through the compliant
   network and not trusted; `trustedNamedLocation` = trusted and not the compliant network;
   `other` = neither. A case without a location id is kind-only (decision 11 below).
10. **Legacy clients.** The task lists "legacy" as one client kind. Graph has two
    (`exchangeActiveSync` and `other`) and policies can name either, so the case file uses the Graph
    values and the default file has one case for each.
11. **Kind-only locations** live in the matcher (`SignInCase.locationKindOnly`), so the combined
    outcome and the trace come from `evaluate` unchanged.
12. **Disabled policies** are not matrix columns (the task lists enabled and report-only); they are
    listed in every trace as `disabled` and counted in the header. Policies whose state the docs
    don't list are mapped and counted, as `evaluate` treats them (NotEvaluated, enforced).
13. **Bins** partition the rows: a not-evaluated row counts in `notEvaluated`; a row whose
    requirement the case can't meet counts in `cannotBeMet` ("required, but this case cannot meet
    it"); any other row under its outcome. So each bin set's counts sum to its row count.
14. **Listed exceptions.** A cell is a listed exception when its decided exclusion's object id
    (user, group or role id) is on the list. A guest-type exclusion has no object id. A row involves
    a listed exception when a counted policy's cell for that row is one. The header counts those
    pairs for enabled accounts, at rest and activated separately.
15. **Traces.** A trace holds the combination statement, every policy sorted by id (with its name,
    state, whether it is counted, its matrix cell for the row, and its typed result), the combined
    outcome, `canBeMet` and the alternative. The key is sha256 over canonical JSON (keys sorted at
    every level, no whitespace). The trace holds neither the user id nor the case, unless a result
    names them, so equal traces are stored once. Displays sort by policy name, then id.
16. **Case file format.** The reader accepts only the part of TOML the file uses (comments,
    `[[case]]`, one-line `key = "value"` or `key = ["a", "b"]`) and fails on anything else, naming
    the line. No TOML crate could be added without a registry.
17. **The schema version** is 1 (the first coverage report schema); the unit test was renamed.
18. **Role assignments** with a `directoryScopeId` other than `/` are ignored, because the docs say
    Conditional Access doesn't support roles scoped to an administrative unit or an object.
19. **The HTML report** embeds the report JSON in a `<script type="application/json">` element
    (with `<`, `>` and `&` escaped as `<`, `>`, `&`, and U+2028/2029 escaped), and
    renders it with `textContent` only. Every server-rendered string is HTML-escaped. It shows at
    most 2,000 rows per table and says that the CSV files hold every row.

## Prompt vs docs

- **"Never first or then" vs the docs' prompt order.** The docs describe an order in which unmet
  grant controls are *prompted* (MFA, device compliance, hybrid join, ...) and in which claims are
  validated. That order is about prompting in phase 2, not about which policies apply or how they
  combine. The trace is a set, and its combination statement uses no order words (checked by a
  test).
- **Browser family.** The task asks for "the browser family as the docs describe". The docs
  describe products; the neutral-name rule forbids them, so the families are neutral (decision 2).
- **Legacy as one client kind.** The docs and Graph have two legacy client kinds (decision 10).
- **Guest kind fields.** The task offers userType, externalUserState and accountEnabled. The docs
  count self-service sign-ups as B2B collaboration guests although they are not invited, so
  `userType` Guest without an invitation state can't be resolved (it is "not evaluated: users", as
  the task anticipates). accountEnabled does not resolve a guest kind; it only marks disabled
  accounts.
- **Eligible roles.** Confirmed by the docs, with one addition: roles scoped to an administrative
  unit are not targeted at all (decision 18).
- **Exclude wins over include.** Confirmed.
- **Legacy clients and MFA** (carried from P2). The docs say legacy clients are blocked when MFA or
  device controls are required. The outcome keeps reporting the requirement (MFA only); can_be_met
  says No and the alternative says no other accepted control is available.
- **One data file.** The P2 guarantee says the evaluated-conditions list is the one data file the
  code reads. The task adds `data/cases.toml`. The gate still reads only
  `data/evaluated_conditions.json`; the case file is a second, separate input (compile-time default,
  or caller text).
- **Group and role changes take effect at token issuance.** The docs say policies targeting roles
  or groups are evaluated when a token is issued, so a newly added member isn't subject until a new
  token. The matrix describes the memberships in the snapshot, not current sessions.

## Mutants and the twins that kill them

| Mutant | Killed by |
|--------|-----------|
| alternative not computed (always None) | unit `signin::alternative_twins`; vectors `alternative-none-eas-mfa-or-compliant-not-compliant`, `alternative-available-mfa-when-platform-unsupported` |
| alternative may be the chosen set itself | vectors `alternative-none-eas-mfa-or-compliant-on-compliant-device`, `browser-unlisted-compliant-device-no-alternative-none` |
| alternative ignores undecided sets (`unknown` becomes `noneAvailable`) | vector `alternative-unknown-join-type` |
| alternative given when can_be_met is Yes | vectors `alternative-absent-when-can-be-met`, `browser-microsoft-compliant-device-yes` |
| browser family ignored (always Unknown) | vectors `browser-microsoft-compliant-device-yes`, `browser-listed-other-on-windows-yes`, `browser-microsoft-joined-device-on-hybrid-windows-yes` |
| browser assumed fine when absent | vector `browser-absent-compliant-device-unknown`; unit `signin::browser_twins` |
| unlisted browser treated as supported | vectors `browser-unlisted-compliant-device-no-alternative-none`, `browser-unlisted-compliant-or-mfa-alternative-mfa` |
| iOS note ignored for other listed browsers | vector `browser-listed-other-on-ios-unknown` |
| browser family applied to desktop clients | vector `browser-ignored-for-desktop-client` |
| kind-only case matches no named location (old reading) | vector `location-kind-only-named-location-not-evaluated`; unit `signin::location_kind_only_twins`; test `named_location_needs_a_location_id` |
| kind-only flag also blocks a case that names the id | vector `location-kind-only-with-location-id-decided`; test `named_location_needs_a_location_id` |
| direct user include not recognised | test `direct_user_include_twin` |
| nested member shown as direct, or the nested chain named | test `nested_group_include_twin` |
| include beats exclude, or the include path dropped | test `exclude_wins_over_include_and_keeps_the_include_path` |
| listed exception flag missing or always set | test `listed_exception_twin` |
| eligible role counted at rest | test `eligible_only_role_twin` (at rest NothingRequired, activated MfaOnly) |
| activated row missing, or more than one | test `eligible_only_role_twin` (two rows for U1, one for U2) |
| absent member of a partially read group treated as not a member | tests `partial_membership_read_gives_not_evaluated`, `bin_counts_equal_the_row_counts` |
| member found in a partial read treated as undecided | test `partial_membership_read_gives_not_evaluated` (U2 excluded, decided) |
| missing read always wins (precedence ignored) | tests `direct_exclude_plus_partial_group_read_stays_excluded_via_user`, `partial_read_does_not_matter_when_a_condition_fails` |
| eligible read unavailable makes at-rest cells not evaluated | test `eligible_read_unavailable_leaves_at_rest_decided` |
| eligible read unavailable not reported | test `eligible_read_unavailable_leaves_at_rest_decided` (note and zero activated rows) |
| guest type include not resolved | test `guest_type_include_and_unresolvable_guest_kind` (U1) |
| unresolvable guest kind guessed | test `guest_type_include_and_unresolvable_guest_kind` (U2), `bin_counts_equal_the_row_counts` (U3) |
| trace lists only applying policies, or drops the reason | test `nothing_required_trace_lists_every_policy_with_its_reason` |
| trace text implies an order | test `nothing_required_trace_lists_every_policy_with_its_reason` |
| disabled account counted in the bins | test `disabled_account_is_listed_and_not_counted` |
| disabled account left out of the lists | test `disabled_account_is_listed_and_not_counted` |
| trace depends on policy input order, or the key is not sha256 of canonical JSON | test `policy_order_does_not_change_the_trace_key` |
| bin counts don't partition the rows (a row counted twice or not at all) | test `bin_counts_equal_the_row_counts` |
| activated rows mixed into the main bins | tests `eligible_only_role_twin`, `bin_counts_equal_the_row_counts` |
| report-only policy counted | test `report_only_policy_is_listed_and_never_counted`; replay test |
| CSV formula guard missing | test `csv_formula_guard_twin`; unit `report::formula_guard_twins` |
| HTML escaping missing for a tenant string | test `html_escape_twin`; unit `report::html_and_script_escape_twins` |
| script JSON not escaped (`</script>` breaks out) | test `html_escape_twin` (exactly two script elements) |
| schema version missing | test `json_and_report_carry_the_schema_version` |
| any change to the report shape or values | test `replay_pinned_report` |
| SHA-256 wrong | unit `sha256::known_digests` (empty, one block, two blocks) |
| case file read loosely | units `cases::errors_name_the_line`, `cases::lists_expand_to_every_combination`, `cases::default_file_gives_39_cases` |

## Not confirmed

- Whether a B2B collaboration member that was not invited through the invitation API (for example
  one created by synchronisation between tenants) can be told from an internal member by
  `userType` and `externalUserState`. The code reads Member without an invitation state as an
  internal member.
- How service provider users and B2B direct connect users appear in the users read. The docs say
  direct connect users have no presence in the directory; for service provider users the
  classification comes from the partner configuration, which the snapshot does not hold. The code
  takes the kind from `userType` and `externalUserState` only.
- Whether a user who holds a role through a role-assignable group counts as "actively assigned".
  The snapshot takes role assignments per user as the caller resolved them.
- Cross-tenant access settings can trust MFA and device claims from a guest's home tenant. The
  `can_be_met` answers do not model that.
- Whether a browser not in the table can never pass the device identity, or only is not supported.
  The code reads "not listed" as No.
- Whether every "listed" browser on macOS and Windows needs only the settings the notes name.
- Whether a sign-in from the compliant network can also come from a trusted location. The case
  kinds are disjoint by decision.
- The pinned report in `tests/fixtures/coverage-report.json` was derived by hand from the code
  paths and the trace keys computed with an independent canonical JSON writer, because no toolchain
  was available. If the first run disagrees, the test prints the report the code produced.
