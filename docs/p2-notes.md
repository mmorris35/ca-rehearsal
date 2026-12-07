# P2 notes: the Conditional Access matcher and its vectors

This note records where every rule in the matcher comes from, the decisions taken where Microsoft's
documentation was silent or ambiguous, and what could not be confirmed. Every rule in `src/` carries
a `// doc: <library id> | <query> | <paraphrase>` comment that points back to one of the calls listed
here.

## What was built

- `src/policy.rs`: the Graph `conditionalAccessPolicy` model. Every object (the policy, `conditions`,
  `users`, `applications`, `platforms`, `locations`, `devices`, filters, guest selectors,
  `grantControls`, `sessionControls`) keeps the members it does not model in an `extra` map
  (serde flatten).
- `src/gate.rs`: the only reader of `data/evaluated_conditions.json`. A set member of `conditions`
  that is not on that list, or any set unknown member of the policy, `grantControls` or
  `sessionControls`, makes every answer about the policy NotEvaluated and names the member path.
  "Set" means present and not null, `[]`, `{}` or `""`.
- `src/strength.rs`: the authentication strength catalog and the "every allowed combination is
  multifactor" rule, driven by `data/multifactor_single_methods.json`.
- `src/mfa.rs`: Question 1, `requires_mfa_on_every_sign_in`.
- `src/signin.rs`: Question 2, `evaluate`.
- `src/device_filter.rs`: a narrow device filter rule evaluator that answers only when it is sure.
- `tests/vectors.rs`: runs every file in `vectors/policy` and `vectors/signin`, reports failures by
  vector name, and checks that every evaluated member is set in at least one vector.

User and group scope is not part of Question 1. Who a policy targets (`includeUsers`,
`includeGroups`, `includeRoles`, `includeGuestsOrExternalUsers`, and excluded user or group ids) is
for the coverage map. Excluded roles and excluded guests or external users do count as narrowing,
because they take sign-ins out of a policy that otherwise targets everyone.

## Context7 calls

All calls went through Context7. The two library ids used are `/microsoftgraph/microsoft-graph-docs-contrib`
(abbreviated *graph* below) and `/microsoftdocs/entra-docs` (*entra*).

| # | Tool | Library | Query |
|---|------|---------|-------|
| 1 | resolve-library-id | Microsoft Graph | conditionalAccessPolicy resource type conditions grantControls sessionControls |
| 2 | resolve-library-id | Microsoft Entra | Conditional Access policy conditions evaluation multiple policies |
| 3 | query-docs | graph | conditionalAccessPolicy resource type properties state conditions grantControls sessionControls |
| 4 | query-docs | graph | conditionalAccessConditionSet resource type properties |
| 5 | query-docs | graph | conditionalAccessGrantControls builtInControls operator customAuthenticationFactors termsOfUse authenticationStrength |
| 6 | query-docs | graph | conditionalAccessApplications properties includeApplications excludeApplications includeUserActions includeAuthenticationContextClassReferences applicationFilter |
| 7 | query-docs | graph | conditionalAccessUsers properties includeGuestsOrExternalUsers excludeGuestsOrExternalUsers includeRoles excludeRoles |
| 8 | query-docs | graph | conditionalAccessDevices deviceFilter mode rule conditionalAccessFilter |
| 9 | query-docs | graph | conditionalAccessPlatforms includePlatforms excludePlatforms conditionalAccessDevicePlatform values |
| 10 | query-docs | graph | conditionalAccessLocations includeLocations excludeLocations AllTrusted named location ids |
| 11 | query-docs | graph | authenticationStrengthPolicy allowedCombinations authenticationMethodModes built-in Multifactor authentication strength |
| 12 | query-docs | entra | multiple Conditional Access policies apply all policies must be satisfied how policies are combined |
| 13 | query-docs | entra | report-only mode policies not enforced evaluated at sign-in results logged |
| 14 | query-docs | entra | filter for devices condition include exclude mode unregistered devices behavior policy applies |
| 15 | query-docs | entra | client apps condition browser mobile apps and desktop clients Exchange ActiveSync other clients legacy authentication default configured |
| 16 | query-docs | entra | user actions register security information register or join devices Conditional Access target resources |
| 17 | query-docs | entra | authentication context Conditional Access target resources applications request authentication context class reference |
| 18 | query-docs | graph | beta conditionalAccessApplications includeAuthenticationContextClassReferences globalSecureAccess networkAccess properties |
| 19 | query-docs | graph | beta conditionalAccessConditionSet deviceStates agentIdRiskLevels clientApplications properties |
| 20 | query-docs | graph | signInFrequencySessionControl frequencyInterval everyTime authenticationType isEnabled |
| 21 | query-docs | entra | network location condition any network or location all trusted networks and locations all compliant network locations selected networks |
| 22 | query-docs | graph | beta conditionalAccessSessionControls continuousAccessEvaluation secureSignInSession globalSecureAccessFilteringProfile networkAccessSecurity |
| 23 | query-docs | entra | insider risk condition Conditional Access adaptive protection policy applies |
| 24 | query-docs | entra | compliant network check Conditional Access policy Graph location id AllCompliantNetworkLocations exclude |
| 25 | query-docs | entra | sign-in risk condition user risk condition policy applies when risk level selected no risk |
| 26 | query-docs | entra | device platforms condition any device unsupported or unknown platform user agent string |
| 27 | query-docs | entra | Conditional Access users assignment directory roles active assignment eligible PIM guest or external users types exclude |
| 28 | query-docs | entra | grant controls require all the selected controls require one of the selected controls block access custom controls terms of use |
| 29 | query-docs | entra | authentication strength and require multifactor authentication cannot be used together same policy grant |
| 30 | query-docs | graph | get conditionalAccessPolicy response grantControls authenticationStrength allowedCombinations expand |
| 31 | query-docs | entra | filter for devices supported operators Equals NotEquals StartsWith Contains In device properties isCompliant trustType rule syntax |
| 32 | query-docs | graph | conditionalAccessAuthenticationFlows transferMethods deviceCodeFlow authenticationTransfer |
| 33 | query-docs | graph | conditionalAccessExternalTenants membershipKind all enumerated conditionalAccessAllExternalTenants JSON example guestOrExternalUserTypes comma separated |
| 34 | query-docs | entra | Require multifactor authentication for all users policy all resources exclude applications effect |

## What the docs say, rule by rule (short)

- **Policies combine; there is no order** (call 12). "Multiple Conditional Access policies can apply
  to an individual user at any time. In this case, all applicable policies must be satisfied." A
  page on policy plans in the same call adds that there is "no interaction or precedence" between
  policies. The order the docs do describe is the order in which unmet grant controls are *prompted*
  in phase 2 (MFA first, then device compliance, and so on). That ordering is about prompts, not
  about which policy matches, so the trace is sorted by id for display only. Confirmed.
- **Report-only** (calls 12 and 13): evaluated at sign-in (phase 1) and never enforced (phase 2
  runs for enabled policies only).
- **Block** (call 12): a policy with the block grant control stops enforcement and blocks the user.
- **AND / OR** (call 28): "Require all the selected controls" or "Require one of the selected
  controls"; the portal default is all.
- **Grant members** (call 5): `builtInControls` (block, mfa, compliantDevice, domainJoinedDevice,
  approvedApplication, compliantApplication, passwordChange, unknownFutureValue, riskRemediation),
  `customAuthenticationFactors`, `termsOfUse`, `operator`, and the `authenticationStrength`
  relationship. Custom factors and terms of use are controls the policy requires.
- **Authentication strength** (calls 11, 29, 30): a combination is one or more methods. The built-in
  Multifactor authentication strength is equivalent to the MFA grant control, and the two can't be
  used in the same policy. A Get policy response expands `grantControls.authenticationStrength` with
  its `allowedCombinations`.
- **Session controls** (calls 12 and 20): applied once all grant controls are satisfied. Sign-in
  frequency sets how often the user re-authenticates. **Decision:** no session control changes
  "MFA at sign-in", so Question 1 never reads them; an unknown session member still makes the answer
  NotEvaluated.
- **Client apps** (call 15): by default a policy applies to all client app types even when the
  condition isn't configured.
- **Platforms** (call 26): by default all platforms. "Any device" with excluded platforms is the
  documented way to catch unknown or unsupported platforms, so `all` matches an unknown platform.
- **Locations** (calls 10, 21, 24): `All` means any location; `AllTrusted` means locations marked
  trusted *and* MFA trusted IPs; "All Compliant Network locations" is referenced by id
  `3d46dbda-8382-466a-856d-eb00cbc6b910`; selected locations match when the user connects from one
  of them.
- **Risk** (call 25): risk-based policies apply only when the sign-in or user risk level matches a
  configured level.
- **Device filter** (calls 8, 14, 31): `mode` include or exclude; rule syntax as for dynamic
  membership rules. For an unregistered device every attribute is null: positive operators don't
  apply the filter, negative operators do. With extensionAttribute1-15 on a registered device that
  isn't under device management, the policy applies only if the device is compliant or hybrid joined.
  Operators work with or without the leading hyphen. Precedence (high to low): comparisons, -not,
  -and, -or.
- **User actions and authentication context** (calls 16, 17): a policy targets applications, user
  actions or authentication context. A user-action policy is about that action, not an application
  sign-in.
- **Users** (calls 7, 27, 33): included users, groups and roles are in scope unless explicitly
  excluded. Groups apply to nested members. Directory roles are built-in roles actively assigned.
  Guest types are a multi-valued property, and tenants are either all or an enumerated list.
- **Workload identity and agent members** (calls 4, 19): `clientApplications`,
  `servicePrincipalRiskLevels` and the beta agent members target non-user identities.

## Decisions where the docs were silent or ambiguous

1. **Evaluated list.** `data/evaluated_conditions.json` lists every evaluated condition member, down
   to leaves (for example `conditions.devices.deviceFilter.mode`), so an unknown member *inside* a
   filter or guest selector is gated too. Its `notEvaluated` map documents the modelled members that
   are deliberately left out: `insiderRiskLevels`, `authenticationFlows`,
   `applications.includeAuthenticationContextClassReferences`, `servicePrincipalRiskLevels`,
   `clientApplications` and the beta agent members.
2. **OData annotations** (keys containing `@`, such as `@odata.type` and
   `authenticationStrength@odata.context`) are never members. An object that holds only annotations
   counts as `{}`.
3. **Top-level policy members** that aren't modelled are gated like condition members.
   Read-only metadata the docs list (`createdDateTime`, `modifiedDateTime`, `templateId`) is
   modelled.
4. **Strength resolution:** look the id up in the caller's `StrengthCatalog` first, then use the
   `allowedCombinations` the policy response carried inline. Neither, or an empty list, means
   StrengthUnknown.
5. **Multifactor combinations:** a single method counts if it is in `singleMethods`. A combination
   of two or more methods counts only if it equals (as a set) one of the multi-method combinations
   of the built-in Multifactor authentication strength. Anything else, including `unknownFutureValue`,
   is not multifactor. `requirementsSatisfied` is not used, because the docs read don't say what it
   holds for custom strengths.
6. **Q1, grant:** under AND (or with a single control), `mfa` or a fully multifactor strength gives
   Yes, whatever else is ANDed. Under OR, any alternative that is not MFA gives
   `No(OrWithOtherControl)`. An OR whose every alternative is MFA gives Yes; the docs say mfa and
   strength can't share a policy, so that case shouldn't occur. With two or more controls and no
   `AND`/`OR` operator, the answer is NotEvaluated (`grantControls.operator`). The portal default
   is "all", but the docs read don't say what a missing operator means in Graph JSON.
7. **Q1, check order:** gate, then state, then the narrowing conditions in the order of the task
   list, then the grant. A report-only policy with an unknown member is NotEvaluated, not
   No(ReportOnly), because an unknown member makes *every* answer about the policy NotEvaluated.
8. **Q2: NotEvaluated wins over DoesNotApply** within a policy. If one condition can't be decided,
   the policy is NotEvaluated even when another condition fails, because nothing becomes coverage
   (or non-coverage) by default. Unit test `unknown_beats_fail_across_conditions`.
9. **Q2: combined NotEvaluated wins over Blocked:** any enabled policy whose applicability or grant
   can't be evaluated makes the outcome NotEvaluated, naming the first such policy by id.
10. **Q2 grant mapping:** `mfa` and fully multifactor strengths map to MFA; `compliantDevice` and
    `domainJoinedDevice` map to device; `block` maps to Blocked. Everything else (approvedApplication,
    compliantApplication, passwordChange, riskRemediation, unknown values, termsOfUse,
    customAuthenticationFactors, and strengths that aren't fully multifactor or can't be resolved)
    doesn't map to an outcome. Any of them in the grant of an applying enabled policy makes the
    outcome NotEvaluated, under AND or OR: under OR, the weakest alternative could be the one that
    can't be named.
11. **Q2: weakest total requirement.** Requirement sets are tried from weakest to strongest:
    nothing, device-only sets, then MFA sets. The first set that meets every applying policy (each
    through one of its alternatives) *and* that the case can meet wins. A compliant device meets
    `compliantDevice`; an unmanaged device never meets `domainJoinedDevice`; a managed or compliant
    device might meet it, but the case doesn't say, so that set gives NotEvaluated. MFA is assumed
    possible for the account (method registration isn't modelled). If no set can be met, the
    weakest set that meets every policy is reported (for example DeviceOnly for "compliantDevice" on
    an unmanaged device). Combining across policies, not per policy, follows "all applicable policies
    must be satisfied": "mfa OR compliantDevice" plus "mfa" on a compliant device is MfaOnly, not
    MfaPlusDevice.
12. **Case "All" applications** means "every application": only a policy for `All` with no excluded
    application covers it.
13. **Application suites:** `includeApplications`/`excludeApplications` values that aren't GUIDs (other
    than `All` and `None`), such as `Office365` and `MicrosoftAdminPortals`, are suites whose
    members the case doesn't list. They give NotEvaluated unless the case application is listed by
    id.
14. **applicationFilter** is evaluated in Q1 (it narrows) and always NotEvaluated in Q2 (the case
    carries no application attributes).
15. **Device filter in Q2:** evaluated only from `case.deviceAttributes` (a map of attribute to
    string or null). A missing attribute, an unhandled operator (`-match`, `-not`, `-any`, `-all`),
    collection attributes (`physicalIds`, `systemLabels`), a parse the evaluator doesn't understand,
    or a comparison whose result depends on letter case all give NotEvaluated.
    `extensionAttributeN` is used only when the case device is compliant (see the doc rule above).
16. **Locations in Q2:** the case gives a named location id (or none), and optionally
    `trustedLocation` and `compliantNetwork`. `AllTrusted` and the compliant-network id need those
    flags; when they are absent the policy is NotEvaluated. A sign-in is assumed to match one named
    location at most.
17. **Platforms and locations with exclusions but no inclusions** give NotEvaluated (not described
    in the docs read).
18. **Client app types:** `easSupported` (and the deprecated `easUnsupported`) against a case of
    `exchangeActiveSync` gives NotEvaluated, because the case doesn't carry platform support.
19. **Guests:** `Account.guest` means "a guest or external user of any kind". An optional
    `Account.guestType` holds its `conditionalAccessGuestOrExternalUserTypes` value. A guest selector
    needs that type, and with enumerated tenants it also needs the home tenant (not carried), so
    both cases give NotEvaluated. The legacy `GuestsOrExternalUsers` keyword in
    `includeUsers`/`excludeUsers` matches any guest.
20. **Value comparisons** for enum-like values (platforms, client app types, risk levels, `All`,
    `AllTrusted`) ignore ASCII case. Ids and guest types are compared exactly.
21. **Disabled policies** appear in `Evaluation.disabled` and nowhere else. A policy whose state is
    unknown appears in `Evaluation.policies` as NotEvaluated (`state`) and makes the outcome
    NotEvaluated.
22. **Vectors** may carry an optional `strengths` array (Graph `authenticationStrengthPolicy`
    objects) that builds the catalog. This field is beyond the task's `{name, policy, expected}` /
    `{name, policies, case, account, expected}` shapes.
23. **Dependencies:** `serde` (derive) and `serde_json`, both named in the task. `Cargo.lock` was not
    regenerated, because no toolchain was available; `cargo` updates it on the first build. CI runs
    without `--locked`.

## Prompt vs docs

- **Trusted locations.** The task's sign-in case has "a named location id, or none". The docs say
  `AllTrusted` also covers MFA trusted IPs, which aren't named locations, so a location id alone
  can't decide it. The case therefore has an optional `trustedLocation` flag, and without it an
  `AllTrusted` policy is NotEvaluated.
- **Guest types.** The task's account has "guest or not". The docs let policies select guest
  *types* and *tenants*, so the account has an optional `guestType`, and a selector the account
  can't answer is NotEvaluated.
- **servicePrincipalRiskLevels and insiderRiskLevels** are in the task's list of narrowing conditions
  ("No naming it, or NotEvaluated"). Per the docs, service principal risk applies to workload
  identities, and insider risk comes from an adaptive-protection signal that a case doesn't carry.
  Both are NotEvaluated, as the required vectors ask.
- **Hybrid join.** The task's device state is compliant / managed not compliant / unmanaged. The docs'
  `domainJoinedDevice` control means a hybrid joined device, which those states don't decide (except
  unmanaged), so that control can give NotEvaluated.
- **No-order hypothesis.** Confirmed for matching. The docs do describe an order for *prompting*
  unmet grant controls in phase 2, and "block" stops enforcement. Neither changes the combined
  outcome computed here.
- **Legacy clients and MFA.** The docs say Exchange ActiveSync users are blocked when MFA, terms of
  use or custom controls are required, because basic authentication can't satisfy them. The task's
  outcomes describe what is *required*, so an EAS case with an MFA policy reports MfaOnly, not
  Blocked. Open question below.

## Mutants and the twins that kill them

| Mutant | Killed by |
|--------|-----------|
| unknown-member check removed (gate returns nothing) | vectors `notevaluated-fooConditions`, `foo-conditions-not-evaluated`; unit `gate::unknown_condition_member_is_named_and_empty_one_is_not` |
| evaluated list ignored or hard-coded instead of read from data | unit `gate::listed_member_passes_and_removing_it_from_the_list_fails`; test `every_evaluated_member_has_a_vector` |
| modelled-but-unlisted members treated as evaluated | vectors `notevaluated-insiderRiskLevels`, `notevaluated-servicePrincipalRiskLevels`, `notevaluated-authenticationFlows`, `notevaluated-authenticationContext`, `notevaluated-beta-agentIdRiskLevels` |
| nested unknowns not captured (flatten removed) | unit `policy::unknown_members_are_captured_at_every_level`; vectors `notevaluated-unknown-users-member`, `notevaluated-unknown-applications-member`, `notevaluated-unknown-deviceFilter-member` |
| grant or session unknowns ignored | vectors `notevaluated-unknown-grant-member`, `notevaluated-unknown-session-member`, `unknown-session-member-not-evaluated` |
| "set" counts `[]`, `null` or `{}` as set | vector `unset-unknown-member-is-ignored` (and every Yes vector, since the base policy has `servicePrincipalRiskLevels: []`); unit `policy::set_means_present_and_not_empty` |
| report-only treated as enabled | vectors `report-only`, `report-only-block-does-not-change-outcome` |
| disabled treated as enabled | vectors `disabled`, `disabled-block-does-not-change-outcome` |
| any one narrowing check removed | the matching `narrow-<member>` vector (one per condition) and unit `mfa::each_narrowing_condition_has_a_fail_twin` |
| "All"/"all" not recognised as unrestricted | vectors `locations-all-does-not-narrow`, `platforms-all-does-not-narrow`, `mfa-all-users-all-apps` |
| user/group scope treated as narrowing | vector `user-and-group-scope-does-not-narrow` |
| OR treated as AND in Q1 | vector `or-with-compliant-device` |
| termsOfUse / customAuthenticationFactors not counted as controls | vectors `or-with-terms-of-use`, `or-with-custom-control`, `or-mfa-terms-of-use-not-evaluated`, `and-mfa-custom-control-not-evaluated` |
| strength rule "any combination" instead of "every" | vector `strength-allows-single-factor`; unit `strength::every_combination_must_be_multifactor` |
| unresolvable strength treated as MFA | vectors `strength-unknown`, `strength-unknown-not-evaluated` |
| every multi-method combination counted as multifactor | unit `strength::combination_twins_ignore_order_and_spaces` (`password,email`) |
| session controls change the answer | vector `session-sign-in-frequency-every-time-keeps-yes` |
| missing operator defaulted | vector `operator-missing-with-two-controls` |
| block not seen in Q1 | vector `block` |
| OR picks the strongest alternative | vector `or-mfa-compliant-on-compliant-device` (DeviceOnly) |
| OR picks a device alternative the case can't meet | vectors `or-mfa-compliant-on-unmanaged-device`, `or-mfa-compliant-on-managed-not-compliant-device` |
| per-policy greedy choice instead of a combined minimum | vector `two-policies-combine-to-weakest-total`; unit `signin::combination_is_minimal_across_policies` |
| unmapped control rounded up to MFA | vectors `or-mfa-approved-application-not-evaluated`, `strength-single-factor-not-evaluated` |
| domainJoinedDevice treated as compliantDevice | vector `or-mfa-joined-on-compliant-device-not-evaluated` |
| missing risk treated as "no risk" | vectors `outcome-not-evaluated-sign-in-risk-missing`, `user-risk-missing-not-evaluated` |
| risk levels not compared | vectors `sign-in-risk-not-in-levels-does-not-apply`, `user-risk-not-in-levels-does-not-apply` |
| a failing condition beats an undecidable one | unit `signin::unknown_beats_fail_across_conditions` |
| exclusions ignored | vectors `excluded-by-group`, `excluded-by-user`, `excluded-by-role`, `guest-type-excluded`, `guests-keyword-excluded` |
| guest without a type treated as not excluded | vector `guest-type-unknown-not-evaluated` |
| enumerated tenants treated as all tenants | vector `guest-type-enumerated-tenants-not-evaluated` |
| first-match or input-order dependency | unit `signin::trace_is_sorted_by_id_and_order_does_not_matter` |
| unknown member in a report-only policy changes the outcome | vector `unknown-member-in-report-only-policy-does-not-change-outcome` |
| `AllTrusted` assumed false when unknown | vector `location-all-trusted-unknown-not-evaluated` |
| compliant network assumed when unknown | vector `compliant-network-unknown-not-evaluated` |
| unknown platform not matched by `all` | vector `platform-unknown-is-in-any-device` |
| `easSupported` treated as all EAS | vector `client-app-type-eas-supported-not-evaluated` |
| application suite treated as "no match" | vector `application-suite-not-evaluated` |
| case "All" covered despite excluded applications | vector `application-all-case-with-exclusions-does-not-apply` |
| user-action policy applied to an application sign-in | vector `user-action-policy-does-not-apply-to-app-sign-in` |
| device filter null semantics flipped | vector `device-filter-negative-operator-null-attribute-applies`; unit `device_filter::null_attribute_twins` |
| device filter guessed when letter case matters | vector `device-filter-case-dependent-not-evaluated` |
| device filter guessed without attributes | vector `device-filter-no-attributes-not-evaluated` |

## Not confirmed

- Whether device filter comparisons ignore letter case. The matcher refuses to decide when it would
  matter.
- What `includeLocations` empty with `excludeLocations` set means, and the same for platforms.
- Whether one sign-in can match more than one named location (overlapping ranges).
- What a missing `operator` means in Graph JSON when there are several controls.
- The members of the `Office365` and `MicrosoftAdminPortals` suites (the docs link to separate
  pages that weren't read).
- Whether `requirementsSatisfied: "mfa"` on a custom strength guarantees every combination is
  multifactor.
- The built-in Multifactor authentication strength's combinations differ between two doc pages:
  List authenticationStrengthPolicies includes `password,x509CertificateSingleFactor` and
  `password,x509CertificateMultiFactor`, and the Get policy example omits them. The data file follows
  the list response.
- Whether a managed (or compliant) device is hybrid joined. The case doesn't carry it.
- Whether the "Any device" platform choice is stored as `all` for sign-ins whose platform can't be
  identified. The docs' recommended "block unknown platforms" policy implies it, but don't say how
  it is stored.

## Open questions

1. Should the outcome model "required but impossible" (an EAS client with an MFA policy, or
   "compliantDevice" on an unmanaged device) as Blocked rather than reporting the requirement?
2. Should the case carry the device's join type, so `domainJoinedDevice` can be decided?
3. Should the account carry its home tenant, so enumerated external tenants can be decided?
4. Should application suites be resolved from a caller-supplied list?
5. Should the coverage map treat policies whose only undecided input is sign-in or user risk as a
   separate "risk-dependent" bucket instead of NotEvaluated?

# P2.1: five additions to the matcher

## What was added

1. **Can the case meet the requirement?** `Evaluation.can_be_met: Option<CanBeMet>`. `CanBeMet` is
   `Yes`, `No { policy_id, control, reason }` or `Unknown { path }`, and `Unmet` is the typed reason
   (`legacyClient`, `deviceNotCompliant`, `notHybridJoined`, `unsupportedPlatform`). It is `None`
   when the outcome is Blocked or NotEvaluated. The outcome is chosen exactly as before (decision 11
   above), so an impossible requirement is still reported as the requirement, never as Blocked.
2. **Join type.** `SignInCase.join_type` (JSON `joinType`) holds a device `trustType` value. It
   decides `domainJoinedDevice`, fills `trustType` for device filter rules, and makes
   `extensionAttributeN` usable on a hybrid joined device.
3. **Home tenant.** `Account.home_tenant_id` (JSON `homeTenantId`) decides guest selectors whose
   `externalTenants` are enumerated, for both include and exclude.
4. **Application suites.** `EvaluateOptions.suites` (`ApplicationSuites`, suite value to
   application ids) is supplied by the caller. A suite with no entry stays NotEvaluated, as before.
5. **Risk paths.** Every NotEvaluated reason already carried a member path. P2.1 adds
   `Outcome::condition_path()` and `PolicyResult::condition_path()`, the unit test
   `two_risk_conditions_give_two_paths`, the vector `risk-two-conditions-two-paths`, and a check in
   the vector runner. The check: every NotEvaluated outcome names a policy whose trace carries the
   same path (or applies, when the path is a grant member).

### API change: breaking

- `evaluate` and `applicability` gain one parameter, `&EvaluateOptions`. `EvaluateOptions` is
  `#[non_exhaustive]` with `new()` and `with_suites()`, so later inputs can be added without
  breaking callers again.
- `SignInCase`, `Account` and `Evaluation` gain public fields, which breaks callers that build
  them with struct literals.
- New public items: `CanBeMet`, `Unmet`, `EvaluateOptions`, `ApplicationSuites`, `HYBRID_JOINED`.

The JSON shapes are backward compatible: every new input field is optional, and the existing
vectors parse and give the same outcomes. Under semver for 0.x this calls for 0.2.0. The version in
`Cargo.toml` was not changed (see open questions).

### Vector format (backward compatible)

- `case.joinType`, `account.homeTenantId`: optional.
- `suites`: optional, top level, `{ "<suite value>": ["<app id>", ...] }`, passed in the options.
- `expected.canBeMet`: optional. Absent means "not asserted" (every P2 vector); `null` asserts
  `None`; otherwise `"yes"`, `{"no": {"policyId", "control", "reason"}}` or
  `{"unknown": {"path"}}`.

## Context7 calls (P2.1)

Same two libraries as P2 (*graph* = `/microsoftgraph/microsoft-graph-docs-contrib`, *entra* =
`/microsoftdocs/entra-docs`). Both ids were taken from the P2 list above, so no resolve call was
made.

| # | Tool | Library | Query |
|---|------|---------|-------|
| 35 | query-docs | entra | Require Microsoft Entra hybrid joined device grant control domainJoinedDevice trustType ServerAD |
| 36 | query-docs | entra | filter for devices trustType values AzureAD ServerAD Workplace meaning joined hybrid registered |
| 37 | query-docs | graph | conditionalAccessEnumeratedExternalTenants members tenant ids home tenant of guest or external user |
| 38 | query-docs | entra | legacy authentication Exchange ActiveSync other clients cannot do multifactor authentication blocked when MFA required |
| 39 | query-docs | entra | Conditional Access supported browsers device state compliant device policy browser support |
| 40 | query-docs | entra | Require multifactor authentication grant user not registered for MFA prompted to register combined registration |
| 41 | query-docs | graph | conditionalAccessApplications includeApplications Office365 MicrosoftAdminPortals app suite values |
| 42 | query-docs | entra | Require device to be marked as compliant grant control device not compliant or not enrolled user blocked enroll Intune |
| 43 | query-docs | entra | Conditional Access guest or external users specify external Microsoft Entra organizations tenant ID home tenant of the user |

## What the docs say (P2.1)

- **Join type** (calls 35, 36). The hybrid joined device control requires a Microsoft Entra hybrid
  joined device. `trustType` is `AzureAD` for Entra joined, `ServerAD` for hybrid joined and
  `Workplace` for Entra registered devices (the device filter attribute table, the dynamic group
  note, and the device export note all agree). The control "only supports domain-joined Windows
  down-level and Windows current devices" and doesn't count a private browser window.
- **Legacy clients** (call 38). Legacy authentication clients (`exchangeActiveSync` and `other`)
  "don't support MFA and don't pass device state information, so they're blocked by grant controls,
  like requiring MFA or compliant devices". The EAS paragraph says users are blocked when MFA,
  terms of use or custom controls are required. Modern authentication clients are `browser` and
  `mobileAppsAndDesktopClients`.
- **Browsers** (call 39). Any browser works for the policy, but to satisfy a device policy only
  listed operating system and browser pairs work, some only with a setting enabled, and the device
  check fails in private mode or with cookies disabled.
- **Compliant device** (calls 39, 42). The control supports Windows 10+, iOS, Android, macOS and
  Linux Ubuntu devices that are registered and enrolled. Devices must be registered before they can
  be marked compliant. A policy that requires a compliant device blocks users who haven't enrolled
  their devices.
- **MFA** (call 40). When Conditional Access requires MFA, a user without MFA methods is asked to
  register them when using the resource.
- **External tenants** (calls 37, 43). `externalTenants` holds "the tenant IDs of the selected types
  of external users": `membershipKind` `all`, `enumerated` (with `members`, a list of tenant ids) or
  `unknownFutureValue`. A sign-in records the guest's tenant as `externalTenantId`. Local guest
  users belong to the home tenant.
- **Suites** (call 41). `includeApplications`/`excludeApplications` take app ids, `All`, or the two
  documented suite values, whose contents are on separate pages.

## Decisions (P2.1)

24. **can_be_met is about the reported set.** The set the outcome names (decision 11) is checked
    control by control, in the order MFA, compliant device, hybrid joined device. Any control a doc
    says can't be met gives `No`, naming the policy (first by id) that needs the control within the
    set and the control as the policy writes it (`mfa`, the authentication strength, or the device
    control). Otherwise any undecided control gives `Unknown`. Otherwise the answer is `Yes`.
    NothingRequired is `Yes` (nothing to meet).
25. **Per control:**
    - legacy client: `No` (`legacyClient`) for every control;
    - client app type outside the four documented values: `Unknown` (`case.clientAppType`);
    - MFA on a modern client: `Yes`. One exception: when a policy asks for MFA through an
      authentication strength other than the built-in Multifactor one, the answer is `Unknown`
      (`account.authenticationMethods`), because such a strength may allow only methods the
      account hasn't registered;
    - compliant device: `No` (`deviceNotCompliant`) unless the case device is compliant;
      `windowsPhone` gives `No` (`unsupportedPlatform`); `linux` (the docs name Ubuntu only) or an
      unlisted platform gives `Unknown` (`case.platform`);
    - hybrid joined device: no join type gives `Unknown` (`case.joinType`); `AzureAD` or
      `Workplace` gives `No` (`notHybridJoined`); a non-Windows platform gives `No`
      (`unsupportedPlatform`);
    - any device control through `browser` gives `Unknown` (`case.browser`): the case doesn't say
      which browser, or whether the window is private. Through `mobileAppsAndDesktopClients` it
      gives `Yes`.
26. **Not modelled for Yes:** the Windows version (the docs say Windows 10+; a case device already
    marked compliant is taken as supported), device-code flow (device controls aren't supported
    there; a case is taken to be a sign-in on the device itself), and policies that restrict
    security info registration.
27. **Join type wins over device state** for `domainJoinedDevice`. The P2 rule "an unmanaged device
    never meets it" applies only when the case has no join type. Join type values are compared
    ignoring ASCII case. An unlisted value leaves the control undecided (NotEvaluated, as before).
28. **Join type in device filters:** it is added as `trustType` when the case's attributes lack it.
    If the attributes carry a different `trustType`, the case contradicts itself and the filter is
    NotEvaluated (`conditions.devices.deviceFilter.rule`).
29. **Home tenant:** compared exactly with `members`. Enumerated tenants without `members`, or a
    `membershipKind` other than `all` or `enumerated`, stay NotEvaluated. The NotEvaluated path is
    still the selector (`conditions.users.includeGuestsOrExternalUsers` or the exclude one), as in
    P2, whether the missing input is the guest type or the home tenant.
30. **Suites:** suite values are matched exactly against the map's keys. An excluded suite that
    covers the application takes the policy out, even when another excluded suite is unknown. An
    unknown included suite gives NotEvaluated unless the application is included some other way.
    The case application `All` is unchanged (any exclusion means "not every application").
31. **Path namespaces:** NotEvaluated reasons carry policy member paths (`conditions.*`,
    `grantControls.*`, `sessionControls.*`, `state`, or a top-level member). `CanBeMet::Unknown`
    carries input paths (`case.*`, `account.*`), so a report never mixes the two.

## Prompt vs docs (P2.1)

- **"The domain-joined device control means hybrid joined":** confirmed (`ServerAD`). The docs add
  two limits the prompt didn't mention. The control supports Windows only, and through a browser it
  depends on the browser and private mode. So a hybrid joined case gives `Yes` only from a
  non-browser client on Windows.
- **"Unknown, for example a client app type the docs don't cover":** the docs cover all four client
  app types, and they say legacy clients *can't* meet MFA or device controls. Those cases are
  therefore `No` (`legacyClient`), not `Unknown`. Only a value outside the four is `Unknown`.
- **Legacy clients and device controls:** the docs say legacy clients don't pass device state. So
  `compliantDevice` over `exchangeActiveSync` is `No` even on a compliant device. The outcome still
  reports DeviceOnly, as the prompt asks (P2 open question 1).
- **Device controls through a browser:** the prompt's "Yes only when the docs confirm" plus the
  browser support list (call 39) means no device control through `browser` can be `Yes` with the
  current case model. The vectors show it as `Unknown` (`case.browser`).
- **Home tenant naming:** the docs' sign-in record calls the guest's tenant `externalTenantId`. The
  prompt's `homeTenantId` was kept. For a local guest (`internalGuest`) the docs say the user
  belongs to the home tenant, so the caller should pass the resource tenant's id.

## Mutants and twins (P2.1)

| Mutant | Killed by |
|--------|-----------|
| can_be_met always Yes | vectors `can-be-met-no-*`, `can-be-met-unknown-*`; unit `can_be_met_twins` |
| can_be_met set for Blocked or NotEvaluated | vectors `can-be-met-none-when-blocked`, `can-be-met-none-when-not-evaluated`, `risk-two-conditions-two-paths` |
| legacy client treated as able to do MFA | vectors `can-be-met-no-mfa-on-exchange-active-sync`, `can-be-met-no-mfa-on-other-client` |
| unknown client app type treated as modern | vector `can-be-met-unknown-client-app-type` |
| device control through a browser counted as Yes | vectors `can-be-met-unknown-compliant-device-on-browser`, `join-type-hybrid-on-browser-can-be-met-unknown` |
| No names the wrong policy | unit `can_be_met_names_the_policy_that_needs_the_control` |
| custom strength counted as plain MFA for Yes | unit `custom_strength_twins` |
| unmet requirement turned into Blocked | vectors `can-be-met-no-*` (outcome still the requirement) |
| join type ignored | vectors `join-type-hybrid-meets-joined-device` and its twin `join-type-absent-joined-device-not-evaluated` |
| any join type treated as hybrid | vectors `join-type-entra-joined-does-not-meet-joined-device`, `join-type-registered-cannot-meet-joined-device`, `join-type-other-trust-type-filter-does-not-apply` |
| hybrid joined control allowed off Windows | vector `join-type-hybrid-on-macos-cannot-meet-joined-device` |
| join type not fed to device filters | vectors `join-type-decides-trust-type-filter` and twin `join-type-absent-trust-type-filter-not-evaluated`; unit `join_type_decides_a_trust_type_filter` |
| enumerated tenants treated as all, or as none | vectors `home-tenant-in-enumerated-tenants-applies`, `home-tenant-not-in-enumerated-tenants-does-not-apply`, and the exclude trio |
| missing home tenant guessed | vectors `home-tenant-missing-*` |
| suite map ignored | vectors `suite-map-includes-application-applies`, `suite-map-excludes-application-does-not-apply` |
| a suite missing from the map treated as "no match" | vectors `suite-map-without-entry-not-evaluated`, `suite-map-absent-*` |
| suite treated as covering every application | vector `suite-map-application-not-in-suite-does-not-apply` |
| risk conditions share one path | vector `risk-two-conditions-two-paths`; unit `two_risk_conditions_give_two_paths` |

## Open questions (P2.1)

1. Should the outcome selection use the MFA verdict too? Today it assumes MFA is always possible.
   For an EAS case with "mfa OR compliantDevice" on a non-compliant device, it reports MfaOnly
   (can't be met) rather than DeviceOnly (also can't be met).
2. Should the case carry the browser (and private mode), so device controls through a browser can
   reach `Yes`?
3. Should the case carry the authentication flow (device code), which the docs say device controls
   don't support?
4. Should the account carry its registered methods, so custom authentication strengths can be
   decided, and so registration restrictions can be modelled?
5. Version: the API change is breaking. Bump to 0.2.0 when tagging?
6. Two Context7 query strings (calls 41 and 42) name a Microsoft app suite value and Microsoft's
   device management service. They are kept verbatim in the `// doc:` comments for traceability.
   The name gate passes, but should those comments use a paraphrased query instead?
