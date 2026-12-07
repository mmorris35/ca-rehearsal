# P5b notes: sign-in with no app registration, and five fixes

This note records where each P5b rule comes from. It covers the default client, the browser as the
default flow, the consent and blocked-client messages, the narrower permissions, and the
eligibility join. It also lists the decisions taken where Microsoft's documentation was silent,
where the task's hypotheses met the docs, the mutants the twins kill, and what could not be
confirmed. Every such rule in `src/bin/ca-rehearsal/` (and the one library addition) carries a
`// doc: <library id> | <query> | <paraphrase>` comment. Each comment points to one of the calls
below, or, for a rule kept from P5a, to a call in [p5a-notes.md](p5a-notes.md).

## What was built

Library (pure, no I/O):

- `TenantSnapshot.eligibleRowsNotUsers`: the number of eligibility rows whose principal is not a
  user in the users read. It is omitted from JSON when zero, so the pinned P4 report is unchanged.
  When it is not zero, the report notes say so.

Binary (`src/bin/ca-rehearsal/`):

- `data/sign_in.json`: the default client (name and id) and the permissions, each with the reads
  it is asked for and why. `auth::permissions()`, `auth::default_client()`,
  `auth::permission_for(read key)`.
- `auth.rs`: `Client` (the default Microsoft client, or the one named with `--client-id`). The
  browser sign-in is split into `redirect_uri`, `authorize_url` and `browser`. The browser sign-in
  listens on `127.0.0.1` and `[::1]` on one port, with the redirect on `http://localhost:<port>/`.
  `classify` turns Entra codes into the errors `ConsentRequired`, `ClientBlocked` and
  `BlockedByConditionalAccess`. None of them is retried.
- `args.rs`: `--client-id` is optional (default: Microsoft Graph Command Line Tools), and
  `--device-code` picks the device code flow. `--browser` is accepted and does nothing. The help
  lists the permissions from the data.
- `app.rs`: the browser flow is the default. A 403 read line names the permission the read needs.
- `graph.rs`: the eligibility read has no `$expand=principal`. The group member reads are
  unchanged (see decision 6).
- `build.rs`: eligibility rows are joined on `principalId` against the users read. Rows whose
  principal is not a user are dropped from the users' roles and counted.
- Tests: `src/bin/ca-rehearsal/tests.rs` now has 28 tests (one Unix-only); the 7 new ones are listed
  in the mutant table. `tests/cli.rs` has 4 tests (one replaced, one added). One existing test was
  rewritten (`arguments_default_the_client_and_refuse_bad_values`). The committed fixture's
  eligibility URL lost its `$expand`.

No crate was added. No new I/O enters the library.

## Context7 calls

Library ids: `/microsoftgraph/microsoft-graph-docs-contrib` (*graph*), `/microsoftdocs/entra-docs`
(*entra*), `/websites/learn_microsoft_en-us_entra_identity-platform` (*idp*),
`/microsoftgraph/msgraph-sdk-powershell` (*pwsh*), `/microsoftdocs/entra-powershell-docs`
(*entra-pwsh*), `/websites/learn_microsoft_en-us_powershell_module` (*pwsh-module*).

| # | Tool | Library | Query | Used for |
|---|------|---------|-------|----------|
| 1 | resolve-library-id | Microsoft Graph PowerShell | Microsoft Graph Command Line Tools client id Connect-MgGraph interactive sign-in redirect URI consent | found the pwsh, entra-pwsh and pwsh-module ids |
| 2 | query-docs | graph | Microsoft Graph Command Line Tools application id 14d82eec-204b-4c2f-b7e8-296a70dab67e Microsoft Graph PowerShell consent delegated permissions | client id (nothing found) |
| 3 | query-docs | pwsh | Microsoft Graph Command Line Tools enterprise application 14d82eec-204b-4c2f-b7e8-296a70dab67e default client id delegated access consent | interactive browser sign-in prompts to consent; custom application with -ClientId |
| 4 | query-docs | graph | Graph PowerShell SDK Connect-MgGraph interactive sign-in consent prompt Microsoft Graph Command Line Tools enterprise application revoke permissions | nothing new |
| 5 | query-docs | pwsh | authentication.md default app Microsoft Graph Command Line Tools client id 14d82eec redirect uri http://localhost device code -UseDeviceCode | Connect-MgGraph supports the device code flow |
| 6 | query-docs | entra | Microsoft Graph Command Line Tools application ID 14d82eec-204b-4c2f-b7e8-296a70dab67e first-party application | "you may need to consent to allow the Microsoft Graph Command Line tools to have these permissions" (the app's name); first-party apps are owned by the Microsoft services tenant |
| 7 | query-docs | entra | verify first-party Microsoft applications in sign-in reports table application name application ID Microsoft Graph Command Line Tools | client id (no row found) |
| 8 | query-docs | entra | Microsoft Graph PowerShell 14d82eec-204b-4c2f-b7e8-296a70dab67e block users from using Microsoft Graph PowerShell service principal assignment required | how an admin disables an app; "You can't assign service principals as eligible to Microsoft Entra roles" |
| 9 | resolve-library-id | microsoftgraph-docs-powershell | Microsoft Graph PowerShell authentication commands, Microsoft Graph Command Line Tools enterprise app, revoke consent | no separate docs library |
| 10 | query-docs | graph | 14d82eec-204b-4c2f-b7e8-296a70dab67e | client id (nothing found) |
| 11 | query-docs | entra | 14d82eec-204b-4c2f-b7e8-296a70dab67e | client id (nothing found) |
| 12 | query-docs | pwsh | 14d82eec-204b-4c2f-b7e8-296a70dab67e ClientId default Microsoft Graph Command Line Tools | "When using the default ClientId, WAM remains enabled" |
| 13 | query-docs | pwsh-module | Microsoft Graph Command Line Tools application id 14d82eec-204b-4c2f-b7e8-296a70dab67e | client id (nothing found) |
| 14 | query-docs | pwsh | interactive authentication redirect uri localhost system browser MSAL public client Connect-MgGraph default app permissions consent tenant-wide admin | interactive browser: sign in and consent; no redirect address given |
| 15 | query-docs | entra | Microsoft Graph Command Line Tools enterprise application permissions admin consent grant Microsoft Graph PowerShell users consent review | consentType AllPrincipals (whole tenant) vs Principal (one user) |
| 16 | query-docs | entra | review permissions granted to enterprise applications Permissions page revoke admin consent Microsoft Entra admin center Enterprise applications All applications select app Security Permissions | the review and revoke click path; Admin consent and User consent tabs |
| 17 | query-docs | entra | Microsoft Graph PowerShell app ID Conditional Access target resources Microsoft Graph Command Line Tools appId table | client id (nothing found) |
| 18 | query-docs | idp | Microsoft Graph Command Line Tools client id public client redirect URI http://localhost | http only for localhost redirect URIs |
| 19 | query-docs | idp | reply-url localhost exceptions loopback 127.0.0.1 instead of localhost port ignored native apps redirect URI any port | loopback rules (decision 3) |
| 20 | query-docs | idp | AADSTS65001 consent_required AADSTS90094 admin consent required error codes reference user or administrator has not consented | AADSTS65001; admins consent for themselves or for the organization |
| 21 | query-docs | idp | AADSTS error codes table AADSTS90094 AADSTS90095 admin consent required AADSTS7000112 UnauthorizedClientApplicationDisabled AADSTS50105 not assigned to a role | AADSTS70001; the warning not to branch on AADSTS codes |
| 22 | query-docs | idp | AADSTS error codes AADSTS50011 redirect URI mismatch AADSTS700016 application not found AADSTS65004 user declined consent AADSTS50020 | AADSTS50011 InvalidReplyTo; AADSTS65004 |
| 23 | query-docs | idp | reference-error-codes AADSTS90094 AdminConsentRequired AADSTS90095 AdminConsentRequiredRequestAccess AADSTS7000112 application is disabled AADSTS50105 EntitlementGrantsNotFound | AADSTS90094, AADSTS90095, AADSTS50105; AADSTS90093 GraphUserUnauthorized |
| 24 | query-docs | entra | AADSTS90094 admin consent required error need admin approval unauthorized to consent user consent settings | AADSTS90093 and AADSTS90094 on the unexpected-consent page |
| 25 | query-docs | entra | disable user sign-in for an application enabled for users to sign in No error users see AADSTS7000112 application is disabled | "Enabled for users to sign-in?" No |
| 26 | query-docs | entra | restrict app to set of users assignment required Yes users not assigned get error AADSTS50105 Microsoft Graph PowerShell restrict access | "Assignment required?" Yes; AADSTS50105 |
| 27 | query-docs | idp | AADSTS7000112 UnauthorizedClientApplicationDisabled The application is disabled error code table | AADSTS7000112 |
| 28 | query-docs | idp | authorization code flow error response redirect error error_description query parameters consent_required interaction_required access_denied authorize endpoint | errors come back to the redirect URI |
| 29 | query-docs | graph | List group transitive members permissions table least privileged GroupMember.Read.All OData cast microsoft.graph.user transitiveMembers/microsoft.graph.user example | GroupMember.ReadBasic.All; the cast; Member.Read.Hidden |
| 30 | query-docs | graph | limited information returned for inaccessible member objects directoryObject only @odata.type and id permissions to read member type GroupMember.Read.All User.ReadBasic.All | members come with id and @odata.type |
| 31 | query-docs | graph | advanced query capabilities directory objects OData cast transitiveMembers microsoft.graph.user requires ConsistencyLevel eventual $count table | the cast needs ConsistencyLevel and $count, and uses an index that can lag |
| 32 | query-docs | graph | List group members permissions least privileged GroupMember.ReadBasic.All GET /groups/{id}/members/microsoft.graph.user | direct members: GroupMember.ReadBasic.All |
| 33 | query-docs | graph | group-list-members response example $select=id @odata.type #microsoft.graph.user value members response directoryObjects | @odata.type is returned for APIs that may return several types |
| 34 | query-docs | graph | eventual consistency index advanced queries directory objects ConsistencyLevel eventual delay recent changes not reflected propagation | the index store behind advanced queries |
| 35 | query-docs | graph | User.ReadBasic.All permission basic profile properties displayName givenName mail photo surname userPrincipalName id only; accountEnabled userType require User.Read.All | users permission |
| 36 | query-docs | graph | Get group permissions table least privileged delegated GroupMember.Read.All Group.ReadBasic.All GET /groups/{id} | memberOf, members: GroupMember.ReadBasic.All |
| 37 | query-docs | graph | group-get-permissions include file Get group least privileged delegated GroupMember.Read.All | (repeated members tables) |
| 38 | query-docs | graph | List roleDefinitions directory permissions table least privileged delegated RoleManagement.Read.Directory unifiedRoleDefinition list | role definitions: RoleManagement.Read.Directory |
| 39 | query-docs | graph | permissions reference GroupMember.ReadBasic.All DisplayText description AdminConsentRequired read group memberships basic properties | GroupMember.ReadBasic.All and GroupMember.Read.All descriptions |
| 40 | query-docs | graph | api-reference v1.0 group-get.md Get group permissions Delegated work or school account least privileged | Get group permissions |
| 41 | query-docs | graph | List roleEligibilityScheduleInstances optional query parameters $select $filter $expand principal roleDefinition permissions least privileged RoleEligibilitySchedule.Read.Directory | eligibility read and permission |
| 42 | query-docs | graph | unifiedRoleEligibilityScheduleInstance properties principalId memberType relationships principal directoryObject group eligible members PIM | eligibility row fields |
| 43 | query-docs | entra | sign-in logs application Microsoft Graph Command Line Tools AppId filter Graph PowerShell sign-ins KQL AppDisplayName | client id (nothing found) |
| 44 | query-docs | entra-pwsh | Microsoft Graph Command Line Tools application id 14d82eec-204b-4c2f-b7e8-296a70dab67e Connect-Entra default client | client id (nothing found) |
| 45 | query-docs | entra-pwsh | create custom application why: default Microsoft Graph Command Line Tools enterprise app permissions granted accumulate shared by all users isolate permissions redirect URI http://localhost public client | a custom app "to isolate and limit the permissions granted"; Public client/native with `http://localhost` |
| 46 | query-docs | pwsh | use delegated access with a custom application for Microsoft Graph PowerShell redirect URI http://localhost Mobile and desktop applications Microsoft Graph Command Line Tools permissions accumulate | nothing new |

## Reads and the permission the docs name for each

| Read (snapshot key) | Request | Least privileged in the docs | Asked for | Call |
|---|---|---|---|---|
| `policies` | `GET /identity/conditionalAccess/policies` | Policy.Read.All | Policy.Read.All | P5a 9 |
| `namedLocations` | `GET /identity/conditionalAccess/namedLocations` | Policy.Read.All | Policy.Read.All | P5a 10 |
| `authenticationStrengthPolicies` | `GET /policies/authenticationStrengthPolicies` | Policy.Read.AuthenticationMethod (Policy.Read.All accepted) | Policy.Read.All | P5a 30 |
| `users` | `GET /users?$select=...accountEnabled` | User.ReadBasic.All, but its basic profile has no userType, externalUserState or accountEnabled | User.Read.All | 35 |
| `group:<id>` | `GET /groups/{id}?$select=id,displayName` | Group-NestingSupport.ReadWrite.All (a write permission); read-only alternatives include GroupMember.Read.All and Group.ReadBasic.All | GroupMember.Read.All | 40, 39 |
| `groupTransitiveMembers:<id>` | `GET /groups/{id}/transitiveMembers?$select=id` | GroupMember.ReadBasic.All (GroupMember.Read.All higher) | GroupMember.Read.All | 29 |
| `groupMembers:<id>` | `GET /groups/{id}/members?$select=id` | GroupMember.ReadBasic.All (GroupMember.Read.All higher) | GroupMember.Read.All | 32 |
| `roleDefinitions` | `GET /roleManagement/directory/roleDefinitions?$select=...` | RoleManagement.Read.Directory | RoleManagement.Read.Directory | 38 |
| `roleAssignmentScheduleInstances` | `GET .../roleAssignmentScheduleInstances?$expand=principal` | RoleAssignmentSchedule.Read.Directory (RoleManagement.Read.Directory accepted) | RoleManagement.Read.Directory | P5a 16, 20 |
| `roleEligibilityScheduleInstances` | `GET .../roleEligibilityScheduleInstances` | RoleEligibilitySchedule.Read.Directory (RoleManagement.Read.Directory accepted) | RoleManagement.Read.Directory | 41 |

The list in `data/sign_in.json` is the smallest set of read-only permissions that covers every
row:

- **Policy.Read.All** is needed for the policies anyway, and it also covers strengths, so the
  lower `Policy.Read.AuthenticationMethod` is not added.
- **User.Read.All** is needed for three fields that `User.ReadBasic.All` doesn't give.
- **GroupMember.Read.All** is needed for the group read. `GroupMember.ReadBasic.All` is not in
  Get group's table, and the table's least privileged entry is a write permission. It covers the
  member reads too. The alternative, `GroupMember.ReadBasic.All` plus `Group.ReadBasic.All`, is two
  permissions; the docs don't rank the pair against `GroupMember.Read.All`.
- **RoleManagement.Read.Directory** is the least privileged for role definitions, and it covers
  both schedule reads, so the two lower schedule permissions are not added.

`Directory.Read.All` is gone. The twin `scope_list_equals_the_data_list_and_covers_every_read`
checks that every read in the fixture is named by exactly one permission.

## What the docs say, rule by rule

- **The default client** (calls 3, 5, 6, 12, 14, 45). Microsoft Graph PowerShell users "may need
  to consent to allow the Microsoft Graph Command Line tools to have these permissions" the first
  time, so that is the client Connect-MgGraph signs in with. Connect-MgGraph signs in through an
  interactive browser or the device code flow, so the client accepts public client flows. With
  the default ClientId, sign-in through the Windows broker (WAM) stays on. A custom app is for
  isolating and limiting the permissions granted; it is registered as a public client with
  `http://localhost`. **The application id is not given by any doc found** (calls 2, 7, 10, 11,
  13, 17, 43, 44).
- **Loopback redirect** (calls 18, 19). `http` is allowed only for localhost. For localhost the
  port is ignored when matching, and "this is only true for localhost redirect URIs". The docs
  prefer `127.0.0.1`, but an `http` `127.0.0.1` redirect URI must be added through the app's
  manifest. `[::1]` isn't supported as a redirect URI.
- **Errors at the redirect** (calls 22, 28). The authorize endpoint may send `error` and
  `error_description` to the redirect URI. `AADSTS50011` (InvalidReplyTo) means the reply address
  doesn't match the app's, and the login server does not redirect to an address that isn't
  registered.
- **Consent codes** (calls 20, 23, 24). `AADSTS65001` DelegationDoesNotExist (the user or
  administrator hasn't consented), `AADSTS90094` AdminConsentRequired, and `AADSTS90095`
  AdminConsentRequiredRequestAccess (the admin consent workflow tells the user to ask an admin).
  `AADSTS65004` is UserDeclinedConsent.
- **Blocked client codes** (calls 21, 23, 25, 26, 27). An administrator blocks an app by setting
  "Enabled for users to sign-in?" to No. They restrict it to assigned users with "Assignment
  required?" Yes. The codes are `AADSTS7000112` UnauthorizedClientApplicationDisabled,
  `AADSTS70001` UnauthorizedClient (the application is disabled) and `AADSTS50105`
  EntitlementGrantsNotFound (the user isn't assigned).
- **Consent scope** (calls 15, 16, 20). Administrators can grant consent for themselves or for the
  entire organization. A grant for all users can't be revoked by a single user. Review and revoke
  is at Entra ID > Enterprise apps > All applications > (the app) > Permissions. The Admin consent
  tab holds organization grants, which can be revoked there. The User consent tab holds per-user
  grants, which the portal can't revoke (Graph or PowerShell can).
- **Member types** (calls 29, 30, 31, 33). Graph returns `@odata.type` for APIs that may return
  several types, List group members among them. With GroupMember.Read.All only `id` and
  `@odata.type` are filled in. The cast `/transitiveMembers/microsoft.graph.user` needs
  `ConsistencyLevel: eventual` and `$count`, and uses an index "that might not be up to date with
  recent changes". Hidden-membership groups need `Member.Read.Hidden`.
- **Eligibility rows** (calls 8, 41, 42). They carry `principalId`, `roleDefinitionId`,
  `directoryScopeId` and `memberType`. The read supports `$select`, `$filter` and `$expand`.
  Service principals can't be eligible for Microsoft Entra roles, so a principal that is not a
  user is a group.

## Decisions

1. **Default client id `14d82eec-204b-4c2f-b7e8-296a70dab67e`** (the task's hypothesis), named
   Microsoft Graph Command Line Tools, kept as data in `data/sign_in.json`. The name, and that it
   is a public client for both flows, come from the docs. The id does not (see Not confirmed). The
   operator can check it: the sign-in and consent pages name the app, and the Enterprise apps
   entry shows its Application ID. `--client-id` overrides it.
2. **The browser is the default flow**, and the device code flow runs only with `--device-code`.
   `--browser` is accepted and does nothing; given with `--device-code`, the device code flow
   wins.
3. **The redirect stays `http://localhost:<port>/`** (fix B4). The docs confirm the any-port rule
   only for localhost. An `http` `127.0.0.1` redirect must be registered explicitly, and nothing
   says Microsoft's client has one. So the tool does not redirect to `127.0.0.1`. To make the
   browser and the listener agree, it listens on `127.0.0.1` and `[::1]` on the same port, so
   either answer to `localhost` reaches it. When `[::1]` is not available, only `127.0.0.1` is
   used. Microsoft's client has no documented loopback redirect, so device code stays its
   fallback. With the default client the run prints that the page names Microsoft Graph Command
   Line Tools, and to rerun with `--device-code` if the browser shows `AADSTS50011`. The timeout
   message says the same.
4. **Consent and blocked client.** The Entra codes in the error (from the token endpoint's
   `error_codes`, or the `AADSTS` codes in the redirect's `error_description`) pick one of three
   one-line messages. "needs an administrator's consent (AADSTSn)" points to an administrator
   consenting once, or to `--client-id`. "your organization blocks Microsoft Graph Command Line
   Tools for this sign-in (AADSTSn)" points to `--client-id` or an administrator. The third is the
   Conditional Access block from P5a. With the operator's own client, the line names "the app you
   named with --client-id" and does not suggest `--client-id`. Every refused sign-in stops at
   once; a code outside these lists is printed as it came, as in P5a.
5. **Scopes** (fix B5): `Policy.Read.All`, `User.Read.All`, `GroupMember.Read.All`,
   `RoleManagement.Read.Directory` (see the table). A read that comes back 403 prints the
   permission it needs, from the same data.
6. **Transitive members: the cast is not used** (fix B2). The task asks for the user cast *if*
   `@odata.type` can be missing with `$select=id`. The docs say Graph returns `@odata.type` on
   collections that may hold several types, List group members among them, and that with
   GroupMember.Read.All every member comes with `id` and `@odata.type` (calls 30, 33). So the
   condition is not met. The cast would also need `ConsistencyLevel: eventual` and `$count`, and
   it reads an index that may lag behind recent membership changes (call 31). A lagging index
   would give silently stale membership, which this tool must never treat as complete. The reads
   stay as they were. A member without a type still makes the group read partial, so a wrong
   reading of the docs shows as "not evaluated", never as a decision. Had the cast been used,
   the dropped-member count would disappear: Graph would return only users, so devices, service
   principals, contacts and groups would never reach the tool to be counted. The report could no
   longer say how many were left out. The count and its note stay.
7. **Eligibility rows** (fix B1). No `$expand=principal`. Each row is joined on `principalId`
   against the users read. A user principal becomes that user's eligible role, as before; with a
   memberType other than Direct, it is a role through a group. A row whose principal is not a user
   read here is dropped from the users' roles and counted in `eligibleRowsNotUsers`, with a report
   note. Service principals can't be eligible, so such a row is a group's. It is kept as a role
   held through that group (P5a decision 12, fix B3). The group is read when a policy names the
   role, and the activated rows that depend on it stay not evaluated. An expanded `principal` in
   an older snapshot is ignored for eligibility rows. The active role read keeps
   `$expand=principal`; the task's fix names the eligibility read only.
8. **Roles held through role-assignable groups stay not evaluated** (fix B3). No change; the
   library twin `role_through_a_group_is_not_evaluated_until_confirmed` and the binary twin
   `a_group_that_holds_a_named_role_is_read_and_its_members_are_not_evaluated` are kept.
9. **The snapshot format version stays 1.** The shape is unchanged; only the eligibility URL
   lost its `$expand`.

## Prompt vs docs

- **Branching on AADSTS codes.** The task asks for the message to be chosen by the AADSTS code.
  The docs warn: "DO NOT use AADSTS error codes or their message strings as literals in your
  application's code", because they may change (call 21). The tool uses the codes only to pick the
  wording of a message for a sign-in that stops anyway. An unknown or changed code still stops,
  printing its codes, so a change on Microsoft's side can only make a message less specific.
- **"The consent is a tenant-wide grant."** The docs say an administrator can consent for
  themselves or for the whole organization. A grant for themselves is per user (consentType
  Principal, under the User consent tab, which the portal can't revoke). The README describes both
  and gives the click path for each tab.
- **"Least-privileged permissions."** For Get group, the least privileged permission the docs
  list is `Group-NestingSupport.ReadWrite.All`, a write permission. The tool stays read-only and
  asks for `GroupMember.Read.All`, which the same table lists. For the member reads
  `GroupMember.ReadBasic.All` would be lower, but it does not cover Get group. For strengths and
  the schedules, a lower permission exists, but the permission already needed for another read
  covers them.
- **Confirm the client id from the docs.** Not found in ten calls; kept as the task's hypothesis
  (decision 1).
- **Confirm the redirect URI Microsoft's client accepts.** Not found. The docs describe custom
  apps for Microsoft Graph PowerShell as registered with `http://localhost`, and say the default
  ClientId keeps the Windows broker on. Device code is kept as the fallback, as the task asks for
  that case.
- **"Listen and redirect on 127.0.0.1."** The docs prefer `127.0.0.1`, but they confirm the
  any-port rule only for localhost, and an `http` `127.0.0.1` redirect needs explicit
  registration. So the redirect stays on localhost, and the listener covers both loopback addresses
  (decision 3).
- **Transitive members through the user cast.** The condition the task gives is not met by the
  docs, and the cast reads an index that can lag (decision 6).
- **AADSTS90093.** The error reference calls it GraphUserUnauthorized, while the consent
  troubleshooting page uses it for "requesting permissions you aren't authorized to grant". Since
  the two disagree, 90093 is not in either list and is printed as it came.

## Mutants and the twins that kill them

| Mutant | Killed by |
|--------|-----------|
| no default client (or another id) when `--client-id` is not given | `no_client_id_signs_in_with_microsofts_client_in_a_browser` (`client_id` in the authorize request and in the code redemption); `arguments_default_the_client_and_refuse_bad_values` |
| `--client-id` ignored in either flow | `client_id_overrides_microsofts_client` (authorize request, redemption form, no Microsoft name printed) |
| device code used without `--device-code`, or the browser used with it | `no_client_id_signs_in_with_microsofts_client_in_a_browser` (one POST, to `/token`, `authorization_code`); `client_id_overrides_microsofts_client` (`/devicecode` first with `--device-code`) |
| `--browser` changes anything | `arguments_default_the_client_and_refuse_bad_values` (same arguments with and without it) |
| requested scopes differ from the data list, or one flow asks for other scopes | `scope_list_equals_the_data_list_and_covers_every_read`; the authorize `scope`, the redemption form and the device code form are compared with `auth::scope` |
| `Directory.Read.All` or a write permission back in the list; a read with no permission | `scope_list_equals_the_data_list_and_covers_every_read`; `tests/cli.rs` `help_names_the_permissions_and_the_default_flow` |
| consent code not recognised, retried, or the way forward missing | `consent_required_is_named_once_and_not_retried` (browser via `localhost`; each of 65001, 90094, 90095 through the device code flow: one request, one poll) |
| blocked-client code not recognised, retried, or the way forward missing | `blocked_client_is_named_once_and_not_retried` (each of 7000112, 70001, 50105: one POST, no wait; own client named; 65004 printed as it came) |
| PKCE verifier or redirect URI differ between authorize and redemption | `no_client_id_signs_in_with_microsofts_client_in_a_browser` |
| redirect on another host than localhost, or a fixed port | `loopback_redirect_is_localhost_with_the_port`; the browser twins parse the port from the redirect |
| listener on one loopback address while the browser uses the other | `consent_required_is_named_once_and_not_retried` connects to `localhost` (any resolution); the default twin connects to `127.0.0.1` |
| eligibility joined through an expanded principal, or non-user rows kept as user roles | `eligibility_rows_are_joined_on_principal_id_and_non_users_counted` (an expanded principal that claims "user" is ignored; the row is counted, noted, and kept as a group's role) |
| eligibility read still asks for `$expand` | same test; `replay_gives_the_same_files_as_the_live_run` (the live URLs equal the committed fixture's) |
| 403 line without the permission | `users_403_makes_the_whole_matrix_not_evaluated` |
| Conditional Access block message still points to `--browser` | `conditional_access_block_of_the_device_code_flow_is_reported_once` |

The P5a twins are kept. The live-run tests now pass `--device-code` (and their own `--client-id`),
because the browser is the default.

## Not confirmed

- **The default client's application id.** No doc found gives the application id of Microsoft
  Graph Command Line Tools; ten calls looked for it. The tool uses the task's value. If it is
  wrong, the sign-in fails at Microsoft's sign-in service (for example `AADSTS700016`, application
  not found) and nothing is read. The operator can check the id under Enterprise apps.
- **The redirect URIs Microsoft's client accepts.** Not documented. If `http://localhost` is not
  among them, the browser shows `AADSTS50011` and the run says to use `--device-code`.
- Whether the sign-in service and consent page show anything other than the app's name for
  Microsoft's client (for example a verified publisher). The README promises only the name.
- Whether `$expand=principal` on the active assignment instances still returns `@odata.type` with
  `GroupMember.Read.All` and `User.Read.All` instead of `Directory.Read.All`. The limited-information
  rule (call 30) says `@odata.type` and `id` are returned for objects the app can't read in full.
  If the type is missing, the P5a fallback applies (a principal not in the users read is read as
  a group whose members are unknown).
- That `GroupMember.Read.All` reads the members of every group a policy names. Hidden-membership
  groups need `Member.Read.Hidden` (call 29), which the tool does not ask for. Such a group's read
  fails and its cells are not evaluated.
- Whether a role-assignable group can be eligible, so that its eligibility row reaches this tool
  (the docs found say only that service principals can't be eligible).
- The code has not been compiled here (no toolchain). The browser twins use real loopback
  sockets on `127.0.0.1` (and `localhost`) with short real waits. A test machine without loopback
  networking would fail them.

## Live check, 2026-12-07 (outside the sandbox)

Redirect check for the default client without signing anyone in: an authorize request with prompt=none, which Entra answers by validating the redirect first. A redirect it accepts comes back as a 302 to that address with error=login_required; one it rejects gets an error page and no redirect.
- http://localhost:54321/ and http://localhost: accepted (302 with login_required). Any port works on localhost, as the code assumes.
- http://127.0.0.1:54321/: rejected (error page, no redirect). The loopback must stay on localhost.
- https://evil.example.com/cb: rejected (the negative control).
A full sign-in with the default client against a real tenant is still to be done; the first attempt (device code) expired before anyone signed in.
