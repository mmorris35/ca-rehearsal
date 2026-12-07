# P5a notes: the read-only command line for the coverage report

This note records where every sign-in step, Graph request, permission and paging rule comes from,
the decisions taken where Microsoft's documentation was silent, where the task's hypotheses met
the docs, the mutants the twins kill, and what could not be confirmed. Every such rule in
`src/bin/ca-rehearsal/` (and the small library additions) carries a
`// doc: <library id> | <query> | <paraphrase>` comment that points back to one of the calls
below, or, where a P2 or P4 rule is reused, to a call listed in [p2-notes.md](p2-notes.md) or
[p4-notes.md](p4-notes.md).

## What was built

Library (pure, no I/O):

- `SignInCase.location` now says that `None` means "from no named location, IP or country"
  (unless `location_kind_only` is set).
- `cases::tenant_cases`: one case set per named location (naming its id; for a country location,
  its countries), one set from outside every named location, and the compliant-network cases of
  the case file as written, each with the device, platform, client, application and browser
  dimensions of `data/cases.toml`. `CaseSpec` gained `countries` and `outsideNamedLocations` (both
  omitted from JSON when empty, so the pinned P4 report is unchanged). Capped, with
  `TooManyCases` naming the count, the cap and the per-location count.
- `coverage`: `NamedLocation` keeps its Graph type and countries; `GroupRead` counts the non-user
  members dropped (shown in the report notes); `GroupRoleAssignment` and
  `Missing::RoleThroughGroup` (a role that may reach a user through a group is not evaluated);
  `Header.matrixNotEvaluated` (set when the users read is unavailable).

Binary (`src/bin/ca-rehearsal/`, its own module tree; all network, file and clock access):

- `clouds.rs` + `data/clouds.json`: cloud name, login host, Graph host; the exact https host
  check.
- `limits.rs` + `data/cli_limits.json`: page cap, retries, longest Retry-After, back-off, case cap,
  browser wait.
- `http.rs`: the `Transport` and `Clock` traits, the ureq transport (no redirects, no proxy from the
  environment), and `AccessToken` (Debug prints a placeholder; no Display, no Serialize).
- `auth.rs`: device code flow; optional browser flow (authorization code + PKCE, loopback).
- `graph.rs`: the `GraphApi` trait, `TokenGraph`, paging, throttling, the read plan, the raw
  snapshot types.
- `build.rs`: raw reads to `TenantSnapshot` (pure, so replay = live).
- `output.rs`: the folder (refuse non-empty unless `--force`; 0700/0600 on Unix).
- `app.rs`, `args.rs`, `main.rs`: the two commands, the summary line, the exception list.
- `tests.rs` (21 tests, one Unix-only) and `tests/cli.rs` (3 tests that run the binary).
- `tests/fixtures/replay-snapshot/snapshot.json`: a committed synthetic snapshot (three users, two
  policies, two named locations, one group with a device member, an eligible-role read recorded
  as 403). `tests/fixtures/replay-exceptions.txt`: a synthetic exception list.

## Crates added

| Crate | Why |
|-------|-----|
| `ureq` 2.12, `default-features = false, features = ["tls"]` | A small blocking HTTP client. The `tls` feature is rustls; gzip, cookies, JSON and proxies are left out. Redirects are switched off (`redirects(0)`), so no request goes to a host nobody checked. |
| `getrandom` 0.2 | The operating system's random bytes for the PKCE verifier and the state of the browser sign-in. |

No other crate was added. `sha2` (already a dependency) gives the PKCE S256 hash. `Cargo.lock` was
not regenerated here (no toolchain and no registry access); the first `cargo build` adds the new
crates to it.

## Context7 calls

Library ids: `/microsoftgraph/microsoft-graph-docs-contrib` (*graph*), `/microsoftdocs/entra-docs`
(*entra*), `/websites/learn_microsoft_en-us_entra_identity-platform` (*idp*), `/algesten/ureq`
(*ureq*), `/rust-random/getrandom` (*getrandom*).

| # | Tool | Library | Query | Used for |
|---|------|---------|-------|----------|
| 1 | resolve-library-id | Microsoft Graph | paging, throttling, national cloud endpoints | confirmed the graph id |
| 2 | resolve-library-id | Microsoft identity platform | device authorization grant | found the idp id |
| 3 | query-docs | idp | OAuth 2.0 device authorization grant flow devicecode endpoint request parameters client_id scope response user_code device_code verification_uri interval message | device code request and response; tenant values |
| 4 | query-docs | idp | device code flow token endpoint polling grant_type urn:ietf:params:oauth:grant-type:device_code errors authorization_pending authorization_declined bad_verification_code expired_token | polling and its errors; "not supported under /common or /consumers" |
| 5 | query-docs | graph | paging Microsoft Graph data in your app @odata.nextLink follow entire URL until no nextLink | paging |
| 6 | query-docs | graph | Microsoft Graph throttling guidance 429 Too Many Requests Retry-After header 503 Service Unavailable best practices | throttling |
| 7 | query-docs | graph | error responses 503 Service Unavailable Retry-After header retry; error resource type code message innerError JSON error body | 403, 404, 503; the error body and its code |
| 8 | query-docs | graph | national cloud deployments Microsoft Graph root endpoints and Microsoft Entra endpoints table US Government L4 L5 DOD China | Graph hosts per cloud |
| 9 | query-docs | graph | List conditionalAccessPolicies permissions delegated Policy.Read.All least privileged roles GET /identity/conditionalAccess/policies | policies read and permission |
| 10 | query-docs | graph | List namedLocations permissions Policy.Read.All GET /identity/conditionalAccess/namedLocations countryNamedLocation countriesAndRegions includeUnknownCountriesAndRegions ipNamedLocation ipRanges | named locations read and permission |
| 11 | query-docs | graph | App registration and token service root endpoints national clouds Microsoft Entra login.microsoftonline.us login.chinacloudapi.cn table | login hosts per cloud; the scope names the cloud's Graph root |
| 12 | query-docs | graph | List users permissions delegated User.Read.All Directory.Read.All $select userType externalUserState accountEnabled $top maximum page size 999 | users read, page size, `$select` |
| 13 | query-docs | graph | group List transitiveMembers permissions delegated GroupMember.Read.All Directory.Read.All returns users devices service principals @odata.type microsoft.graph.user cast | transitive members; member types |
| 14 | query-docs | graph | List group members direct members permissions GroupMember.Read.All Directory.Read.All GET /groups/{id}/members | direct members |
| 15 | query-docs | graph | List roleEligibilityScheduleInstances directory permissions delegated RoleEligibilitySchedule.Read.Directory RoleManagement.Read.Directory supported roles license | eligible roles read; permissions; roles |
| 16 | query-docs | graph | List roleAssignmentScheduleInstances directory active assignments permissions RoleAssignmentSchedule.Read.Directory RoleManagement.Read.Directory assignmentType Assigned Activated memberType Direct Group Inherited | active roles read; memberType |
| 17 | query-docs | graph | unifiedRoleDefinition list roleDefinitions templateId isBuiltIn roleDefinitionId equals templateId for built-in roles RoleManagement.Read.Directory | role names and template ids |
| 18 | query-docs | graph | List authenticationStrengthPolicies GET /policies/authenticationStrengthPolicies permissions Policy.Read.All allowedCombinations | strengths read |
| 19 | query-docs | graph | conditionalAccessPolicy list delegated signed-in user must be assigned supported Microsoft Entra role Global Reader Security Reader Conditional Access Administrator least privilege read operations | roles for the Conditional Access reads |
| 20 | query-docs | graph | roleAssignmentScheduleInstances permissions table delegated least privileged RoleAssignmentSchedule.Read.Directory supported built-in roles read operations Global Reader | roles for the role reads |
| 21 | query-docs | entra | Conditional Access directory roles assigned through role-assignable group membership policy targets users group-based role assignment counted | role through a group (not confirmed) |
| 22 | query-docs | entra | Conditional Access authentication flows block device code flow policy error message user blocked AADSTS53003 sign in alternatives | device code flow blocking |
| 23 | query-docs | idp | authorization code flow PKCE public client native app code_challenge S256 code_verifier redirect_uri http://localhost loopback any port authorize endpoint token request | browser flow, PKCE, loopback port |
| 24 | query-docs | idp | first-party Microsoft application client id can third-party applications use Microsoft Graph Command Line Tools client id for delegated sign-in register your own application | client id decision (nothing found) |
| 25 | query-docs | entra | assign Microsoft Entra roles to groups group members get role active assignment members of role-assignable group are assigned the role Conditional Access | roles assigned to groups |
| 26 | query-docs | idp | register a public client application allow public client flows enable mobile and desktop flows redirect URI http://localhost delegated API permissions grant admin consent | README registration steps |
| 27 | query-docs | graph | Microsoft Graph Command Line Tools application id 14d82eec-204b-4c2f-b7e8-296a70dab67e used by other applications delegated | client id decision (nothing found) |
| 28 | query-docs | idp | token endpoint error response format error error_description error_codes timestamp trace_id correlation_id invalid_grant interaction_required | token errors; the success response |
| 29 | query-docs | entra | AADSTS53003 BlockedByConditionalAccess access has been blocked by Conditional Access policies error code | the Conditional Access block code |
| 30 | query-docs | graph | authenticationStrengthPolicies list permissions table delegated least privileged Policy.Read.AuthenticationMethod Policy.Read.All supported roles | strengths permission and roles |
| 31 | query-docs | graph | List unifiedRoleDefinitions directory permissions table delegated RoleManagement.Read.Directory supported built-in roles read Directory Readers Global Reader | role definitions permission |
| 32 | query-docs | entra | Security Reader built-in role permissions read Conditional Access policies read directory users groups privileged identity management least privileged role | least-privileged role |
| 33 | resolve-library-id | ureq | blocking HTTP client, rustls, redirects | found the ureq id |
| 34 | query-docs | ureq | ureq 2.x AgentBuilder redirects(0) timeout build agent.get set header call Error::Status code response header into_string send_form | the ureq 2 API |
| 35 | query-docs | ureq | ureq 2.12 AgentBuilder redirects follow redirects number Authorization header stripped on redirect; cargo features default tls rustls gzip; Response header status | features (`tls` is rustls, on by default; gzip on by default) |
| 36 | resolve-library-id | getrandom | OS random bytes | found the getrandom id |
| 37 | query-docs | getrandom | getrandom 0.2 getrandom function fill buffer usage example | `getrandom::getrandom(&mut buf)` |

## What the docs say, rule by rule

- **Device code flow** (calls 3, 4). POST `/{tenant}/oauth2/v2.0/devicecode` with `client_id` and
  `scope`; the answer has `device_code`, `user_code`, `verification_uri`, `expires_in`, `interval`
  and `message`. Poll POST `/{tenant}/oauth2/v2.0/token` with
  `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `client_id` and `device_code`:
  `authorization_pending` means repeat after at least `interval` seconds; `authorization_declined`
  and `expired_token` mean stop; `bad_verification_code` means the code was not recognised. The
  tenant may be `organizations`, a tenant id or a domain name; a sample notes that the flow is not
  supported under `/common` or `/consumers`.
- **Blocking the device code flow** (calls 22, 29). Conditional Access can block the device code
  flow (authentication flows condition), and Microsoft recommends blocking it wherever possible.
  A Conditional Access block of token issuance is `AADSTS53003` (BlockedByConditionalAccess).
- **Browser flow** (call 23). `/authorize` with `client_id`, `response_type=code`, `redirect_uri`,
  `response_mode=query`, `scope`, `state`, `code_challenge` and `code_challenge_method=S256`; PKCE
  is recommended for all clients. For `http://localhost` redirect URIs the port is ignored when
  matching, and `http` is acceptable because the redirect never leaves the device; `[::1]` is not
  supported.
- **Token service responses** (call 28). Success: `access_token`, `token_type` Bearer,
  `expires_in`, `scope`. Error: `error`, `error_description`, `error_codes`, `timestamp`,
  `trace_id`, `correlation_id`.
- **Clouds** (calls 8, 11). Graph roots: `graph.microsoft.com` (global), `graph.microsoft.us` (US
  Government L4), `dod-graph.microsoft.us` (US Government L5), `microsoftgraph.chinacloudapi.cn`
  (China). Token service: `login.microsoftonline.com`, `login.microsoftonline.us` (US Government,
  both levels), `login.chinacloudapi.cn`. For a national cloud the scope names that cloud's Graph
  root instead of `graph.microsoft.com`. (The docs name the China cloud's operator; the name is
  left out here under the neutral-name rule.)
- **Paging** (call 5). Use the entire `@odata.nextLink` URL, as an opaque string, until a response
  has none; a page may hold zero results.
- **Throttling and errors** (calls 6, 7). 429 carries Retry-After: wait that many seconds and retry;
  without Retry-After use an exponential back-off. 503: back off as for 429. 403: the signed-in
  user doesn't have access. 404: not found. The error body is `{"error": {"code", "message",
  "innerError"}}`; code is the machine-readable value, message is for developers.
- **Permissions per read** (calls 9, 10, 12-18, 30, 31). Policies and named locations:
  `Policy.Read.All` (the least privileged). Authentication strengths: `Policy.Read.All` is
  accepted (`Policy.Read.AuthenticationMethod` is lower). Users: `Directory.Read.All` is accepted
  (`User.ReadBasic.All`, `User.Read.All` lower); `accountEnabled` and `userType` need `$select`;
  page size up to 999. Group members (transitive and direct): `Directory.Read.All` reads all
  member types (`GroupMember.Read.All` lower). Role assignment and eligibility schedule instances:
  `RoleManagement.Read.Directory` is accepted (`RoleAssignmentSchedule.Read.Directory` and
  `RoleEligibilitySchedule.Read.Directory` lower). Role definitions: `RoleManagement.Read.Directory`
  is the least privileged. All three are delegated permissions that need admin consent.
- **Roles for the reads** (calls 15, 19, 20, 30, 32). Conditional Access reads: Global Secure
  Access Administrator, Security Reader, Security Administrator, Global Reader, Conditional Access
  Administrator. Authentication strengths: Conditional Access Administrator, Security Administrator,
  Security Reader. Role schedules: Global Reader, Security Operator, Security Reader, Security
  Administrator, Privileged Role Administrator. Security Reader is in every list.
- **Transitive and direct members** (calls 13, 14). `transitiveMembers` lists direct and nested
  members of every type; `members` lists direct members only. A group's members can be users,
  contacts, devices, service principals and groups, each with `@odata.type`.
- **Role instances** (calls 16, 17). `principalId` is the user, group or service principal;
  `memberType` is Inherited, Direct or Group; `roleDefinitionId` equals `templateId` for built-in
  roles. Active assignment instances include assignments and activations.
- **Roles through groups** (calls 21, 25). A role can be assigned to a role-assignable group in the
  same way as to a user. The Conditional Access docs say policies target users "actively assigned"
  a built-in role; they don't say whether a role held through a group counts.
- **Client id** (calls 24, 27). Nothing found that says a Microsoft application may be used by
  other tools for delegated Graph sign-in. The registration steps (call 26): Authentication, set
  "Allow public client flows" to Yes for flows without a redirect URI such as the device code flow.

## Decisions

1. **No default client id.** The docs found don't allow any Microsoft client to be reused, so
   `--client-id` is required, and the README gives the registration steps.
2. **Default tenant `organizations`.** The reads need a work or school account; `common` and
   `consumers` are refused.
3. **The token never leaves the Authorization header.** `AccessToken` has no Display and no
   Serialize, and its Debug prints a placeholder. Errors carry an HTTP status, a Graph error code
   (letters, digits, `_` and `.`, at most 64 characters) or token-service codes; never a server
   message. Error bodies are not stored in `snapshot.json`.
4. **The host check.** A URL is requested with the token only if it starts with `https://`, its
   authority holds no port, user information, backslash, percent sign or space, and its host equals
   the cloud's Graph host (ASCII case-insensitive). The read loop checks every URL before the
   request, and `TokenGraph` checks again. Sign-in posts go only to the login host. Redirects are
   not followed.
5. **Read status.** Complete when the last page has no nextLink. Partial when the page cap is
   reached with a nextLink left, when throttling outlasts the retries, when a nextLink is refused,
   or when any error comes after at least one page. Unavailable when an HTTP error (403, 404 or
   another), no answer, or an answer in an unexpected shape comes before any page. A read whose
   items can't all be used (a user without `accountEnabled`, a member without `@odata.type`) is
   downgraded to partial.
6. **401 stops the run.** A 401 means Graph refused the token itself: the run stops at once, names
   the status and code, and writes nothing.
7. **Throttling.** 429 and 503 are retried after Retry-After (in seconds) up to `maxRetries` times;
   without Retry-After (or with an HTTP date) the wait doubles from `backoffSeconds`. A wait longer
   than `maxRetryAfterSeconds` is not taken: the read is partial at once.
8. **Policies read not complete: no report.** Every pair depends on the policy list, so the tool
   writes `snapshot.json`, says the policies read is partial or unavailable, and exits 3.
9. **Users read unavailable.** The report is written with no user listed and
   `matrixNotEvaluated`; the summary starts "matrix not evaluated (users read unavailable)". A
   partial users read lists the users that were read (the note says so).
10. **Eligible roles unavailable.** The library's P4 rule holds: at-rest rows stay decided, no
    activated row is computed, and the report notes it.
11. **Groups.** Every group a policy names (include or exclude), and every group that holds a role
    a policy names, is read three ways: the group (for its name), its transitive members (users
    kept, others counted), its direct members. The transitive read decides membership; if the
    direct read is not complete the group read is partial, because a member can't be told direct
    or nested. A group id that is not a GUID's characters is not requested and is unavailable.
12. **Roles through groups.** A group principal, or a user principal whose memberType is not
    Direct, becomes a `GroupRoleAssignment`. Until the docs confirm that such a role counts as
    active, a cell that depends on it is not evaluated (naming the role), for members of the group
    and for users whose group membership is unknown. Service principals are out of scope. A
    principal the read gives no type for is a user when the users read names it, and otherwise is
    read as a group whose members are unknown.
13. **Cases from the tenant.** One case set per named location: the case names the location id,
    comes from that location and no other, is trusted when the location is marked trusted (only IP
    locations carry the flag), and for a country location lists its countries. One set from
    outside every named location (not trusted, not kind-only). The compliant network cases of the
    case file are kept as written (kind-only). When the named-locations read is not complete, the
    outside set stays kind-only, because the sign-in could come from a location that was not read.
    The default file gives 35 distinct device, platform and client combinations, so a tenant with N
    named locations gets 35 x (N + 1) + 2 cases; `maxCases` (2000) caps it.
14. **Replay = live.** The live run writes the raw reads, and both modes build the report from the
    raw reads with the same pure function. No time stamp is written anywhere, so the same pages give
    the same files byte for byte.
15. **The output folder.** Created with mode 0700 (and set to 0700 when it exists); every file is
    opened with mode 0600 and set to 0600 (so a file that existed with another mode is tightened).
    A folder or file name that is a link is refused. `--force` overwrites the five files and leaves
    other files alone. The folder is checked before sign-in.
16. **The exception list.** One object id per line, `#` starts a comment, ids are lower-cased; any
    other line is an error naming the line.
17. **The device code flow stops on any error but `authorization_pending`.** The docs list
    `authorization_pending` as the only error to poll on; any other answer (including `slow_down`,
    which the docs don't list) stops, naming the error and codes. `AADSTS53003` is reported once,
    in plain words, pointing to `--browser`.
18. **The browser flow** listens on `127.0.0.1` on a free port, prints the sign-in address (it
    does not start a browser itself), checks `state`, and waits at most `browserSignInWaitSeconds`.
19. **The default case file is unchanged** (39 cases); the library's `default_cases` and the pinned
    P4 report still hold. The command line builds the tenant cases from it.

## Prompt vs docs

- **Bounded retries.** The docs say to keep retrying after Retry-After until the request
  succeeds. The task asks for a bounded number of retries, after which the read is partial. The
  tool keeps the bound (from `data/cli_limits.json`), because an unbounded loop can hang a run, and
  marks the read partial so nothing is silently short. Not a contradiction of Microsoft's
  behaviour, but a client choice that departs from the guidance; logged here.
- **Scopes are higher than least privilege for some reads.** The task's three scopes are all
  accepted by the docs for every read, but `Directory.Read.All` is higher than `User.Read.All` and
  `GroupMember.Read.All`, `Policy.Read.All` is higher than `Policy.Read.AuthenticationMethod` for
  strengths, and `RoleManagement.Read.Directory` is higher than the two schedule permissions. The
  task's list is kept (it is read-only, and three scopes are simpler to consent to); the README
  names them and why.
- **Client id.** The task allows a default only if the docs say a Microsoft client may be used by
  other applications. No such statement was found (calls 24, 27), so `--client-id` is required.
- **"Least-privileged read-only directory role".** The docs give no single role for the whole set;
  Security Reader is the one built-in role listed for every read the docs give a role list for
  (Conditional Access, strengths, role schedules). Global Reader is not listed for strengths.
- **Device code tenants.** The task allows `--tenant`; the docs' sample says the device code flow is
  not supported under `/common` or `/consumers`, so those two are refused.
- **Retry-After format.** The task says "honour Retry-After"; the docs show it in seconds. An
  HTTP-date value is not parsed and the back-off is used instead.
- **Roles through groups.** The task asks to confirm whether a role held through a role-assignable
  group counts as active. The docs say a role can be assigned to such a group like to a user, and
  Conditional Access targets users "actively assigned" a role, but they don't connect the two.
  Not confirmed, so those cells are not evaluated, as the task says.
- **National cloud names.** The docs name the China cloud by its operator and the US Government
  clouds by programme names; the data uses neutral names (`china`, `usGovernmentL4`,
  `usGovernmentL5`).

## Mutants and the twins that kill them

| Mutant | Killed by |
|--------|-----------|
| nextLink not followed (first page only) | `paging_follows_next_link_to_the_end` (three pages, every URL in order); `replay_gives_the_same_files_as_the_live_run` (two-page users read) |
| page cap ignored, or a capped read marked complete | `page_cap_marks_the_read_partial_and_the_cells_not_evaluated` (status, stop, page 2 never requested) |
| a member missing from a capped group read treated as not a member | same test (U1's cell not evaluated, naming the group; decided without the cap) |
| off-host, plain-http, port, user-info or backslash nextLink requested | `off_host_next_link_is_refused_without_a_request` (seven links; only the first URL requested) |
| token sent to a host other than Graph | `off_host_next_link_is_refused_without_a_request`, `replay_gives_the_same_files_as_the_live_run` (every GET is to the Graph host, every POST to the login host) |
| refused nextLink leaves the read complete | `off_host_next_link_is_refused_without_a_request` (partial, and the stderr line) |
| 429 not retried, or Retry-After not honoured | `one_throttle_then_success_completes_the_read` (complete, one wait of 7 s) |
| retries unbounded, or a throttled read marked complete or unavailable | `repeated_throttling_marks_the_read_partial` (maxRetries waits, then partial; the first page kept) |
| back-off missing without Retry-After; an over-long Retry-After waited for | `repeated_throttling_marks_the_read_partial` |
| 403 on eligible roles makes at-rest rows not evaluated | `eligible_roles_403_leaves_at_rest_decided` (105 placed rows of the role holder decided, no activated row, the note) |
| 403 on users guessed as "no user" with a clean matrix | `users_403_makes_the_whole_matrix_not_evaluated` (flag, summary, HTML, no bin counts); library `unavailable_users_read_marks_the_whole_matrix_not_evaluated` |
| a report built from an incomplete policies read | `incomplete_policies_read_builds_no_report` |
| cases stay kind-only (every location policy not evaluated) | `cases_come_from_the_tenants_named_locations`; library `location_cases_decide_a_policy_that_names_a_location`, `cases::tenant_cases_name_each_location_and_the_outside_set` |
| outside set treated as decided when the named-locations read was not complete | `cases::tenant_cases_stay_kind_only_outside_when_locations_were_not_all_read` |
| country location without its countries, or IP trusted flag lost | `cases::tenant_cases_name_each_location_and_the_outside_set` |
| case cap ignored or off by one | `cases::tenant_cases_refuse_past_the_cap` (71 refused, 72 accepted); `cases_come_from_the_tenants_named_locations` (message) |
| non-user members counted as users, or dropped silently | `non_user_members_are_dropped_and_counted`; library `non_user_members_are_counted_in_the_notes` |
| role through a group counted as active (or as absent) | library `role_through_a_group_is_not_evaluated_until_confirmed`; `a_group_that_holds_a_named_role_is_read_and_its_members_are_not_evaluated` |
| replay differs from the live run | `replay_gives_the_same_files_as_the_live_run` (five files byte for byte; the live snapshot equals the committed one; replay makes no request) |
| non-empty folder overwritten without `--force`, or sign-in before the check | `refuses_a_folder_that_is_not_empty`; `tests/cli.rs` `replay_refuses_a_folder_that_is_not_empty` |
| folder or files readable by others | `unix_folder_is_0700_and_files_are_0600` (also tightened on `--force`) |
| exception list ignored in one mode | `exception_list_marks_listed_exceptions_in_both_modes` |
| token in stdout, stderr, a file, an error or a panic; server message printed | `token_never_appears_in_output_files_or_errors` (401, 403, 500, a token-service error; bodies and Retry-After echo the token) |
| 401 not fatal, or files written after it | `token_never_appears_in_output_files_or_errors` (one GET, nothing written) |
| Conditional Access block retried in a loop, or not explained | `conditional_access_block_of_the_device_code_flow_is_reported_once` (three posts, two waits) |
| declined or expired device code polled again | `declined_and_expired_device_codes_stop_polling` |
| clouds hard-coded or a host matched loosely | `clouds_are_data_and_hosts_match_exactly` |
| client id defaulted, or `common` accepted | `arguments_require_a_client_id_and_refuse_bad_values`; `tests/cli.rs` `coverage_without_a_client_id_is_a_usage_error` |
| base64url or PKCE challenge wrong | `encoders_match_known_values` (RFC 4648 values, the RFC 7636 appendix B example) |

## Not confirmed

- Whether a role held through a role-assignable group (or an assignment whose memberType is Group
  or Inherited) counts as "actively assigned" for Conditional Access. Not evaluated until
  confirmed.
- That `$expand=principal` is the relationship name on the role schedule instances (the docs say
  `$expand` is supported). Without the principal's type the build falls back as in decision 12.
- That `@odata.type` is returned for every member when `transitiveMembers` and `members` are read
  with `$select=id`. A member without it makes the group read partial, so a wrong guess shows as
  "not evaluated", never as a decision.
- That role definitions accept `$select=id,displayName,templateId`. If they don't, the read is
  unavailable: role names fall back to ids and `roleDefinitionId` is used as the template id
  (equal for built-in roles, the only ones Conditional Access targets).
- Whether eligible schedule instances need a licence in a given tenant; a 403 or 400 marks the read
  unavailable and only activated rows are left out.
- The admin center labels in the README steps ("Mobile and desktop applications", "Accounts in this
  organizational directory only") come from the portal, not from a doc found here; "Allow public
  client flows" and the localhost redirect rule are from the docs.
- Whether a sign-in from a country location can also come from an IP named location, or from MFA
  trusted IPs (which "All trusted" includes). Each case comes from one named location only, and
  the outside set is not trusted.
- Whether a browser that resolves `localhost` to `::1` reaches the loopback listener (bound on
  `127.0.0.1`; the docs say `[::1]` redirect URIs are not supported).
- How Graph answers a nextLink that would redirect: redirects are not followed; a 3xx answer
  stops the read like any other non-success status.
- The code has not been compiled here (no toolchain); the tests and the fixture were written by
  hand from the code paths. If a test disagrees on the first run, its message prints what the code
  produced.
