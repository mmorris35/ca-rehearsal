//! Sign-in as the operator, read-only and delegated: by default the authorization code flow with
//! PKCE and a loopback redirect (a browser on this computer), or with `--device-code` the device
//! code flow. By default the client is Microsoft's own public client, Microsoft Graph Command Line
//! Tools; `--client-id` names another. No secret is used, no refresh token is asked for, and the
//! access token stays in memory.

use crate::clouds::{https_host, Cloud};
use crate::encode::{base64url, percent_encode, pkce_challenge, query_pairs};
use crate::http::{AccessToken, Clock, HttpResponse, Transport};
use serde::Deserialize;
use serde_json::Value;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

const SIGN_IN_JSON: &str = include_str!("../../../data/sign_in.json");

/// One delegated permission, and the reads (snapshot keys, or key prefixes ending in `:`) it is
/// asked for.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List conditionalAccessPolicies permissions delegated Policy.Read.All least privileged roles GET /identity/conditionalAccess/policies | listing Conditional Access policies needs Policy.Read.All (delegated, work or school account); named locations likewise
// doc: /microsoftgraph/microsoft-graph-docs-contrib | authenticationStrengthPolicies list permissions table delegated least privileged Policy.Read.AuthenticationMethod Policy.Read.All supported roles | Policy.Read.All is accepted for the authentication strengths read
// doc: /microsoftgraph/microsoft-graph-docs-contrib | User.ReadBasic.All permission basic profile properties displayName givenName mail photo surname userPrincipalName id only; accountEnabled userType require User.Read.All | List users: User.ReadBasic.All, then User.Read.All; the basic profile holds only displayName, givenName, id, mail, photo, securityIdentifier, surname and userPrincipalName, so accountEnabled, userType and externalUserState need User.Read.All
// doc: /microsoftgraph/microsoft-graph-docs-contrib | api-reference v1.0 group-get.md Get group permissions Delegated work or school account least privileged | Get group lists Group-NestingSupport.ReadWrite.All as least privileged and GroupMember.Read.All among the read-only alternatives; List members and transitiveMembers name GroupMember.ReadBasic.All (GroupMember.Read.All higher)
// doc: /microsoftgraph/microsoft-graph-docs-contrib | permissions reference GroupMember.ReadBasic.All DisplayText description AdminConsentRequired read group memberships basic properties | GroupMember.Read.All (delegated): list groups, read basic group properties and read membership of all groups the signed-in user has access to; admin consent required
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List roleDefinitions directory permissions table least privileged delegated RoleManagement.Read.Directory unifiedRoleDefinition list | List roleDefinitions: RoleManagement.Read.Directory is the least privileged
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List roleEligibilityScheduleInstances optional query parameters $select $filter $expand principal roleDefinition permissions least privileged RoleEligibilitySchedule.Read.Directory | eligibility schedule instances: RoleEligibilitySchedule.Read.Directory least privileged, RoleManagement.Read.Directory accepted (assignment schedule instances likewise, P5a)
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Permission {
    pub permission: String,
    pub reads: Vec<String>,
    pub why: String,
}

/// The default client: Microsoft's public client that Microsoft Graph PowerShell signs in with.
// doc: /microsoftdocs/entra-docs | Microsoft Graph Command Line Tools application ID 14d82eec-204b-4c2f-b7e8-296a70dab67e first-party application | Connect-MgGraph users "may need to consent to allow the Microsoft Graph Command Line tools to have these permissions" the first time (the app's name); its application id is not stated in the docs found (see p5b notes)
// doc: /microsoftgraph/msgraph-sdk-powershell | authentication.md default app Microsoft Graph Command Line Tools client id 14d82eec redirect uri http://localhost device code -UseDeviceCode | Connect-MgGraph signs in with delegated access through the device code flow (-UseDeviceCode), so its default client accepts public client flows
// doc: /microsoftgraph/msgraph-sdk-powershell | interactive authentication redirect uri localhost system browser MSAL public client Connect-MgGraph default app permissions consent tenant-wide admin | Connect-MgGraph also signs in through an interactive browser, prompting the user to sign in and consent to the requested scopes; the redirect address it uses is not stated
// doc: /microsoftgraph/msgraph-sdk-powershell | 14d82eec-204b-4c2f-b7e8-296a70dab67e ClientId default Microsoft Graph Command Line Tools | with the default ClientId, sign-in through the Windows broker (WAM) stays on: the docs give no loopback redirect for the default client
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DefaultClient {
    pub name: String,
    pub client_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignInFile {
    default_client: DefaultClient,
    permissions: Vec<Permission>,
}

fn sign_in_file() -> SignInFile {
    serde_json::from_str(SIGN_IN_JSON).expect("data/sign_in.json is valid")
}

/// The delegated Graph permissions the tool asks for, from `data/sign_in.json`. Read-only.
pub fn permissions() -> Vec<Permission> {
    sign_in_file().permissions
}

/// The permission the tool asks for a read (a snapshot key such as `users` or
/// `groupMembers:<id>`).
pub fn permission_for(key: &str) -> Option<String> {
    permissions()
        .into_iter()
        .find(|p| {
            p.reads.iter().any(|r| {
                if r.ends_with(':') {
                    key.starts_with(r.as_str())
                } else {
                    key == r
                }
            })
        })
        .map(|p| p.permission)
}

/// Microsoft's public client the tool signs in with when `--client-id` is not given.
pub fn default_client() -> DefaultClient {
    sign_in_file().default_client
}

/// The client a run signs in with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub id: String,
    /// The default Microsoft client (true) or one named with `--client-id` (false).
    pub is_default: bool,
}

impl Client {
    /// The client named with `--client-id`, or the default Microsoft client.
    pub fn resolve(client_id: Option<&str>) -> Client {
        match client_id {
            Some(id) => Client {
                id: id.to_string(),
                is_default: false,
            },
            None => Client {
                id: default_client().client_id,
                is_default: true,
            },
        }
    }

    fn name(&self) -> String {
        if self.is_default {
            default_client().name
        } else {
            "the app you named with --client-id".to_string()
        }
    }
}

/// The Entra error code for "blocked by Conditional Access".
// doc: /microsoftdocs/entra-docs | AADSTS53003 BlockedByConditionalAccess access has been blocked by Conditional Access policies error code | AADSTS53003 BlockedByConditionalAccess: access has been blocked by Conditional Access policies; the policy does not allow token issuance
const BLOCKED_BY_CONDITIONAL_ACCESS: u64 = 53003;

/// Entra codes that mean the requested permissions need a consent the signed-in user can't give.
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | AADSTS65001 consent_required AADSTS90094 admin consent required error codes reference user or administrator has not consented | AADSTS65001 DelegationDoesNotExist: the user or administrator hasn't consented to use the application
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | reference-error-codes AADSTS90094 AdminConsentRequired AADSTS90095 AdminConsentRequiredRequestAccess AADSTS7000112 application is disabled AADSTS50105 EntitlementGrantsNotFound | AADSTS90094 AdminConsentRequired: administrator consent is required; AADSTS90095 AdminConsentRequiredRequestAccess: the user is told to ask the admin for consent
// doc: /microsoftdocs/entra-docs | AADSTS90094 admin consent required error need admin approval unauthorized to consent user consent settings | AADSTS90094: the app needs permission that only an admin can grant; an administrator should grant access on behalf of the organization
pub const CONSENT_REQUIRED_CODES: [u64; 3] = [65001, 90094, 90095];

/// Entra codes that mean the organization does not let this client sign in (or not for this user).
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | AADSTS7000112 UnauthorizedClientApplicationDisabled The application is disabled error code table | AADSTS7000112 UnauthorizedClientApplicationDisabled: the application is disabled; AADSTS70001 UnauthorizedClient: the application is disabled
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | reference-error-codes AADSTS90094 AdminConsentRequired AADSTS90095 AdminConsentRequiredRequestAccess AADSTS7000112 application is disabled AADSTS50105 EntitlementGrantsNotFound | AADSTS50105 EntitlementGrantsNotFound: the signed-in user isn't assigned to a role for the signed-in app
// doc: /microsoftdocs/entra-docs | disable user sign-in for an application enabled for users to sign in No error users see AADSTS7000112 application is disabled | an administrator blocks an app in the tenant by setting Enabled for users to sign-in to No (service principal accountEnabled false)
pub const CLIENT_BLOCKED_CODES: [u64; 3] = [7000112, 70001, 50105];

/// The grant type of the device code token request.
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | device code flow token endpoint polling grant_type urn:ietf:params:oauth:grant-type:device_code errors authorization_pending authorization_declined bad_verification_code expired_token | poll POST /{tenant}/oauth2/v2.0/token with grant_type urn:ietf:params:oauth:grant-type:device_code, client_id and device_code
const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Which sign-in flow failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    DeviceCode,
    Browser,
}

/// Why the sign-in did not give a token. Holds codes only, never a description from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignInError {
    /// Conditional Access blocked the sign-in (AADSTS53003). Not retried.
    BlockedByConditionalAccess {
        flow: Flow,
    },
    /// The permissions need a consent the signed-in user can't give (an administrator's). Not
    /// retried.
    ConsentRequired {
        code: u64,
        client: Client,
    },
    /// The organization does not let this client sign in, or not for this user. Not retried.
    ClientBlocked {
        code: u64,
        client: Client,
    },
    /// The operator declined the request.
    Declined,
    /// The code expired before the sign-in finished.
    Expired,
    /// Any other answer from the token service: its status, its error code and its Entra codes.
    Refused {
        status: u16,
        error: Option<String>,
        codes: Vec<u64>,
    },
    Network(String),
    /// The token service's answer is not in the documented form.
    BadResponse,
    /// The browser did not come back in time.
    NoBrowserAnswer,
    /// The browser came back with a state that is not ours.
    StateMismatch,
    /// Something on this computer failed (listening for the browser, randomness).
    Local(&'static str),
}

impl fmt::Display for SignInError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignInError::BlockedByConditionalAccess {
                flow: Flow::DeviceCode,
            } => f.write_str(
                "Conditional Access in your tenant blocked this sign-in (AADSTS53003). Tenants \
                 often block the device code flow; if yours does, run again without \
                 --device-code to sign in with a browser on this computer, or ask an \
                 administrator. Not retrying.",
            ),
            SignInError::BlockedByConditionalAccess {
                flow: Flow::Browser,
            } => f.write_str(
                "Conditional Access in your tenant blocked this sign-in (AADSTS53003). Ask an \
                 administrator which sign-in your tenant allows for this client. Not retrying.",
            ),
            SignInError::ConsentRequired { code, client } if client.is_default => write!(
                f,
                "needs an administrator's consent (AADSTS{code}): the read-only permissions \
                 this tool asks for must be granted to {} in your organization. An \
                 administrator can consent once (run this tool and accept for the \
                 organization), or use --client-id with your own app registration. Not \
                 retrying.",
                client.name()
            ),
            SignInError::ConsentRequired { code, client } => write!(
                f,
                "needs an administrator's consent (AADSTS{code}): the read-only permissions \
                 this tool asks for must be granted to {} in your organization; an \
                 administrator can consent once. Not retrying.",
                client.name()
            ),
            SignInError::ClientBlocked { code, client } if client.is_default => write!(
                f,
                "your organization blocks {} for this sign-in (AADSTS{code}): use --client-id \
                 with your own app registration (see the README), or ask an administrator to \
                 allow it. Not retrying.",
                client.name()
            ),
            SignInError::ClientBlocked { code, client } => write!(
                f,
                "your organization blocks {} for this sign-in (AADSTS{code}): ask an \
                 administrator to enable it or assign you to it. Not retrying.",
                client.name()
            ),
            SignInError::Declined => f.write_str("the sign-in was declined"),
            SignInError::Expired => f.write_str("the sign-in code expired; run again"),
            SignInError::Refused {
                status,
                error,
                codes,
            } => {
                if *status == 0 {
                    f.write_str("the sign-in was refused")?;
                } else {
                    write!(f, "the token service answered HTTP {status}")?;
                }
                if let Some(e) = error {
                    write!(f, " ({e})")?;
                }
                for c in codes {
                    write!(f, " AADSTS{c}")?;
                }
                Ok(())
            }
            SignInError::Network(kind) => write!(f, "could not reach the sign-in service ({kind})"),
            SignInError::BadResponse => {
                f.write_str("the sign-in service answered in an unexpected form")
            }
            SignInError::NoBrowserAnswer => f.write_str(
                "the browser did not come back in time; run again, or run with --device-code if \
                 the browser showed an error about the reply address (AADSTS50011)",
            ),
            SignInError::StateMismatch => {
                f.write_str("the browser came back with a state this run did not send")
            }
            SignInError::Local(what) => write!(f, "sign-in failed on this computer: {what}"),
        }
    }
}

/// The error a set of Entra codes names on its own, whatever the flow's own error word: a
/// Conditional Access block, a missing consent, or a blocked client. The codes only choose the
/// message: every other code stops the sign-in too, and is printed as it came.
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | reference-error-codes AADSTS90094 AdminConsentRequired AADSTS90095 AdminConsentRequiredRequestAccess AADSTS7000112 application is disabled AADSTS50105 EntitlementGrantsNotFound | the docs warn not to branch on AADSTS codes or messages, which may change; here a code only picks the wording of a message for a sign-in that stops anyway
fn classify(codes: &[u64], flow: Flow, client: &Client) -> Option<SignInError> {
    if codes.contains(&BLOCKED_BY_CONDITIONAL_ACCESS) {
        return Some(SignInError::BlockedByConditionalAccess { flow });
    }
    if let Some(&code) = codes.iter().find(|c| CONSENT_REQUIRED_CODES.contains(c)) {
        return Some(SignInError::ConsentRequired {
            code,
            client: client.clone(),
        });
    }
    if let Some(&code) = codes.iter().find(|c| CLIENT_BLOCKED_CODES.contains(c)) {
        return Some(SignInError::ClientBlocked {
            code,
            client: client.clone(),
        });
    }
    None
}

/// The scope parameter: the read-only permissions of `data/sign_in.json` on the cloud's Graph
/// resource.
pub fn scope(cloud: &Cloud) -> String {
    permissions()
        .iter()
        .map(|p| cloud.scope(&p.permission))
        .collect::<Vec<_>>()
        .join(" ")
}

/// An error code from the token service, kept only when it is a plain code word.
fn safe_word(s: &str) -> Option<String> {
    let ok =
        !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    ok.then(|| s.to_string())
}

/// The documented error response of the token service: `error` and `error_codes`.
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | token endpoint error response format error error_description error_codes timestamp trace_id correlation_id invalid_grant interaction_required | an error response has error, error_description, error_codes, timestamp, trace_id and correlation_id
fn token_error(r: &HttpResponse) -> (Option<String>, Vec<u64>) {
    let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
    let error = v.get("error").and_then(Value::as_str).and_then(safe_word);
    let codes = v
        .get("error_codes")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default();
    (error, codes)
}

fn refused(r: &HttpResponse, flow: Flow, client: &Client) -> SignInError {
    let (error, codes) = token_error(r);
    if let Some(e) = classify(&codes, flow, client) {
        return e;
    }
    SignInError::Refused {
        status: r.status,
        error,
        codes,
    }
}

fn post(
    transport: &mut dyn Transport,
    cloud: &Cloud,
    url: &str,
    form: &[(&str, &str)],
) -> Result<HttpResponse, SignInError> {
    if !cloud.login_url_allowed(url) {
        return Err(SignInError::Local(
            "a sign-in URL outside the cloud's login host",
        ));
    }
    transport
        .post_form(url, form)
        .map_err(|e| SignInError::Network(e.kind))
}

/// The access token of a successful token response.
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | token endpoint error response format error error_description error_codes timestamp trace_id correlation_id invalid_grant interaction_required | a successful token response carries access_token, token_type Bearer, expires_in and scope
fn access_token(r: &HttpResponse) -> Result<AccessToken, SignInError> {
    let v: Value = serde_json::from_str(&r.body).map_err(|_| SignInError::BadResponse)?;
    match v.get("access_token").and_then(Value::as_str) {
        Some(t) if !t.is_empty() => Ok(AccessToken::new(t.to_string())),
        _ => Err(SignInError::BadResponse),
    }
}

fn text_field(v: &Value, key: &str) -> Result<String, SignInError> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or(SignInError::BadResponse)
}

/// The device code flow. Prints the code line, then polls at the interval the service gives,
/// until a token, an error, or the code's expiry. An error other than "pending" stops the flow:
/// in particular a Conditional Access block is reported once and never retried.
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | OAuth 2.0 device authorization grant flow devicecode endpoint request parameters client_id scope response user_code device_code verification_uri interval message | the device authorization response has device_code, user_code, verification_uri, expires_in, interval and message; the user signs in at verification_uri with user_code
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | device code flow token endpoint polling grant_type urn:ietf:params:oauth:grant-type:device_code errors authorization_pending authorization_declined bad_verification_code expired_token | authorization_pending: repeat after at least interval seconds; authorization_declined and expired_token: stop polling; bad_verification_code: the device_code was not recognised
pub fn device_code(
    transport: &mut dyn Transport,
    clock: &mut dyn Clock,
    out: &mut dyn Write,
    cloud: &Cloud,
    tenant: &str,
    client: &Client,
) -> Result<AccessToken, SignInError> {
    let client_id = client.id.as_str();
    let scope = scope(cloud);
    let url = cloud.login_url(tenant, "devicecode");
    let r = post(
        transport,
        cloud,
        &url,
        &[("client_id", client_id), ("scope", scope.as_str())],
    )?;
    if r.status != 200 {
        return Err(refused(&r, Flow::DeviceCode, client));
    }
    let v: Value = serde_json::from_str(&r.body).map_err(|_| SignInError::BadResponse)?;
    let device_code = text_field(&v, "device_code")?;
    let user_code = text_field(&v, "user_code")?;
    let verification_uri = text_field(&v, "verification_uri")?;
    if https_host(&verification_uri).is_none()
        || !user_code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(SignInError::BadResponse);
    }
    let expires_in = v.get("expires_in").and_then(Value::as_u64).unwrap_or(900);
    let interval = v
        .get("interval")
        .and_then(Value::as_u64)
        .unwrap_or(5)
        .max(1);
    let _ = writeln!(
        out,
        "To sign in, open {verification_uri} in a browser and enter the code {user_code}"
    );
    let _ = out.flush();
    let token_url = cloud.login_url(tenant, "token");
    let mut waited = 0;
    loop {
        if waited >= expires_in {
            return Err(SignInError::Expired);
        }
        clock.sleep(interval);
        waited += interval;
        let r = post(
            transport,
            cloud,
            &token_url,
            &[
                ("grant_type", DEVICE_CODE_GRANT),
                ("client_id", client_id),
                ("device_code", device_code.as_str()),
            ],
        )?;
        if r.status == 200 {
            return access_token(&r);
        }
        let (error, codes) = token_error(&r);
        if let Some(e) = classify(&codes, Flow::DeviceCode, client) {
            return Err(e);
        }
        match error.as_deref() {
            Some("authorization_pending") => continue,
            Some("authorization_declined") => return Err(SignInError::Declined),
            Some("expired_token") => return Err(SignInError::Expired),
            _ => return Err(refused(&r, Flow::DeviceCode, client)),
        }
    }
}

fn random_text(bytes: usize) -> Result<String, SignInError> {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf).map_err(|_| SignInError::Local("no randomness"))?;
    Ok(base64url(&buf))
}

/// What the browser brought back to the loopback address.
enum BrowserAnswer {
    Code {
        code: String,
        state: String,
    },
    Failed {
        codes: Vec<u64>,
        error: Option<String>,
    },
}

/// The Entra codes (`AADSTS<n>`) named in a text.
fn aadsts_codes(text: &str) -> Vec<u64> {
    text.match_indices("AADSTS")
        .filter_map(|(i, _)| {
            let digits: String = text[i + 6..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            digits.parse().ok()
        })
        .collect()
}

/// Reads one request from the browser and answers it. `None` for a request that is not the
/// redirect (for example a request for an icon).
fn browser_request(mut stream: TcpStream) -> Option<BrowserAnswer> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    while buf.len() < 16 * 1024 && !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let target = text
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("GET "))
        .and_then(|l| l.split(' ').next())
        .unwrap_or("");
    let answer = target.strip_prefix("/?").map(|query| {
        let pairs = query_pairs(query);
        let get = |k: &str| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        match get("code") {
            Some(code) => BrowserAnswer::Code {
                code,
                state: get("state").unwrap_or_default(),
            },
            None => BrowserAnswer::Failed {
                codes: aadsts_codes(&get("error_description").unwrap_or_default()),
                error: get("error").as_deref().and_then(safe_word),
            },
        }
    });
    let (status, body) = match answer {
        Some(_) => ("200 OK", "Sign-in finished. You can close this window."),
        None => ("404 Not Found", "Not found."),
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    answer
}

/// The loopback listeners of one browser sign-in: `127.0.0.1` and, where the computer has it,
/// `[::1]`, on the same port, so the browser reaches this run whichever address it gives
/// `localhost`.
struct Loopback {
    listeners: Vec<TcpListener>,
    port: u16,
}

fn listen() -> Result<Loopback, SignInError> {
    let failed = SignInError::Local("could not listen on 127.0.0.1");
    let mut last = None;
    for _ in 0..8 {
        let v4 = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .map_err(|_| failed.clone())?;
        let port = v4
            .local_addr()
            .map_err(|_| SignInError::Local("no local port"))?
            .port();
        match TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port))) {
            Ok(v6) => {
                return Ok(Loopback {
                    listeners: vec![v4, v6],
                    port,
                })
            }
            // The port is taken on [::1]: try another port.
            Err(e) if e.kind() == ErrorKind::AddrInUse => last = Some(v4),
            // No IPv6 loopback here: `localhost` can only be 127.0.0.1.
            Err(_) => {
                return Ok(Loopback {
                    listeners: vec![v4],
                    port,
                })
            }
        }
    }
    let v4 = last.ok_or(failed)?;
    let port = v4
        .local_addr()
        .map_err(|_| SignInError::Local("no local port"))?
        .port();
    Ok(Loopback {
        listeners: vec![v4],
        port,
    })
}

/// The redirect URI of a browser sign-in: `http://localhost` with the port this run listens on.
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | reply-url localhost exceptions loopback 127.0.0.1 instead of localhost port ignored native apps redirect URI any port | http is acceptable for localhost because the redirect never leaves the device; the port is ignored when matching a localhost redirect URI, and "this is only true for localhost redirect URIs"; [::1] isn't supported
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | reply-url localhost exceptions loopback 127.0.0.1 instead of localhost port ignored native apps redirect URI any port | the docs prefer 127.0.0.1, but an http 127.0.0.1 redirect URI must be added to the app's manifest, and port matching is relaxed only for localhost: not confirmed for Microsoft's client, so the redirect stays localhost
pub fn redirect_uri(port: u16) -> String {
    format!("http://localhost:{port}/")
}

/// The authorization request a browser sign-in opens.
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | authorization code flow PKCE public client native app code_challenge S256 code_verifier redirect_uri http://localhost loopback any port authorize endpoint token request | GET /{tenant}/oauth2/v2.0/authorize with client_id, response_type=code, redirect_uri, response_mode=query, scope, state, code_challenge and code_challenge_method=S256
pub fn authorize_url(
    cloud: &Cloud,
    tenant: &str,
    client: &Client,
    redirect_uri: &str,
    state: &str,
    challenge: &str,
) -> String {
    format!(
        "{}?client_id={}&response_type=code&redirect_uri={}&response_mode=query&scope={}\
         &state={}&code_challenge={}&code_challenge_method=S256",
        cloud.login_url(tenant, "authorize"),
        percent_encode(&client.id),
        percent_encode(redirect_uri),
        percent_encode(&scope(cloud)),
        percent_encode(state),
        percent_encode(challenge),
    )
}

/// The authorization code flow with PKCE: the operator opens the printed address in a browser
/// on this computer; the browser comes back to a loopback address this run listens on. Any error
/// the browser brings back stops the sign-in: nothing is retried.
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | authorization code flow error response redirect error error_description query parameters consent_required interaction_required access_denied authorize endpoint | error responses may be sent to the redirect_uri with error and error_description; access_denied means the resource owner denied consent
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | AADSTS error codes AADSTS50011 redirect URI mismatch AADSTS700016 application not found AADSTS65004 user declined consent AADSTS50020 | AADSTS50011 InvalidReplyTo: the reply address doesn't match the app's; the login server then does not redirect, so the run can only say so while it waits
pub fn browser(
    transport: &mut dyn Transport,
    clock: &mut dyn Clock,
    out: &mut dyn Write,
    cloud: &Cloud,
    tenant: &str,
    client: &Client,
    wait_seconds: u64,
) -> Result<AccessToken, SignInError> {
    let loopback = listen()?;
    for l in &loopback.listeners {
        l.set_nonblocking(true)
            .map_err(|_| SignInError::Local("could not listen on 127.0.0.1"))?;
    }
    let redirect_uri = redirect_uri(loopback.port);
    let verifier = random_text(32)?;
    let state = random_text(16)?;
    let url = authorize_url(
        cloud,
        tenant,
        client,
        &redirect_uri,
        &state,
        &pkce_challenge(&verifier),
    );
    let _ = writeln!(
        out,
        "To sign in, open this address in a browser on this computer:\n{url}"
    );
    if client.is_default {
        let _ = writeln!(
            out,
            "The sign-in page names the app {}. If it shows an error about the reply address \
             (AADSTS50011), stop this run and run again with --device-code.",
            client.name()
        );
    }
    let _ = out.flush();
    let mut waited = 0;
    let code = 'wait: loop {
        for listener in &loopback.listeners {
            match listener.accept() {
                Ok((stream, _)) => match browser_request(stream) {
                    Some(BrowserAnswer::Code { code, state: back }) => {
                        if back != state {
                            return Err(SignInError::StateMismatch);
                        }
                        break 'wait code;
                    }
                    Some(BrowserAnswer::Failed { codes, error }) => {
                        if let Some(e) = classify(&codes, Flow::Browser, client) {
                            return Err(e);
                        }
                        return Err(SignInError::Refused {
                            status: 0,
                            error,
                            codes,
                        });
                    }
                    None => {}
                },
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => return Err(SignInError::Local("the loopback listener failed")),
            }
        }
        if waited >= wait_seconds {
            return Err(SignInError::NoBrowserAnswer);
        }
        clock.sleep(1);
        waited += 1;
    };
    // doc: /websites/learn_microsoft_en-us_entra_identity-platform | authorization code flow PKCE public client native app code_challenge S256 code_verifier redirect_uri http://localhost loopback any port authorize endpoint token request | the code is redeemed at the token endpoint with the PKCE code_verifier and the same redirect_uri
    let r = post(
        transport,
        cloud,
        &cloud.login_url(tenant, "token"),
        &[
            ("client_id", client.id.as_str()),
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("code_verifier", verifier.as_str()),
            ("scope", scope(cloud).as_str()),
        ],
    )?;
    if r.status != 200 {
        return Err(refused(&r, Flow::Browser, client));
    }
    access_token(&r)
}
