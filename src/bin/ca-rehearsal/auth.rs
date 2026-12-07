//! Sign-in as the operator, read-only and delegated: the device code flow, or (with `--browser`)
//! the authorization code flow with PKCE and a loopback redirect. No secret is used, no refresh
//! token is asked for, and the access token stays in memory.

use crate::clouds::{https_host, Cloud};
use crate::encode::{base64url, percent_encode, pkce_challenge, query_pairs};
use crate::http::{AccessToken, Clock, HttpResponse, Transport};
use serde_json::Value;
use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

/// The delegated Graph permissions the tool asks for. Read-only.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List conditionalAccessPolicies permissions delegated Policy.Read.All least privileged roles GET /identity/conditionalAccess/policies | listing Conditional Access policies needs Policy.Read.All (delegated, work or school account)
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List users permissions delegated User.Read.All Directory.Read.All $select userType externalUserState accountEnabled $top maximum page size 999 | listing users works with Directory.Read.All (User.ReadBasic.All and User.Read.All are lower)
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List roleEligibilityScheduleInstances directory permissions delegated RoleEligibilitySchedule.Read.Directory RoleManagement.Read.Directory supported roles license | RoleManagement.Read.Directory is accepted for role eligibility (and assignment) schedule instances
pub const PERMISSIONS: [&str; 3] = [
    "Policy.Read.All",
    "Directory.Read.All",
    "RoleManagement.Read.Directory",
];

/// The Entra error code for "blocked by Conditional Access".
// doc: /microsoftdocs/entra-docs | AADSTS53003 BlockedByConditionalAccess access has been blocked by Conditional Access policies error code | AADSTS53003 BlockedByConditionalAccess: access has been blocked by Conditional Access policies; the policy does not allow token issuance
const BLOCKED_BY_CONDITIONAL_ACCESS: u64 = 53003;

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
                 often block the device code flow; if yours does, run again with --browser to \
                 sign in with a browser on this computer, or ask an administrator. Not retrying.",
            ),
            SignInError::BlockedByConditionalAccess {
                flow: Flow::Browser,
            } => f.write_str(
                "Conditional Access in your tenant blocked this sign-in (AADSTS53003). Ask an \
                 administrator which sign-in your tenant allows for this client. Not retrying.",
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
            SignInError::NoBrowserAnswer => {
                f.write_str("the browser did not come back in time; run again")
            }
            SignInError::StateMismatch => {
                f.write_str("the browser came back with a state this run did not send")
            }
            SignInError::Local(what) => write!(f, "sign-in failed on this computer: {what}"),
        }
    }
}

/// The scope parameter: the read-only permissions on the cloud's Graph resource.
pub fn scope(cloud: &Cloud) -> String {
    PERMISSIONS
        .iter()
        .map(|p| cloud.scope(p))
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

fn refused(r: &HttpResponse, flow: Flow) -> SignInError {
    let (error, codes) = token_error(r);
    if codes.contains(&BLOCKED_BY_CONDITIONAL_ACCESS) {
        return SignInError::BlockedByConditionalAccess { flow };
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
    client_id: &str,
) -> Result<AccessToken, SignInError> {
    let scope = scope(cloud);
    let url = cloud.login_url(tenant, "devicecode");
    let r = post(
        transport,
        cloud,
        &url,
        &[("client_id", client_id), ("scope", scope.as_str())],
    )?;
    if r.status != 200 {
        return Err(refused(&r, Flow::DeviceCode));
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
        if codes.contains(&BLOCKED_BY_CONDITIONAL_ACCESS) {
            return Err(SignInError::BlockedByConditionalAccess {
                flow: Flow::DeviceCode,
            });
        }
        match error.as_deref() {
            Some("authorization_pending") => continue,
            Some("authorization_declined") => return Err(SignInError::Declined),
            Some("expired_token") => return Err(SignInError::Expired),
            _ => return Err(refused(&r, Flow::DeviceCode)),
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

/// The authorization code flow with PKCE: the operator opens the printed address in a browser
/// on this computer; the browser comes back to a loopback address this run listens on.
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | authorization code flow PKCE public client native app code_challenge S256 code_verifier redirect_uri http://localhost loopback any port authorize endpoint token request | GET /{tenant}/oauth2/v2.0/authorize with client_id, response_type=code, redirect_uri, response_mode=query, scope, state, code_challenge and code_challenge_method=S256; for http://localhost redirect URIs the port is ignored when matching
pub fn browser(
    transport: &mut dyn Transport,
    clock: &mut dyn Clock,
    out: &mut dyn Write,
    cloud: &Cloud,
    tenant: &str,
    client_id: &str,
    wait_seconds: u64,
) -> Result<AccessToken, SignInError> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|_| SignInError::Local("could not listen on 127.0.0.1"))?;
    let port = listener
        .local_addr()
        .map_err(|_| SignInError::Local("no local port"))?
        .port();
    listener
        .set_nonblocking(true)
        .map_err(|_| SignInError::Local("could not listen on 127.0.0.1"))?;
    let redirect_uri = format!("http://localhost:{port}/");
    let verifier = random_text(32)?;
    let state = random_text(16)?;
    let scope = scope(cloud);
    let url = format!(
        "{}?client_id={}&response_type=code&redirect_uri={}&response_mode=query&scope={}\
         &state={state}&code_challenge={}&code_challenge_method=S256",
        cloud.login_url(tenant, "authorize"),
        percent_encode(client_id),
        percent_encode(&redirect_uri),
        percent_encode(&scope),
        pkce_challenge(&verifier),
    );
    let _ = writeln!(
        out,
        "To sign in, open this address in a browser on this computer:\n{url}"
    );
    let _ = out.flush();
    let mut waited = 0;
    let code = loop {
        match listener.accept() {
            Ok((stream, _)) => match browser_request(stream) {
                Some(BrowserAnswer::Code { code, state: back }) => {
                    if back != state {
                        return Err(SignInError::StateMismatch);
                    }
                    break code;
                }
                Some(BrowserAnswer::Failed { codes, error }) => {
                    if codes.contains(&BLOCKED_BY_CONDITIONAL_ACCESS) {
                        return Err(SignInError::BlockedByConditionalAccess {
                            flow: Flow::Browser,
                        });
                    }
                    return Err(SignInError::Refused {
                        status: 0,
                        error,
                        codes,
                    });
                }
                None => continue,
            },
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if waited >= wait_seconds {
                    return Err(SignInError::NoBrowserAnswer);
                }
                clock.sleep(1);
                waited += 1;
            }
            Err(_) => return Err(SignInError::Local("the loopback listener failed")),
        }
    };
    // doc: /websites/learn_microsoft_en-us_entra_identity-platform | authorization code flow PKCE public client native app code_challenge S256 code_verifier redirect_uri http://localhost loopback any port authorize endpoint token request | the code is redeemed at the token endpoint with the PKCE code_verifier and the same redirect_uri
    let r = post(
        transport,
        cloud,
        &cloud.login_url(tenant, "token"),
        &[
            ("client_id", client_id),
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("code_verifier", verifier.as_str()),
            ("scope", scope.as_str()),
        ],
    )?;
    if r.status != 200 {
        return Err(refused(&r, Flow::Browser));
    }
    access_token(&r)
}
