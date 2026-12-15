//! The HTTP plumbing: a transport trait (so tests feed recorded responses), the real transport
//! over rustls, the access token that never leaves an Authorization header, and the clock.

use std::fmt;
use std::time::Duration;

/// A response: its status, its Retry-After header and its body. No other header is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub retry_after: Option<String>,
    pub body: String,
}

/// A request that got no HTTP answer. It holds the kind of failure only: no URL, no header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkError {
    pub kind: String,
}

/// The operator's delegated access token. It is only ever put into an Authorization header:
/// Debug prints a placeholder, and there is no Display, no Serialize and no way to write it.
pub struct AccessToken(String);

impl AccessToken {
    pub fn new(token: String) -> Self {
        AccessToken(token)
    }

    /// The Authorization header value.
    pub fn bearer(&self) -> String {
        format!("Bearer {}", self.0)
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessToken(redacted)")
    }
}

/// Sends requests. Implemented over the network by [`UreqTransport`], and by recorded responses
/// in the tests.
pub trait Transport {
    /// A GET, with the token in the Authorization header when one is given, and a `Prefer`
    /// header when one is given.
    fn get(
        &mut self,
        url: &str,
        token: Option<&AccessToken>,
        prefer: Option<&str>,
    ) -> Result<HttpResponse, NetworkError>;
    /// A POST of an `application/x-www-form-urlencoded` body (sign-in only, never a token).
    fn post_form(&mut self, url: &str, form: &[(&str, &str)])
        -> Result<HttpResponse, NetworkError>;
}

/// Waits. The tests record the waits instead.
pub trait Clock {
    fn sleep(&mut self, seconds: u64);
    /// The current time as seconds since 1970-01-01T00:00:00Z.
    fn now_unix_seconds(&mut self) -> u64;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn sleep(&mut self, seconds: u64) {
        std::thread::sleep(Duration::from_secs(seconds));
    }

    fn now_unix_seconds(&mut self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// The network transport: ureq with rustls, no redirects followed (a redirect would be a request
/// to a host nobody checked), no proxy from the environment, and no cookies.
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    pub fn create() -> Self {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(30))
            .timeout_read(Duration::from_secs(120))
            .timeout_write(Duration::from_secs(60))
            .build();
        UreqTransport { agent }
    }
}

fn convert(result: Result<ureq::Response, ureq::Error>) -> Result<HttpResponse, NetworkError> {
    let response = match result {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(other) => {
            return Err(NetworkError {
                kind: format!("{:?}", other.kind()),
            })
        }
    };
    let status = response.status();
    let retry_after = response.header("Retry-After").map(str::to_string);
    let body = response.into_string().map_err(|_| NetworkError {
        kind: "unreadable body".into(),
    })?;
    Ok(HttpResponse {
        status,
        retry_after,
        body,
    })
}

impl Transport for UreqTransport {
    fn get(
        &mut self,
        url: &str,
        token: Option<&AccessToken>,
        prefer: Option<&str>,
    ) -> Result<HttpResponse, NetworkError> {
        let mut request = self.agent.get(url).set("Accept", "application/json");
        if let Some(t) = token {
            request = request.set("Authorization", &t.bearer());
        }
        if let Some(p) = prefer {
            request = request.set("Prefer", p);
        }
        convert(request.call())
    }

    fn post_form(
        &mut self,
        url: &str,
        form: &[(&str, &str)],
    ) -> Result<HttpResponse, NetworkError> {
        convert(self.agent.post(url).send_form(form))
    }
}
