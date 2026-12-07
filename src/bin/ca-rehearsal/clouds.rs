//! The clouds the tool can sign in to, from `data/clouds.json`: each cloud's login host and Graph
//! host. Every request goes to one of the chosen cloud's two hosts, over https, matched exactly.

use serde::Deserialize;

const CLOUDS_JSON: &str = include_str!("../../../data/clouds.json");

/// One cloud: its name, its Microsoft Entra (token service) host and its Graph host.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | national cloud deployments Microsoft Graph root endpoints and Microsoft Entra endpoints table US Government L4 L5 DOD China | each national cloud has its own Microsoft Graph service root (global, US Government L4, US Government L5, China)
// doc: /microsoftgraph/microsoft-graph-docs-contrib | App registration and token service root endpoints national clouds Microsoft Entra login.microsoftonline.us login.chinacloudapi.cn table | each national cloud has its own Microsoft Entra ID endpoint for tokens; the scope names the cloud's Graph root instead of the global one
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cloud {
    pub name: String,
    pub login_host: String,
    pub graph_host: String,
}

#[derive(Deserialize)]
struct CloudsFile {
    default: String,
    clouds: Vec<Cloud>,
}

fn file() -> CloudsFile {
    serde_json::from_str(CLOUDS_JSON).expect("data/clouds.json is valid")
}

/// Every cloud in the data file.
pub fn all() -> Vec<Cloud> {
    file().clouds
}

/// The name of the default cloud.
pub fn default_name() -> String {
    file().default
}

/// The cloud with this name.
pub fn find(name: &str) -> Option<Cloud> {
    all().into_iter().find(|c| c.name == name)
}

/// The host of an https URL, lower-cased. `None` when the URL is not https, or its authority
/// holds a port, user information, an escape or a space: such a URL is never requested.
pub fn https_host(url: &str) -> Option<String> {
    let scheme = url.get(..8)?;
    if !scheme.eq_ignore_ascii_case("https://") {
        return None;
    }
    let rest = &url[8..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let bad = |c: char| matches!(c, '@' | ':' | '\\' | '%') || c.is_whitespace() || c.is_control();
    if authority.is_empty() || authority.chars().any(bad) {
        return None;
    }
    Some(authority.to_ascii_lowercase())
}

impl Cloud {
    /// A Graph v1.0 URL for a path that starts with `/`.
    pub fn graph_url(&self, path: &str) -> String {
        format!("https://{}/v1.0{path}", self.graph_host)
    }

    /// A Microsoft identity platform v2.0 endpoint URL (`devicecode`, `token` or `authorize`).
    // doc: /websites/learn_microsoft_en-us_entra_identity-platform | OAuth 2.0 device authorization grant flow devicecode endpoint request parameters client_id scope response user_code device_code verification_uri interval message | POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/devicecode; the tenant can be organizations or the tenant id or name
    pub fn login_url(&self, tenant: &str, endpoint: &str) -> String {
        format!(
            "https://{}/{tenant}/oauth2/v2.0/{endpoint}",
            self.login_host
        )
    }

    /// A delegated Graph permission as a scope of this cloud's Graph resource.
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | App registration and token service root endpoints national clouds Microsoft Entra login.microsoftonline.us login.chinacloudapi.cn table | for a national cloud, replace graph.microsoft.com in the scope with the cloud's Graph service root
    pub fn scope(&self, permission: &str) -> String {
        format!("https://{}/{permission}", self.graph_host)
    }

    /// Whether a URL may be requested with the token: https, and exactly this cloud's Graph host.
    pub fn graph_url_allowed(&self, url: &str) -> bool {
        https_host(url).is_some_and(|h| h == self.graph_host)
    }

    /// Whether a URL may be sent sign-in data: https, and exactly this cloud's login host.
    pub fn login_url_allowed(&self, url: &str) -> bool {
        https_host(url).is_some_and(|h| h == self.login_host)
    }
}
