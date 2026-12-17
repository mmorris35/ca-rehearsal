//! Tests for the command line. No network: the Graph client and the transport sit behind traits,
//! and the tests feed recorded JSON pages (the committed synthetic snapshot in
//! `tests/fixtures/replay-snapshot/`, or pages built here). The clock records its waits.

use crate::app::{self, analyse, parse_exceptions, Deps};
use crate::args::{self, Command};
use crate::auth::{self, Client};
use crate::build;
use crate::clouds::{self, https_host, Cloud};
use crate::encode::{base64url, percent_decode, percent_encode, pkce_challenge, query_pairs};
use crate::graph::{
    self, collect, read_all, sign_ins_path, window_start, GraphApi, RawSnapshot, ReadStop,
    TokenGraph, PREFER_UNKNOWN_ENUMS, SIGN_INS, USERS, USERS_PATH,
};
use crate::http::{AccessToken, Clock, HttpResponse, NetworkError, Transport};
use crate::limits::Limits;
use ca_rehearsal::coverage::{
    Activation, CellState, CoverageReport, Missing, PairOutcome, ReadStatus, ELIGIBLE_NOT_READ,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

const TOKEN: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.SECRET-TOKEN-do-not-print.c2lnbmF0dXJl";
const TOKEN_MIDDLE: &str = "SECRET-TOKEN-do-not-print";
const CLIENT: &str = "00000000-0000-4000-8000-000000000123";
/// The default client id: the hypothesis the task gives, pinned so a change to the data shows.
const MICROSOFT_CLIENT: &str = "14d82eec-204b-4c2f-b7e8-296a70dab67e";
const U1: &str = "00000000-0000-4000-8000-000000000b01";
const U2: &str = "00000000-0000-4000-8000-000000000b02";
const U3: &str = "00000000-0000-4000-8000-000000000b03";
const G1: &str = "00000000-0000-4000-8000-000000000c01";
const P1: &str = "00000000-0000-4000-8000-000000000f01";
const L1: &str = "00000000-0000-4000-8000-000000000a01";
const L2: &str = "00000000-0000-4000-8000-000000000a02";

// ---------------------------------------------------------------------------------------------
// Fakes.

fn worldwide() -> Cloud {
    clouds::find("worldwide").unwrap()
}

fn limits() -> Limits {
    Limits::from_data()
}

fn ok(body: &Value) -> HttpResponse {
    HttpResponse {
        status: 200,
        retry_after: None,
        body: body.to_string(),
    }
}

fn answer(status: u16, retry_after: Option<&str>, body: &str) -> HttpResponse {
    HttpResponse {
        status,
        retry_after: retry_after.map(str::to_string),
        body: body.to_string(),
    }
}

/// Recorded Graph answers by URL. Each URL gives its queued answers in order and then repeats
/// the last one; an unknown URL gives `fallback` (a 404 unless set).
#[derive(Default)]
struct Pages {
    routes: BTreeMap<String, Vec<HttpResponse>>,
    fallback: Option<HttpResponse>,
    requested: Vec<String>,
}

impl Pages {
    fn route(&mut self, url: &str, r: HttpResponse) {
        self.routes.entry(url.to_string()).or_default().push(r);
    }

    fn set(&mut self, url: &str, answers: Vec<HttpResponse>) {
        self.routes.insert(url.to_string(), answers);
    }

    /// The pages of a snapshot, and the recorded error status of a read that got none.
    fn from_snapshot(raw: &RawSnapshot) -> Pages {
        let mut p = Pages::default();
        for read in &raw.reads {
            for page in &read.pages {
                p.route(&page.url, ok(&page.body));
            }
            if let (true, Some(ReadStop::HttpStatus { status, code })) =
                (read.pages.is_empty(), &read.stop)
            {
                let body = json!({"error": {"code": code, "message": "denied"}}).to_string();
                p.route(&read.url, answer(*status, None, &body));
            }
        }
        p
    }

    fn answer(&mut self, url: &str) -> HttpResponse {
        self.requested.push(url.to_string());
        match self.routes.get_mut(url) {
            Some(q) if q.len() > 1 => q.remove(0),
            Some(q) => q[0].clone(),
            None => self.fallback.clone().unwrap_or_else(|| {
                answer(
                    404,
                    None,
                    r#"{"error":{"code":"Request_ResourceNotFound"}}"#,
                )
            }),
        }
    }
}

impl GraphApi for Pages {
    fn get(&mut self, url: &str, _prefer: Option<&str>) -> Result<HttpResponse, NetworkError> {
        Ok(self.answer(url))
    }
}

/// The fake network: the sign-in endpoints and the Graph pages.
struct FakeNet {
    pages: Pages,
    token_answers: Vec<HttpResponse>,
    /// The answer to the device code request (a device code by default).
    devicecode_answer: Option<HttpResponse>,
    posts: Vec<String>,
    /// The form of every POST, in order.
    forms: Vec<Vec<(String, String)>>,
    /// Every GET: its URL and the Authorization header it carried.
    gets: Vec<(String, Option<String>)>,
    /// Every GET's Prefer header, in the same order as `gets`.
    prefers: Vec<Option<String>>,
}

impl FakeNet {
    fn new(pages: Pages) -> FakeNet {
        FakeNet {
            pages,
            token_answers: vec![token_ok()],
            devicecode_answer: None,
            posts: Vec::new(),
            forms: Vec::new(),
            gets: Vec::new(),
            prefers: Vec::new(),
        }
    }
}

fn token_ok() -> HttpResponse {
    ok(&json!({"token_type": "Bearer", "access_token": TOKEN, "expires_in": 3599}))
}

impl Transport for FakeNet {
    fn get(
        &mut self,
        url: &str,
        token: Option<&AccessToken>,
        prefer: Option<&str>,
    ) -> Result<HttpResponse, NetworkError> {
        self.gets
            .push((url.to_string(), token.map(AccessToken::bearer)));
        self.prefers.push(prefer.map(str::to_string));
        Ok(self.pages.answer(url))
    }

    fn post_form(
        &mut self,
        url: &str,
        form: &[(&str, &str)],
    ) -> Result<HttpResponse, NetworkError> {
        self.posts.push(url.to_string());
        self.forms.push(
            form.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        );
        if url.ends_with("/devicecode") {
            if let Some(a) = &self.devicecode_answer {
                return Ok(a.clone());
            }
            return Ok(ok(&json!({
                "device_code": "device-code-0001",
                "user_code": "ABCD1234",
                "verification_uri": "https://login.microsoftonline.com/device",
                "expires_in": 900,
                "interval": 5,
                "message": "To sign in, use a web browser."
            })));
        }
        if url.ends_with("/token") {
            let next = if self.token_answers.len() > 1 {
                self.token_answers.remove(0)
            } else {
                self.token_answers[0].clone()
            };
            return Ok(next);
        }
        Ok(answer(404, None, "{}"))
    }
}

#[derive(Default)]
struct FakeClock {
    sleeps: Vec<u64>,
}

impl Clock for FakeClock {
    fn sleep(&mut self, seconds: u64) {
        self.sleeps.push(seconds);
    }

    fn now_unix_seconds(&mut self) -> u64 {
        FAKE_NOW
    }
}

/// The fake clocks' time: 2026-12-14T12:00:00Z.
const FAKE_NOW: u64 = 1_797_249_600;

struct Run {
    code: i32,
    out: String,
    err: String,
    sleeps: Vec<u64>,
}

fn run_cli(net: &mut FakeNet, limits: Limits, argv: &[&str]) -> Run {
    let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    let mut clock = FakeClock::default();
    let mut out: Vec<u8> = Vec::new();
    let mut err: Vec<u8> = Vec::new();
    let code = {
        let mut deps = Deps {
            transport: net,
            clock: &mut clock,
            out: &mut out,
            err: &mut err,
            limits,
        };
        app::run(&argv, &mut deps)
    };
    Run {
        code,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
        sleeps: clock.sleeps,
    }
}

fn temp_dir(name: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "ca-rehearsal-bin-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    p
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/replay-snapshot")
}

fn fixture() -> RawSnapshot {
    let text = fs::read_to_string(fixture_dir().join("snapshot.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn live_args(out: &Path) -> Vec<String> {
    vec![
        "coverage".into(),
        "--out".into(),
        out.display().to_string(),
        "--client-id".into(),
        CLIENT.into(),
        "--tenant".into(),
        "tenant.example.test".into(),
        "--device-code".into(),
    ]
}

fn run_live(net: &mut FakeNet, limits: Limits, out: &Path) -> Run {
    let args = live_args(out);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_cli(net, limits, &refs)
}

fn report_of(raw: &RawSnapshot) -> CoverageReport {
    analyse(raw, &[], &limits()).unwrap().coverage
}

fn cell<'a>(r: &'a CoverageReport, user: &str, policy: &str) -> &'a CellState {
    &r.matrix
        .iter()
        .find(|m| m.user_id == user)
        .and_then(|m| m.cells.iter().find(|c| c.policy_id == policy))
        .unwrap()
        .state
}

fn outcome(r: &CoverageReport, user: &str, case: &str) -> PairOutcome {
    r.outcomes
        .iter()
        .find(|o| o.user_id == user && o.case_id == case && !o.activated)
        .unwrap()
        .outcome
        .clone()
}

/// Every file under a folder, with its contents.
fn files(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            let text = fs::read_to_string(&p).unwrap_or_default();
            out.push((p, text));
        }
    }
    out.sort();
    out
}

// ---------------------------------------------------------------------------------------------
// Paging, the page cap, the host check and throttling.

#[test]
fn paging_follows_next_link_to_the_end() {
    let cloud = worldwide();
    let first = cloud.graph_url(USERS_PATH);
    let second = format!("{first}&$skiptoken=2");
    let third = format!("{first}&$skiptoken=3");
    let mut pages = Pages::default();
    pages.route(
        &first,
        ok(&json!({"value": [{"id": U1}], "@odata.nextLink": second})),
    );
    pages.route(&second, ok(&json!({"value": [], "@odata.nextLink": third})));
    pages.route(&third, ok(&json!({"value": [{"id": U2}]})));
    let mut clock = FakeClock::default();
    let read = read_all(
        &mut pages,
        &mut clock,
        &cloud,
        &limits(),
        USERS,
        first.clone(),
        true,
        None,
    )
    .unwrap();
    assert_eq!(read.status, ReadStatus::Complete);
    assert_eq!(read.stop, None);
    assert_eq!(read.pages.len(), 3);
    assert_eq!(pages.requested, [first, second, third]);
    // The committed snapshot's users read has two pages, and the live run reads both.
    let raw = fixture();
    let users = raw.reads.iter().find(|r| r.key == USERS).unwrap();
    assert_eq!(users.pages.len(), 2);
    assert_eq!(report_of(&raw).header.users, 3);
}

#[test]
fn page_cap_marks_the_read_partial_and_the_cells_not_evaluated() {
    let cloud = worldwide();
    let raw = fixture();
    let mut pages = Pages::from_snapshot(&raw);
    let transitive = cloud.graph_url(&format!("/groups/{G1}/transitiveMembers?$select=id"));
    let rest = format!("{transitive}&$skiptoken=2");
    pages.set(
        &transitive,
        vec![ok(&json!({
            "value": [{"@odata.type": "#microsoft.graph.device", "id": "00000000-0000-4000-8000-000000000d01"}],
            "@odata.nextLink": rest
        }))],
    );
    pages.route(
        &rest,
        ok(&json!({"value": [{"@odata.type": "#microsoft.graph.user", "id": U3}]})),
    );
    let capped = Limits {
        max_pages_per_read: 1,
        ..limits()
    };
    let mut clock = FakeClock::default();
    let read = collect(&mut pages, &mut clock, &cloud, &capped, 7).unwrap();
    assert!(
        !pages.requested.contains(&rest),
        "the capped page was requested"
    );
    let group_read = read
        .reads
        .iter()
        .find(|r| r.key == format!("{}{G1}", graph::GROUP_TRANSITIVE))
        .unwrap();
    assert_eq!(group_read.status, ReadStatus::Partial);
    assert_eq!(group_read.stop, Some(ReadStop::PageCap { pages: 1 }));
    let report = analyse(&read, &[], &capped).unwrap().coverage;
    // U1 is not in the page that was read; the group might still hold them: not evaluated.
    assert_eq!(
        cell(&report, U1, P1),
        &CellState::NotEvaluated {
            because: Missing::GroupMembers {
                group_id: G1.into(),
                group_name: "Emergency access".into()
            }
        }
    );
    assert!(report
        .outcomes
        .iter()
        .filter(|o| o.user_id == U1)
        .all(|o| o.outcome.is_not_evaluated()));
    // Without the cap the same cell is decided.
    let full = report_of(&raw);
    assert!(matches!(cell(&full, U1, P1), CellState::InScope { .. }));
}

#[test]
fn off_host_next_link_is_refused_without_a_request() {
    let cloud = worldwide();
    let first = cloud.graph_url(USERS_PATH);
    for link in [
        "https://graph.example.test/v1.0/users?$skiptoken=2",
        "http://graph.microsoft.com/v1.0/users?$skiptoken=2",
        "https://graph.microsoft.com:8443/v1.0/users?$skiptoken=2",
        "https://graph.microsoft.com.example.test/v1.0/users",
        "https://user@graph.microsoft.com/v1.0/users",
        "https://graph.microsoft.com\\@example.test/v1.0/users",
        "//graph.microsoft.com/v1.0/users",
    ] {
        let mut pages = Pages::default();
        pages.route(
            &first,
            ok(&json!({"value": [{"id": U1}], "@odata.nextLink": link})),
        );
        pages.route(link, ok(&json!({"value": [{"id": U2}]})));
        let mut clock = FakeClock::default();
        let read = read_all(
            &mut pages,
            &mut clock,
            &cloud,
            &limits(),
            USERS,
            first.clone(),
            true,
            None,
        )
        .unwrap();
        assert_eq!(read.status, ReadStatus::Partial, "{link}");
        assert_eq!(read.stop, Some(ReadStop::OffHostLink), "{link}");
        assert_eq!(pages.requested, std::slice::from_ref(&first), "{link}");
    }
    // Through the whole run: the token goes only to the Graph host.
    let mut raw_pages = Pages::from_snapshot(&fixture());
    raw_pages.set(
        &first,
        vec![ok(&json!({
            "value": [{"id": U1, "accountEnabled": true}],
            "@odata.nextLink": "https://graph.example.test/v1.0/users?$skiptoken=2"
        }))],
    );
    let mut net = FakeNet::new(raw_pages);
    let out = temp_dir("offhost");
    let run = run_live(&mut net, limits(), &out);
    assert_eq!(run.code, 0, "{}", run.err);
    assert!(net
        .gets
        .iter()
        .all(|(u, t)| u.starts_with("https://graph.microsoft.com/") && t.is_some()));
    assert!(run
        .err
        .contains("read users: partial (a nextLink outside the Graph host was refused)"));
}

#[test]
fn one_throttle_then_success_completes_the_read() {
    let cloud = worldwide();
    let first = cloud.graph_url(USERS_PATH);
    let mut pages = Pages::default();
    pages.set(
        &first,
        vec![
            answer(429, Some("7"), r#"{"error":{"code":"TooManyRequests"}}"#),
            ok(&json!({"value": [{"id": U1}]})),
        ],
    );
    let mut clock = FakeClock::default();
    let read = read_all(
        &mut pages,
        &mut clock,
        &cloud,
        &limits(),
        USERS,
        first,
        true,
        None,
    )
    .unwrap();
    assert_eq!(read.status, ReadStatus::Complete);
    assert_eq!(read.pages.len(), 1);
    assert_eq!(clock.sleeps, [7]);
}

#[test]
fn repeated_throttling_marks_the_read_partial() {
    let cloud = worldwide();
    let first = cloud.graph_url(USERS_PATH);
    let second = format!("{first}&$skiptoken=2");
    let mut pages = Pages::default();
    pages.route(
        &first,
        ok(&json!({"value": [{"id": U1}], "@odata.nextLink": second})),
    );
    pages.route(&second, answer(429, Some("1"), "{}"));
    let mut clock = FakeClock::default();
    let read = read_all(
        &mut pages,
        &mut clock,
        &cloud,
        &limits(),
        USERS,
        first,
        true,
        None,
    )
    .unwrap();
    let max = limits().max_retries;
    assert_eq!(read.status, ReadStatus::Partial);
    assert_eq!(
        read.stop,
        Some(ReadStop::Throttled {
            status: 429,
            retries: max
        })
    );
    assert_eq!(read.pages.len(), 1, "the page that was read is kept");
    assert_eq!(clock.sleeps, vec![1; max as usize]);
    // A first page that is always throttled: partial, never complete and never silently empty.
    let mut pages = Pages::default();
    let only = cloud.graph_url("/identity/conditionalAccess/policies");
    pages.route(&only, answer(503, None, "{}"));
    let mut clock = FakeClock::default();
    let read = read_all(
        &mut pages,
        &mut clock,
        &cloud,
        &limits(),
        "policies",
        only,
        true,
        None,
    )
    .unwrap();
    assert_eq!(read.status, ReadStatus::Partial);
    // No Retry-After: a doubling back-off from data/cli_limits.json.
    let b = limits().backoff_seconds;
    assert_eq!(clock.sleeps[..2], [b, 2 * b]);
    // A Retry-After past the limit is not waited for.
    let mut pages = Pages::default();
    let long = (limits().max_retry_after_seconds + 1).to_string();
    let url = cloud.graph_url("/identity/conditionalAccess/namedLocations");
    pages.route(&url, answer(429, Some(&long), "{}"));
    let mut clock = FakeClock::default();
    let read = read_all(
        &mut pages,
        &mut clock,
        &cloud,
        &limits(),
        "namedLocations",
        url,
        true,
        None,
    )
    .unwrap();
    assert_eq!(read.status, ReadStatus::Partial);
    assert!(clock.sleeps.is_empty());
}

// ---------------------------------------------------------------------------------------------
// Unavailable reads.

#[test]
fn eligible_roles_403_leaves_at_rest_rows_decided() {
    let raw = fixture();
    let report = report_of(&raw);
    assert_eq!(report.reads.eligible_roles, ReadStatus::Unavailable);
    assert!(report.notes.contains(&ELIGIBLE_NOT_READ.to_string()));
    assert_eq!(report.header.activated_rows, 0);
    assert!(report
        .matrix
        .iter()
        .flat_map(|m| &m.cells)
        .all(|c| c.activated == Activation::NotComputed));
    // The role holder's at-rest rows from each named location and from outside are decided.
    let placed: Vec<_> = report
        .outcomes
        .iter()
        .filter(|o| {
            o.user_id == U2 && (o.case_id.contains("location=") || o.case_id.contains("outside"))
        })
        .collect();
    assert_eq!(placed.len(), 35 * 3);
    assert!(placed.iter().all(|o| !o.outcome.is_not_evaluated()));
    assert!(!report.outcomes.iter().any(|o| matches!(
        &o.outcome,
        PairOutcome::NotEvaluatedRead {
            because: Missing::EligibleRoles,
            ..
        }
    )));
}

#[test]
fn users_403_makes_the_whole_matrix_not_evaluated() {
    let raw = fixture();
    let mut pages = Pages::from_snapshot(&raw);
    let users = worldwide().graph_url(USERS_PATH);
    pages.set(
        &users,
        vec![answer(
            403,
            None,
            r#"{"error":{"code":"Authorization_RequestDenied","message":"no"}}"#,
        )],
    );
    let mut net = FakeNet::new(pages);
    let out = temp_dir("users403");
    let run = run_live(&mut net, limits(), &out);
    assert_eq!(run.code, 0, "{}", run.err);
    assert!(run
        .out
        .contains("matrix not evaluated (users read unavailable)"));
    assert!(run
        .err
        .contains("read users: unavailable (HTTP 403, Authorization_RequestDenied)"));
    // The line names the permission the docs give for the read.
    assert!(
        run.err.contains("the read needs User.Read.All"),
        "{}",
        run.err
    );
    let snapshot: RawSnapshot =
        serde_json::from_str(&fs::read_to_string(out.join("snapshot.json")).unwrap()).unwrap();
    let report = report_of(&snapshot);
    assert!(report.header.matrix_not_evaluated);
    assert_eq!(report.header.users, 0);
    assert_eq!(report.bins.at_rest.rows, 0);
    assert_eq!(report.bins.at_rest.nothing_required, 0);
    let matrix = fs::read_to_string(out.join("matrix.csv")).unwrap();
    assert_eq!(matrix.lines().count(), 1, "header only");
    assert!(fs::read_to_string(out.join("report.html"))
        .unwrap()
        .contains("the whole matrix is not"));
}

#[test]
fn incomplete_policies_read_builds_no_report() {
    let raw = fixture();
    let mut pages = Pages::from_snapshot(&raw);
    pages.set(
        &worldwide().graph_url("/identity/conditionalAccess/policies"),
        vec![answer(
            404,
            None,
            r#"{"error":{"code":"Request_ResourceNotFound"}}"#,
        )],
    );
    let mut net = FakeNet::new(pages);
    let out = temp_dir("policies404");
    let run = run_live(&mut net, limits(), &out);
    assert_eq!(run.code, 3);
    assert!(run.err.contains("policies read is unavailable"));
    assert!(out.join("snapshot.json").exists());
    assert!(!out.join("report.html").exists());
}

// ---------------------------------------------------------------------------------------------
// Cases from the tenant.

#[test]
fn cases_come_from_the_tenants_named_locations() {
    let report = report_of(&fixture());
    assert_eq!(report.header.cases, 35 * 3 + 2);
    let ip = "compliant/windows/browser/trustedNamedLocation/anyOtherApplication/location="
        .to_string()
        + L1;
    let country = "compliant/windows/browser/other/anyOtherApplication/location=".to_string() + L2;
    let outside = "compliant/windows/browser/other/anyOtherApplication/outsideNamedLocations";
    let case = |id: &str| report.cases.iter().find(|c| c.id == id).unwrap();
    assert_eq!(case(&country).countries, ["ZZ"]);
    assert!(case(outside).outside_named_locations);
    // The admin policy excludes the office range: decided in every place, never not evaluated.
    assert_eq!(outcome(&report, U2, &ip), PairOutcome::MfaOnly);
    assert_eq!(outcome(&report, U2, &country), PairOutcome::Blocked);
    assert_eq!(outcome(&report, U2, outside), PairOutcome::Blocked);
    assert_eq!(outcome(&report, U1, &ip), PairOutcome::MfaOnly);
    // A cap below the tenant's case count stops with a clear message.
    let small = Limits {
        max_cases: 50,
        ..limits()
    };
    let err = analyse(&fixture(), &[], &small).unwrap_err().to_string();
    assert!(err.contains("the tenant gives 107 sign-in cases"), "{err}");
    assert!(err.contains("more than the cap of 50"), "{err}");
    assert!(err.contains("maxCases"), "{err}");
}

#[test]
fn non_user_members_are_dropped_and_counted() {
    let report = report_of(&fixture());
    assert!(report
        .notes
        .iter()
        .any(|n| n.starts_with("group Emergency access: 1 members that are not users")));
    // The guest in the group is excluded from the MFA policy; the device is not a user.
    assert!(matches!(cell(&report, U3, P1), CellState::Excluded { .. }));
    assert_eq!(report.header.users, 3);
}

#[test]
fn a_group_that_holds_a_named_role_is_read_and_its_members_are_not_evaluated() {
    let mut raw = fixture();
    let g2 = "00000000-0000-4000-8000-000000000c02";
    let active = raw
        .reads
        .iter_mut()
        .find(|r| r.key == graph::ACTIVE_ROLES)
        .unwrap();
    active.pages[0].body["value"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "principalId": g2,
            "roleDefinitionId": "00000000-0000-4000-8000-000000000e01",
            "directoryScopeId": "/",
            "memberType": "Direct",
            "principal": {"@odata.type": "#microsoft.graph.group", "id": g2}
        }));
    assert_eq!(build::groups_to_read(&raw.reads), [G1, g2]);
    // The group's members were not read: every user the admin policy could reach is undecided,
    // except the user who holds the role directly.
    let report = report_of(&raw);
    assert!(matches!(
        cell(&report, U1, "00000000-0000-4000-8000-000000000f02"),
        CellState::NotEvaluated { .. }
    ));
    assert!(matches!(
        cell(&report, U2, "00000000-0000-4000-8000-000000000f02"),
        CellState::InScope { .. }
    ));
}

// ---------------------------------------------------------------------------------------------
// Replay, the output folder and the exception list.

#[test]
fn replay_gives_the_same_files_as_the_live_run() {
    let raw = fixture();
    let mut net = FakeNet::new(Pages::from_snapshot(&raw));
    let live = temp_dir("live");
    let run = run_live(&mut net, limits(), &live);
    assert_eq!(run.code, 0, "{}", run.err);
    assert!(run
        .out
        .contains("To sign in, open https://login.microsoftonline.com/device"));
    assert!(run.out.contains("ABCD1234"));
    assert!(run.out.contains(&live.display().to_string()));
    assert!(run
        .out
        .contains("users 3 (3 enabled), policies 2 (2 counted), cases 107"));
    assert_eq!(run.sleeps, [5], "one poll interval");
    // Every Graph request went to the Graph host with the token; sign-in only to the login host.
    assert!(!net.gets.is_empty());
    for (url, auth) in &net.gets {
        assert!(
            url.starts_with("https://graph.microsoft.com/v1.0/"),
            "{url}"
        );
        assert_eq!(auth.as_deref(), Some(format!("Bearer {TOKEN}").as_str()));
    }
    assert!(net
        .posts
        .iter()
        .all(|u| u.starts_with("https://login.microsoftonline.com/tenant.example.test/")));
    let live_raw: RawSnapshot =
        serde_json::from_str(&fs::read_to_string(live.join("snapshot.json")).unwrap()).unwrap();
    // The live run also reads the sign-ins (a read the P5 fixture does not hold, so the fake
    // network answers 404 and the read is unavailable); every other read is exactly the
    // committed pages.
    let mut without_sign_ins = live_raw.clone();
    without_sign_ins.reads.retain(|r| r.key != SIGN_INS);
    assert_eq!(
        without_sign_ins, raw,
        "the live run read exactly the committed pages"
    );
    let sign_ins = live_raw.reads.iter().find(|r| r.key == SIGN_INS).unwrap();
    assert_eq!(sign_ins.status, ReadStatus::Unavailable);
    assert!(
        run.out.contains("ready to enforce: not decided ("),
        "{}",
        run.out
    );

    // The replay reads the live run's own snapshot.json (which holds the sign-ins read too).
    let replayed = temp_dir("replay");
    let mut idle = FakeNet::new(Pages::default());
    let live_path = live.display().to_string();
    let replayed_path = replayed.display().to_string();
    let run = run_cli(
        &mut idle,
        limits(),
        &[
            "replay",
            live_path.as_str(),
            "--out",
            replayed_path.as_str(),
        ],
    );
    assert_eq!(run.code, 0, "{}", run.err);
    assert!(
        idle.gets.is_empty() && idle.posts.is_empty(),
        "replay used the network"
    );
    for name in [
        "snapshot.json",
        "matrix.csv",
        "outcomes.csv",
        "traces.json",
        "groups.csv",
        "report.json",
        "report.html",
    ] {
        let a = fs::read_to_string(live.join(name)).unwrap();
        let b = fs::read_to_string(replayed.join(name)).unwrap();
        assert!(a == b, "{name} differs between the live run and the replay");
    }
}

#[test]
fn refuses_a_folder_that_is_not_empty() {
    let out = temp_dir("notempty");
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("keep.txt"), "keep").unwrap();
    let out_path = out.display().to_string();
    let fixture_path = fixture_dir().display().to_string();
    let mut net = FakeNet::new(Pages::default());
    let run = run_cli(
        &mut net,
        limits(),
        &["replay", fixture_path.as_str(), "--out", out_path.as_str()],
    );
    assert_eq!(run.code, 1);
    assert!(run.err.contains("exists and is not empty"), "{}", run.err);
    assert!(!out.join("snapshot.json").exists());
    // The live command refuses before anyone signs in.
    let run = run_live(&mut net, limits(), &out);
    assert_eq!(run.code, 1);
    assert!(net.posts.is_empty() && net.gets.is_empty());
    // With --force the folder is used; other files are left alone.
    let run = run_cli(
        &mut net,
        limits(),
        &[
            "replay",
            fixture_path.as_str(),
            "--out",
            out_path.as_str(),
            "--force",
        ],
    );
    assert_eq!(run.code, 0, "{}", run.err);
    assert!(out.join("report.html").exists());
    assert_eq!(fs::read_to_string(out.join("keep.txt")).unwrap(), "keep");
    // An empty folder needs no --force.
    let empty = temp_dir("empty");
    fs::create_dir_all(&empty).unwrap();
    let empty_path = empty.display().to_string();
    let run = run_cli(
        &mut net,
        limits(),
        &[
            "replay",
            fixture_path.as_str(),
            "--out",
            empty_path.as_str(),
        ],
    );
    assert_eq!(run.code, 0, "{}", run.err);
}

#[cfg(unix)]
#[test]
fn unix_folder_is_0700_and_files_are_0600() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let raw = fixture();
    let mut net = FakeNet::new(Pages::from_snapshot(&raw));
    let out = temp_dir("modes");
    assert_eq!(run_live(&mut net, limits(), &out).code, 0);
    assert_eq!(mode(&out), 0o700);
    let written = files(&out);
    assert_eq!(
        written.len(),
        8,
        "snapshot, 4 CSV (with account-classes.csv), 2 JSON, 1 HTML"
    );
    for (path, _) in &written {
        assert_eq!(mode(path), 0o600, "{}", path.display());
    }
    // A replay with --force into a folder with looser modes tightens them.
    fs::set_permissions(&out, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(out.join("report.html"), fs::Permissions::from_mode(0o644)).unwrap();
    let out_path = out.display().to_string();
    let fixture_path = fixture_dir().display().to_string();
    let run = run_cli(
        &mut net,
        limits(),
        &[
            "replay",
            fixture_path.as_str(),
            "--out",
            out_path.as_str(),
            "--force",
        ],
    );
    assert_eq!(run.code, 0, "{}", run.err);
    assert_eq!(mode(&out), 0o700);
    assert_eq!(mode(&out.join("report.html")), 0o600);
}

#[test]
fn exception_list_marks_listed_exceptions_in_both_modes() {
    assert_eq!(
        parse_exceptions(&format!(
            "# comment\n\n{G1}  # group\n{}\n",
            U1.to_uppercase()
        ))
        .unwrap(),
        [G1.to_string(), U1.to_string()]
    );
    assert_eq!(
        parse_exceptions("# ok\nnot-an-id\n").unwrap_err(),
        "line 2: expected an object id (a GUID)"
    );
    let raw = fixture();
    assert_eq!(report_of(&raw).header.pairs_with_listed_exception, 0);
    let listed = analyse(&raw, &[G1.to_string()], &limits())
        .unwrap()
        .coverage;
    assert!(listed.header.pairs_with_listed_exception > 0);
    // Through the command line, live and replay.
    let list = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/replay-exceptions.txt");
    let list_path = list.display().to_string();
    let mut net = FakeNet::new(Pages::from_snapshot(&raw));
    let live = temp_dir("exceptions-live");
    let mut args = live_args(&live);
    args.extend(["--exceptions".to_string(), list_path.clone()]);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    assert_eq!(run_cli(&mut net, limits(), &refs).code, 0);
    let replayed = temp_dir("exceptions-replay");
    let fixture_path = fixture_dir().display().to_string();
    let replayed_path = replayed.display().to_string();
    let run = run_cli(
        &mut net,
        limits(),
        &[
            "replay",
            fixture_path.as_str(),
            "--out",
            replayed_path.as_str(),
            "--exceptions",
            list_path.as_str(),
        ],
    );
    assert_eq!(run.code, 0, "{}", run.err);
    // The listed_exception column is the one before the trace key.
    let listed_rows = |dir: &Path| {
        fs::read_to_string(dir.join("outcomes.csv"))
            .unwrap()
            .lines()
            .filter(|l| l.rsplit(',').nth(1) == Some("true"))
            .count()
    };
    assert!(listed_rows(&live) > 0);
    assert_eq!(listed_rows(&live), listed_rows(&replayed));
    let plain = temp_dir("exceptions-none");
    let plain_path = plain.display().to_string();
    let run = run_cli(
        &mut net,
        limits(),
        &[
            "replay",
            fixture_path.as_str(),
            "--out",
            plain_path.as_str(),
        ],
    );
    assert_eq!(run.code, 0, "{}", run.err);
    assert_eq!(listed_rows(&plain), 0);
}

// ---------------------------------------------------------------------------------------------
// Token hygiene and sign-in.

static PANICS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static HOOK: Once = Once::new();

/// Records every panic message (and keeps the default report).
fn record_panics() {
    HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Ok(mut p) = PANICS.lock() {
                p.push(info.to_string());
            }
            previous(info);
        }));
    });
}

fn assert_no_token(what: &str, text: &str) {
    assert!(
        !text.contains(TOKEN) && !text.contains(TOKEN_MIDDLE),
        "the token appears in {what}"
    );
}

#[test]
fn token_never_appears_in_output_files_or_errors() {
    record_panics();
    assert_no_token(
        "Debug",
        &format!("{:?}", AccessToken::new(TOKEN.to_string())),
    );
    for (status, code) in [
        (401, "InvalidAuthenticationToken"),
        (403, "Authorization_RequestDenied"),
        (500, "generalException"),
    ] {
        // Every Graph answer echoes the token in its message, as a hostile or buggy server might.
        let body = json!({"error": {"code": code, "message": format!("bad token {TOKEN}"),
            "innerError": {"request-id": TOKEN}}})
        .to_string();
        let pages = Pages {
            fallback: Some(answer(status, Some(TOKEN), &body)),
            ..Default::default()
        };
        let mut net = FakeNet::new(pages);
        let out = temp_dir(&format!("hygiene{status}"));
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_live(&mut net, limits(), &out)
        }))
        .expect("the run panicked");
        assert_no_token("stdout", &run.out);
        assert_no_token("stderr", &run.err);
        for (path, text) in files(&out) {
            assert_no_token(&path.display().to_string(), &text);
        }
        assert!(
            run.err.contains(&format!("HTTP {status}")) && run.err.contains(code),
            "{status}: {}",
            run.err
        );
        assert!(
            !run.err.contains("bad token"),
            "a server message was printed"
        );
        if status == 401 {
            assert_eq!(run.code, 1);
            assert!(run
                .err
                .contains("Graph refused the token: HTTP 401 (InvalidAuthenticationToken)"));
            assert!(files(&out).is_empty(), "nothing is written after a 401");
            assert_eq!(net.gets.len(), 1, "the run stops at the first 401");
        } else {
            assert_eq!(run.code, 3);
            assert!(out.join("snapshot.json").exists());
        }
    }
    // A token-service error that echoes the token is reported by its codes only.
    let mut net = FakeNet::new(Pages::default());
    net.token_answers = vec![answer(
        400,
        None,
        &json!({"error": "invalid_grant", "error_description": format!("AADSTS70000 {TOKEN}"),
            "error_codes": [70000]})
        .to_string(),
    )];
    let run = run_live(&mut net, limits(), &temp_dir("hygiene-signin"));
    assert_eq!(run.code, 1);
    assert_no_token("stderr", &run.err);
    assert!(
        run.err.contains("HTTP 400 (invalid_grant) AADSTS70000"),
        "{}",
        run.err
    );
    for message in PANICS.lock().unwrap().iter() {
        assert_no_token("a panic message", message);
    }
}

#[test]
fn conditional_access_block_of_the_device_code_flow_is_reported_once() {
    let mut net = FakeNet::new(Pages::default());
    net.token_answers = vec![
        answer(
            400,
            None,
            r#"{"error":"authorization_pending","error_codes":[70016]}"#,
        ),
        answer(
            400,
            None,
            r#"{"error":"invalid_grant","error_description":"AADSTS53003: blocked","error_codes":[53003]}"#,
        ),
    ];
    let run = run_live(&mut net, limits(), &temp_dir("cablock"));
    assert_eq!(run.code, 1);
    assert!(run
        .err
        .contains("Conditional Access in your tenant blocked this sign-in"));
    assert!(run.err.contains("without --device-code"));
    assert!(run.err.contains("Not retrying"));
    // One device code request and two polls: no loop after the block, and no Graph request.
    assert_eq!(net.posts.len(), 3);
    assert!(net.gets.is_empty());
    assert_eq!(run.sleeps, [5, 5]);
}

#[test]
fn declined_and_expired_device_codes_stop_polling() {
    for (error, text) in [
        ("authorization_declined", "declined"),
        ("expired_token", "expired"),
    ] {
        let mut net = FakeNet::new(Pages::default());
        net.token_answers = vec![answer(400, None, &json!({"error": error}).to_string())];
        let run = run_live(&mut net, limits(), &temp_dir("declined"));
        assert_eq!(run.code, 1);
        assert!(run.err.contains(text), "{}", run.err);
        assert_eq!(net.posts.len(), 2);
    }
}

// ---------------------------------------------------------------------------------------------
// Clouds, arguments and encoders.

#[test]
fn clouds_are_data_and_hosts_match_exactly() {
    let all = clouds::all();
    assert_eq!(clouds::default_name(), "worldwide");
    assert!(all.len() >= 4);
    for c in &all {
        for host in [&c.login_host, &c.graph_host] {
            assert_eq!(host, &host.to_ascii_lowercase());
            assert!(!host.contains(['/', ':', '@']), "{host}");
            assert_eq!(
                https_host(&format!("https://{host}/x")).as_deref(),
                Some(host.as_str())
            );
        }
    }
    let cloud = worldwide();
    assert!(cloud.graph_url_allowed("https://graph.microsoft.com/v1.0/users"));
    assert!(cloud.graph_url_allowed("HTTPS://Graph.Microsoft.com/v1.0/users"));
    assert!(!cloud.graph_url_allowed("https://login.microsoftonline.com/x"));
    assert!(!cloud.login_url_allowed("https://graph.microsoft.com/x"));
    let us = clouds::find("usGovernmentL5").unwrap();
    assert!(!us.graph_url_allowed("https://graph.microsoft.com/v1.0/users"));
    assert_eq!(
        crate::auth::scope(&us),
        "https://dod-graph.microsoft.us/Policy.Read.All https://dod-graph.microsoft.us/User.Read.All https://dod-graph.microsoft.us/GroupMember.Read.All https://dod-graph.microsoft.us/AuditLog.Read.All https://dod-graph.microsoft.us/RoleManagement.Read.Directory"
    );
}

#[test]
fn arguments_default_the_client_and_refuse_bad_values() {
    let parse = |a: &[&str]| args::parse(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert_eq!(parse(&[]).unwrap(), Command::Help);
    // No --client-id: Microsoft's client; no flag: the browser.
    let Command::Live(a) = parse(&["coverage", "--out", "x"]).unwrap() else {
        panic!("not a live command")
    };
    assert_eq!(a.client_id, None);
    assert_eq!(Client::resolve(a.client_id.as_deref()).id, MICROSOFT_CLIENT);
    assert!(Client::resolve(None).is_default);
    assert!(!a.device_code && !a.force);
    assert_eq!(a.tenant, "organizations");
    assert_eq!(a.cloud, "worldwide");
    // --browser is accepted and changes nothing; --device-code picks the device code flow.
    let Command::Live(b) = parse(&["coverage", "--out", "x", "--browser"]).unwrap() else {
        panic!("not a live command")
    };
    assert_eq!(b, a);
    let Command::Live(d) = parse(&["coverage", "--out", "x", "--device-code"]).unwrap() else {
        panic!("not a live command")
    };
    assert!(d.device_code);
    // --client-id X overrides the default.
    let base = ["coverage", "--out", "x", "--client-id", CLIENT];
    let Command::Live(c) = parse(&base).unwrap() else {
        panic!("not a live command")
    };
    assert_eq!(c.client_id.as_deref(), Some(CLIENT));
    let own = Client::resolve(c.client_id.as_deref());
    assert_eq!(own.id, CLIENT);
    assert!(!own.is_default);
    assert!(parse(&["coverage", "--out", "x", "--client-id", "abc"]).is_err());
    for bad in [
        &["--tenant", "common"][..],
        &["--tenant", "a/b"][..],
        &["--cloud", "elsewhere"][..],
        &["--frobnicate"][..],
        &["--out", "y"][..],
        &["--device-code", "--device-code"][..],
    ] {
        let mut v = base.to_vec();
        v.extend_from_slice(bad);
        assert!(parse(&v).is_err(), "{bad:?}");
    }
    assert!(parse(&["replay", "--out", "x"]).is_err());
    let Command::Replay(r) = parse(&["replay", "snap", "--out", "x", "--force"]).unwrap() else {
        panic!("not a replay command")
    };
    assert!(r.force);
    // The help names the permissions from the data.
    let help = args::usage();
    for p in auth::permissions() {
        assert!(help.contains(&p.permission), "{}", p.permission);
    }
}

#[test]
fn encoders_match_known_values() {
    let cases: [(&str, &str); 5] = [
        ("", ""),
        ("f", "Zg"),
        ("fo", "Zm8"),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg"),
    ];
    for (plain, encoded) in cases {
        assert_eq!(base64url(plain.as_bytes()), encoded);
    }
    assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    // PKCE S256: base64url (no padding) of SHA-256 of the verifier. Expected value computed
    // independently with a standard library (base64.urlsafe_b64encode(hashlib.sha256(v))).
    assert_eq!(
        pkce_challenge("dBjftJeZ4CVP-mJ92ZbiF8ksbB2UnYc0p8-5Ye2wBsY"),
        "q96XQvSH0oP7B6cAASii1pKZHajd7s1T7U6FB9LPrSM"
    );
    let s = "https://graph.microsoft.com/Policy.Read.All openid";
    assert_eq!(
        percent_encode(s),
        "https%3A%2F%2Fgraph.microsoft.com%2FPolicy.Read.All%20openid"
    );
    assert_eq!(percent_decode(&percent_encode(s)), s);
    assert_eq!(percent_decode("a+b%2"), "a b%2");
}

// ---------------------------------------------------------------------------------------------
// P5b: sign-in with Microsoft's client, the browser as the default flow, consent and blocked
// client codes, the scope list as data, and eligibility rows joined on principalId.

/// Output shared with the thread that runs the command, so the test can read the address.
#[derive(Clone, Default)]
struct SharedOut(Arc<Mutex<Vec<u8>>>);

impl Write for SharedOut {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A clock that waits a little for real, so the browser sign-in has time to be answered.
#[derive(Default)]
struct ShortClock {
    sleeps: Vec<u64>,
}

impl Clock for ShortClock {
    fn sleep(&mut self, seconds: u64) {
        self.sleeps.push(seconds);
        std::thread::sleep(Duration::from_millis(20));
    }

    fn now_unix_seconds(&mut self) -> u64 {
        FAKE_NOW
    }
}

struct BrowserRun {
    code: i32,
    out: String,
    err: String,
    net: FakeNet,
    /// The authorize address the run printed.
    authorize: String,
    /// Its query, decoded.
    query: Vec<(String, String)>,
}

fn pair<'a>(pairs: &'a [(String, String)], key: &str) -> &'a str {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("no {key}"))
}

/// Runs the command with a browser sign-in: waits for the printed authorize address, then plays
/// the browser coming back to the redirect URI (on `host`) with the query `answer(state)` gives.
fn run_browser(
    net: FakeNet,
    argv: Vec<String>,
    host: &'static str,
    answer: impl FnOnce(&str) -> String,
) -> BrowserRun {
    let out = SharedOut::default();
    let thread_out = out.clone();
    let handle = std::thread::spawn(move || {
        let mut net = net;
        let mut out = thread_out;
        let mut err: Vec<u8> = Vec::new();
        let mut clock = ShortClock::default();
        let code = {
            let mut deps = Deps {
                transport: &mut net,
                clock: &mut clock,
                out: &mut out,
                err: &mut err,
                limits: limits(),
            };
            app::run(&argv, &mut deps)
        };
        (code, String::from_utf8(err).unwrap(), net)
    });
    let mut authorize = String::new();
    for _ in 0..1000 {
        let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        if let Some(line) = text
            .lines()
            .find(|l| l.starts_with("https://") && l.contains("/oauth2/v2.0/authorize?"))
        {
            authorize = line.to_string();
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!authorize.is_empty(), "no authorize address was printed");
    let query = query_pairs(&authorize[authorize.find('?').unwrap() + 1..]);
    let redirect = pair(&query, "redirect_uri").to_string();
    let port: u16 = redirect
        .strip_prefix("http://localhost:")
        .and_then(|r| r.strip_suffix('/'))
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("redirect {redirect}"));
    let back = answer(pair(&query, "state"));
    let mut stream = TcpStream::connect((host, port)).unwrap();
    write!(
        stream,
        "GET /?{back} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply);
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let (code, err, net) = handle.join().unwrap();
    let out = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
    BrowserRun {
        code,
        out,
        err,
        net,
        authorize,
        query,
    }
}

fn browser_args(out: &Path, extra: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = vec![
        "coverage".into(),
        "--out".into(),
        out.display().to_string(),
        "--tenant".into(),
        "tenant.example.test".into(),
    ];
    v.extend(extra.iter().map(|s| s.to_string()));
    v
}

fn form<'a>(net: &'a FakeNet, i: usize, key: &str) -> &'a str {
    pair(&net.forms[i], key)
}

#[test]
fn no_client_id_signs_in_with_microsofts_client_in_a_browser() {
    let raw = fixture();
    let out = temp_dir("browser-default");
    let run = run_browser(
        FakeNet::new(Pages::from_snapshot(&raw)),
        browser_args(&out, &[]),
        "127.0.0.1",
        |state| format!("code=code-0001&state={state}"),
    );
    assert_eq!(run.code, 0, "{}", run.err);
    // The authorize request names Microsoft's client, the data's scopes, PKCE and localhost.
    assert!(run.authorize.starts_with(
        "https://login.microsoftonline.com/tenant.example.test/oauth2/v2.0/authorize?"
    ));
    assert_eq!(pair(&run.query, "client_id"), MICROSOFT_CLIENT);
    assert_eq!(auth::default_client().client_id, MICROSOFT_CLIENT);
    assert_eq!(pair(&run.query, "scope"), auth::scope(&worldwide()));
    assert_eq!(pair(&run.query, "code_challenge_method"), "S256");
    assert_eq!(pair(&run.query, "response_type"), "code");
    assert!(run
        .out
        .contains("names the app Microsoft Graph Command Line Tools"));
    // The device code flow is not used: one POST, the code redemption, with the same client,
    // redirect URI and scopes.
    assert_eq!(run.net.posts.len(), 1, "{:?}", run.net.posts);
    assert!(!run.net.posts.iter().any(|u| u.ends_with("/devicecode")));
    assert_eq!(
        run.net.posts[0],
        "https://login.microsoftonline.com/tenant.example.test/oauth2/v2.0/token"
    );
    assert_eq!(form(&run.net, 0, "grant_type"), "authorization_code");
    assert_eq!(form(&run.net, 0, "client_id"), MICROSOFT_CLIENT);
    assert_eq!(form(&run.net, 0, "code"), "code-0001");
    assert_eq!(
        form(&run.net, 0, "redirect_uri"),
        pair(&run.query, "redirect_uri")
    );
    assert_eq!(
        pkce_challenge(form(&run.net, 0, "code_verifier")),
        pair(&run.query, "code_challenge")
    );
    assert_eq!(form(&run.net, 0, "scope"), auth::scope(&worldwide()));
    // The report is the same as with the device code flow.
    assert!(run
        .out
        .contains("users 3 (3 enabled), policies 2 (2 counted), cases 107"));
    for (url, auth) in &run.net.gets {
        assert!(
            url.starts_with("https://graph.microsoft.com/v1.0/"),
            "{url}"
        );
        assert_eq!(auth.as_deref(), Some(format!("Bearer {TOKEN}").as_str()));
    }
    assert_no_token("stdout", &run.out);
    assert_no_token("stderr", &run.err);
}

#[test]
fn client_id_overrides_microsofts_client() {
    let out = temp_dir("browser-own");
    let run = run_browser(
        FakeNet::new(Pages::from_snapshot(&fixture())),
        browser_args(&out, &["--client-id", CLIENT, "--browser"]),
        "127.0.0.1",
        |state| format!("code=code-0002&state={state}"),
    );
    assert_eq!(run.code, 0, "{}", run.err);
    assert_eq!(pair(&run.query, "client_id"), CLIENT);
    assert!(!run.authorize.contains(MICROSOFT_CLIENT));
    assert!(!run.out.contains("Microsoft Graph Command Line Tools"));
    assert_eq!(form(&run.net, 0, "client_id"), CLIENT);
    // The device code flow names the client the same way, and only with --device-code.
    let mut net = FakeNet::new(Pages::from_snapshot(&fixture()));
    let dc = temp_dir("devicecode-default");
    let args = browser_args(&dc, &["--device-code"]);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let run = run_cli(&mut net, limits(), &refs);
    assert_eq!(run.code, 0, "{}", run.err);
    assert!(net.posts[0].ends_with("/devicecode"));
    assert_eq!(form(&net, 0, "client_id"), MICROSOFT_CLIENT);
    assert_eq!(form(&net, 0, "scope"), auth::scope(&worldwide()));
    assert_eq!(form(&net, 1, "client_id"), MICROSOFT_CLIENT);
}

#[test]
fn consent_required_is_named_once_and_not_retried() {
    // Through the browser, which comes back to "localhost" (whichever address it resolves to).
    let out = temp_dir("consent-browser");
    let run = run_browser(
        FakeNet::new(Pages::default()),
        browser_args(&out, &[]),
        "localhost",
        |state| {
            format!(
                "error=access_denied&error_description=AADSTS90094%3a+Admin+consent+is+required.\
                 &state={state}"
            )
        },
    );
    assert_eq!(run.code, 1);
    let lines: Vec<&str> = run.err.lines().collect();
    assert_eq!(lines.len(), 1, "{}", run.err);
    assert!(
        lines[0].contains("needs an administrator's consent (AADSTS90094)"),
        "{}",
        run.err
    );
    assert!(lines[0].contains("Microsoft Graph Command Line Tools"));
    assert!(lines[0].contains("--client-id") && lines[0].contains("Not retrying"));
    assert!(run.net.posts.is_empty() && run.net.gets.is_empty());
    assert!(files(&out).is_empty());
    // Through the device code flow, for every consent code: one request, one poll, no loop.
    for code in auth::CONSENT_REQUIRED_CODES {
        let mut net = FakeNet::new(Pages::default());
        net.token_answers = vec![answer(
            400,
            None,
            &json!({"error": "invalid_grant", "error_codes": [code]}).to_string(),
        )];
        let dir = temp_dir("consent-device");
        let args = browser_args(&dir, &["--device-code"]);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let run = run_cli(&mut net, limits(), &refs);
        assert_eq!(run.code, 1);
        assert!(
            run.err
                .contains(&format!("needs an administrator's consent (AADSTS{code})")),
            "{}",
            run.err
        );
        assert_eq!(net.posts.len(), 2, "{code}");
        assert_eq!(run.sleeps, [5], "{code}");
        assert!(net.gets.is_empty());
    }
}

#[test]
fn blocked_client_is_named_once_and_not_retried() {
    for code in auth::CLIENT_BLOCKED_CODES {
        // The device code request itself is refused.
        let mut net = FakeNet::new(Pages::default());
        net.devicecode_answer = Some(answer(
            400,
            None,
            &json!({"error": "unauthorized_client", "error_codes": [code]}).to_string(),
        ));
        let dir = temp_dir("blocked");
        let args = browser_args(&dir, &["--device-code"]);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let run = run_cli(&mut net, limits(), &refs);
        assert_eq!(run.code, 1);
        assert_eq!(run.err.lines().count(), 1, "{}", run.err);
        assert!(
            run.err.contains(&format!(
                "your organization blocks Microsoft Graph Command Line Tools for this sign-in \
                 (AADSTS{code})"
            )),
            "{}",
            run.err
        );
        assert!(run.err.contains("--client-id") && run.err.contains("Not retrying"));
        assert_eq!(net.posts.len(), 1, "{code}: retried");
        assert!(run.sleeps.is_empty() && net.gets.is_empty());
    }
    // With the operator's own client the line names that client and no --client-id way out.
    let mut net = FakeNet::new(Pages::default());
    net.token_answers = vec![answer(
        400,
        None,
        r#"{"error":"invalid_grant","error_codes":[50105]}"#,
    )];
    let run = run_live(&mut net, limits(), &temp_dir("blocked-own"));
    assert_eq!(run.code, 1);
    assert!(
        run.err
            .contains("blocks the app you named with --client-id for this sign-in (AADSTS50105)"),
        "{}",
        run.err
    );
    // A code that is neither is reported with its codes, and stops all the same.
    let mut net = FakeNet::new(Pages::default());
    net.token_answers = vec![answer(
        400,
        None,
        r#"{"error":"invalid_grant","error_codes":[65004]}"#,
    )];
    let run = run_live(&mut net, limits(), &temp_dir("declined-consent"));
    assert_eq!(run.code, 1);
    assert!(
        run.err.contains("HTTP 400 (invalid_grant) AADSTS65004"),
        "{}",
        run.err
    );
    assert_eq!(net.posts.len(), 2);
}

#[test]
fn scope_list_equals_the_data_list_and_covers_every_read() {
    let data: Vec<String> = auth::permissions()
        .into_iter()
        .map(|p| p.permission)
        .collect();
    assert_eq!(
        data,
        [
            "Policy.Read.All",
            "User.Read.All",
            "GroupMember.Read.All",
            "AuditLog.Read.All",
            "RoleManagement.Read.Directory"
        ]
    );
    for cloud in clouds::all() {
        let expected: Vec<String> = data.iter().map(|p| cloud.scope(p)).collect();
        assert_eq!(auth::scope(&cloud), expected.join(" "));
    }
    // Read-only: no write and no directory-wide permission.
    assert!(data
        .iter()
        .all(|p| p.contains(".Read") && !p.contains("Write") && !p.starts_with("Directory.")));
    // Every read the tool makes is named by exactly one permission of the list.
    let raw = fixture();
    for read in &raw.reads {
        let owners: Vec<_> = auth::permissions()
            .into_iter()
            .filter(|p| {
                p.reads.iter().any(|r| {
                    if r.ends_with(':') {
                        read.key.starts_with(r.as_str())
                    } else {
                        &read.key == r
                    }
                })
            })
            .collect();
        assert_eq!(owners.len(), 1, "{}", read.key);
        assert_eq!(
            auth::permission_for(&read.key).as_deref(),
            Some(owners[0].permission.as_str())
        );
    }
    assert_eq!(raw.reads.len(), 10, "every read kind is in the fixture");
}

#[test]
fn loopback_redirect_is_localhost_with_the_port() {
    assert_eq!(auth::redirect_uri(50123), "http://localhost:50123/");
    let cloud = worldwide();
    let url = auth::authorize_url(
        &cloud,
        "organizations",
        &Client::resolve(None),
        "http://localhost:50123/",
        "state-0001",
        "challenge-0001",
    );
    let query = query_pairs(&url[url.find('?').unwrap() + 1..]);
    assert_eq!(pair(&query, "redirect_uri"), "http://localhost:50123/");
    assert_eq!(pair(&query, "state"), "state-0001");
    assert_eq!(pair(&query, "code_challenge"), "challenge-0001");
    assert_eq!(pair(&query, "response_mode"), "query");
    assert!(cloud.login_url_allowed(&url));
}

#[test]
fn eligibility_rows_are_joined_on_principal_id_and_non_users_counted() {
    let mut raw = fixture();
    let g9 = "00000000-0000-4000-8000-000000000c09";
    let role = "00000000-0000-4000-8000-000000000e01";
    let eligible = raw
        .reads
        .iter_mut()
        .find(|r| r.key == graph::ELIGIBLE_ROLES)
        .unwrap();
    // The live read no longer expands the principal.
    assert!(!eligible.url.contains("$expand"));
    eligible.status = ReadStatus::Complete;
    eligible.stop = None;
    eligible.pages = vec![graph::RawPage {
        url: eligible.url.clone(),
        body: json!({"value": [
            {"principalId": U1, "roleDefinitionId": role, "directoryScopeId": "/",
             "memberType": "Direct"},
            // A principal that is not a user: an expanded principal claiming otherwise is
            // ignored, the join decides.
            {"principalId": g9, "roleDefinitionId": role, "directoryScopeId": "/",
             "memberType": "Direct", "principal": {"@odata.type": "#microsoft.graph.user"}}
        ]}),
    }];
    let built = build::build(&raw, &[]);
    let s = &built.snapshot;
    assert_eq!(s.eligible_rows_not_users, 1);
    assert!(s
        .role_assignments
        .iter()
        .any(|a| a.principal_id == U1 && a.role_template_id == role));
    assert!(!s.role_assignments.iter().any(|a| a.principal_id == g9));
    // Kept as a role a group may hold, so the group is read.
    assert!(s
        .group_role_assignments
        .iter()
        .any(|a| a.group_id.as_deref() == Some(g9)));
    assert!(build::groups_to_read(&raw.reads).contains(&g9.to_string()));
    let report = report_of(&raw);
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.starts_with("eligible roles: 1 eligibility rows name a principal")),
        "{:?}",
        report.notes
    );
    // The committed fixture has no such row: no count, no note.
    let plain = build::build(&fixture(), &[]);
    assert_eq!(plain.snapshot.eligible_rows_not_users, 0);
}

// ---------------------------------------------------------------------------------------------
// The rehearsal view in the command line.

fn rehearsal_fixture() -> RawSnapshot {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/rehearsal-snapshot/snapshot.json");
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

/// Check 2: the request builder sends `Prefer: include-unknown-enum-members` with the sign-ins
/// read, and with no other read. The sign-ins URL starts the window `windowDays` before today.
#[test]
fn the_sign_ins_read_sends_the_prefer_header_and_the_window() {
    let raw = rehearsal_fixture();
    let mut net = FakeNet::new(Pages::from_snapshot(&raw));
    let cloud = worldwide();
    let token = AccessToken::new("t".into());
    let mut clock = FakeClock::default();
    let read = {
        let mut api = TokenGraph {
            transport: &mut net,
            token: &token,
            cloud: &cloud,
        };
        collect(&mut api, &mut clock, &cloud, &limits(), 7).unwrap()
    };
    let since = window_start(FAKE_NOW, 7);
    let expected_url = cloud.graph_url(&sign_ins_path(since));
    assert_eq!(
        expected_url,
        "https://graph.microsoft.com/v1.0/auditLogs/signIns?$filter=createdDateTime%20ge%202026-12-07T00:00:00Z"
    );
    let sign_ins = read.reads.iter().find(|r| r.key == SIGN_INS).unwrap();
    assert_eq!(sign_ins.url, expected_url);
    assert_eq!(sign_ins.status, ReadStatus::Complete);
    assert!(!net.gets.is_empty());
    assert_eq!(net.gets.len(), net.prefers.len());
    let mut with_header = 0;
    for ((url, _), prefer) in net.gets.iter().zip(&net.prefers) {
        if url.contains("/auditLogs/signIns") {
            assert_eq!(prefer.as_deref(), Some(PREFER_UNKNOWN_ENUMS), "{url}");
            with_header += 1;
        } else {
            assert_eq!(prefer, &None, "{url}");
        }
    }
    assert_eq!(with_header, 1);
    assert_eq!(PREFER_UNKNOWN_ENUMS, "include-unknown-enum-members");
    // The permission the read needs is in the data.
    assert_eq!(
        auth::permission_for(SIGN_INS).as_deref(),
        Some("AuditLog.Read.All")
    );
}

/// The fixture's headline: eight days of data, one unexplained group, three fix-first groups.
#[test]
fn the_rehearsal_fixture_is_not_ready() {
    let a = analyse(&rehearsal_fixture(), &[], &limits()).unwrap();
    let r = &a.rehearsal.readiness;
    assert_eq!(
        r.headline(),
        "ready to enforce: no (days of data 8 of minimum 7, unexplained or ambiguous groups 1, \
         fix-first groups 3)"
    );
    assert_eq!(r.intended, 3);
    assert_eq!(a.rehearsal.groups.len(), 7);
    assert_eq!(a.rehearsal.sign_ins, 13);
    assert_eq!(a.rehearsal.counted_sign_ins, 8);
    // Every report-only policy is listed; the admin-portal one has no group.
    let portal = a
        .rehearsal
        .policies
        .iter()
        .find(|p| p.name == "Require MFA for the admin portal")
        .unwrap();
    assert_eq!(portal.groups, 0);
    assert!(portal.listed);
}

/// A snapshot without a sign-ins read (the P5 fixture) still replays: the headline is "not
/// decided", nothing fails.
#[test]
fn a_snapshot_without_sign_ins_is_not_decided() {
    let a = analyse(&fixture(), &[], &limits()).unwrap();
    assert_eq!(
        a.rehearsal.readiness.verdict,
        ca_rehearsal::Verdict::NotDecided
    );
    assert_eq!(a.rehearsal.readiness.sign_ins_read, ReadStatus::Unavailable);
    assert_eq!(a.rehearsal.sign_ins, 0);
}

/// A hidden result in the snapshot is refused by name, before any file but the snapshot is
/// written.
#[test]
fn a_hidden_result_is_refused() {
    let mut raw = rehearsal_fixture();
    let read = raw.reads.iter_mut().find(|r| r.key == SIGN_INS).unwrap();
    read.pages[0].body["value"][0]["appliedConditionalAccessPolicies"][0]["result"] =
        json!("unknownFutureValue");
    let err = analyse(&raw, &[], &limits()).unwrap_err().to_string();
    assert!(err.starts_with("rehearsal: sign-in "), "{err}");
    assert!(
        err.contains("Prefer: include-unknown-enum-members"),
        "{err}"
    );
}

// Report paging design v4, C1: the default output stores each account class once; joining
// outcomes.csv with account-classes.csv gives the --expand-outcomes (per-account) rows exactly,
// every column but the trace key (which names a normalised trace in the class form).
#[test]
fn class_outcomes_join_back_to_the_per_account_file() {
    let raw = fixture();
    let mut net = FakeNet::new(Pages::from_snapshot(&raw));
    let live = temp_dir("classes");
    assert_eq!(run_live(&mut net, limits(), &live).code, 0);
    let flat = temp_dir("flat");
    let mut idle = FakeNet::new(Pages::default());
    let (lp, fp) = (live.display().to_string(), flat.display().to_string());
    let run = run_cli(
        &mut idle,
        limits(),
        &[
            "replay",
            lp.as_str(),
            "--out",
            fp.as_str(),
            "--expand-outcomes",
        ],
    );
    assert_eq!(run.code, 0, "{}", run.err);
    assert!(!flat.join("account-classes.csv").exists());
    let lines = |p: PathBuf| -> Vec<Vec<String>> {
        fs::read_to_string(p)
            .unwrap()
            .lines()
            .skip(1)
            .map(|l| l.split(',').map(String::from).collect())
            .collect()
    };
    let members = lines(live.join("account-classes.csv"));
    let class_rows = lines(live.join("outcomes.csv"));
    let mut joined: Vec<Vec<String>> = Vec::new();
    for m in &members {
        for r in class_rows.iter().filter(|r| r[0] == m[4]) {
            // user columns, then the class row's columns without class id and trace
            let mut row = m[..4].to_vec();
            row.extend_from_slice(&r[1..r.len() - 1]);
            joined.push(row);
        }
    }
    let mut want: Vec<Vec<String>> = lines(flat.join("outcomes.csv"))
        .into_iter()
        .map(|mut r| {
            r.pop();
            r
        })
        .collect();
    joined.sort();
    want.sort();
    assert!(!want.is_empty());
    assert_eq!(joined, want);
    // Fewer class rows than per-account rows whenever two accounts share a class.
    assert!(class_rows.len() <= want.len());
}

// Report paging C2, review R1: a re-run never leaves another run's class pages behind. With --force
// the class pages the tool wrote earlier (details/class-*.html) are removed, nothing else is; a
// details that is a symlink or a file is refused.
#[test]
fn details_folder_is_cleaned_of_old_class_pages_only_and_never_followed() {
    let out = temp_dir("details");
    fs::create_dir_all(out.join("details")).unwrap();
    for n in [
        "class-001.html",
        "class-002.html",
        "class-003-a.html",
        "notes.txt",
    ] {
        fs::write(out.join("details").join(n), "x").unwrap();
    }
    crate::output::prepare_details(&out, "details", false).unwrap();
    assert!(
        out.join("details/class-003-a.html").exists(),
        "without --force nothing is removed"
    );
    crate::output::prepare_details(&out, "details", true).unwrap();
    let left: Vec<String> = fs::read_dir(out.join("details"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(left, ["notes.txt"]);
    // A details that is a file, or a symlink to a folder, is refused and left as it is.
    let as_file = temp_dir("details-file");
    fs::create_dir_all(&as_file).unwrap();
    fs::write(as_file.join("details"), "x").unwrap();
    assert!(crate::output::prepare_details(&as_file, "details", true).is_err());
    #[cfg(unix)]
    {
        let as_link = temp_dir("details-link");
        fs::create_dir_all(&as_link).unwrap();
        let target = temp_dir("details-target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("class-009.html"), "keep").unwrap();
        std::os::unix::fs::symlink(&target, as_link.join("details")).unwrap();
        assert!(crate::output::prepare_details(&as_link, "details", true).is_err());
        assert!(target.join("class-009.html").exists());
    }
}

// R1 through the command line: a paged run, then a --force run whose report fits on one page,
// leaves no class page from the first run.
#[test]
fn a_force_rerun_removes_the_previous_runs_class_pages() {
    let raw = fixture();
    let mut net = FakeNet::new(Pages::from_snapshot(&raw));
    let first = temp_dir("pages-first");
    assert_eq!(run_live(&mut net, limits(), &first).code, 0);
    let one_page = fs::read_to_string(first.join("report.html")).unwrap().len();
    let paged = temp_dir("pages-paged");
    let mut idle = FakeNet::new(Pages::default());
    let (fp, pp) = (first.display().to_string(), paged.display().to_string());
    let small = Limits {
        max_page_bytes: one_page - 1,
        ..limits()
    };
    let run = run_cli(
        &mut idle,
        small,
        &["replay", fp.as_str(), "--out", pp.as_str()],
    );
    assert_eq!(run.code, 0, "{}", run.err);
    let pages = |d: &Path| -> usize {
        fs::read_dir(d.join("details"))
            .map(|r| {
                r.filter(|e| {
                    e.as_ref()
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with("class-")
                })
                .count()
            })
            .unwrap_or(0)
    };
    assert!(pages(&paged) > 0, "the first replay was paged");
    assert!(run.out.contains("class pages"), "{}", run.out);
    let run = run_cli(
        &mut idle,
        limits(),
        &["replay", fp.as_str(), "--out", pp.as_str(), "--force"],
    );
    assert_eq!(run.code, 0, "{}", run.err);
    assert_eq!(
        pages(&paged),
        0,
        "no class page from the earlier run is left"
    );
}

// Review N5 and N6: the run prints the page cap it used and where it came from; a refused details/
// stops the run before report.html is written, so no summary links to pages that don't exist.
#[test]
fn the_run_names_its_page_cap_and_writes_no_summary_when_details_is_refused() {
    let raw = fixture();
    let mut net = FakeNet::new(Pages::from_snapshot(&raw));
    let first = temp_dir("cap-first");
    let run = run_live(&mut net, limits(), &first);
    assert_eq!(run.code, 0);
    assert!(
        run.out.contains(&format!(
            "page cap {} bytes (maxPageBytes, data/cli_limits.json)",
            limits().max_page_bytes
        )),
        "{}",
        run.out
    );
    let one_page = fs::read_to_string(first.join("report.html")).unwrap().len();
    let mut idle = FakeNet::new(Pages::default());
    let fp = first.display().to_string();
    let paged = temp_dir("cap-paged");
    let pp = paged.display().to_string();
    let cap = (one_page - 1).to_string();
    let run = run_cli(
        &mut idle,
        limits(),
        &[
            "replay",
            fp.as_str(),
            "--out",
            pp.as_str(),
            "--max-page-bytes",
            cap.as_str(),
        ],
    );
    assert_eq!(run.code, 0, "{}", run.err);
    assert!(
        run.out
            .contains(&format!("page cap {cap} bytes (--max-page-bytes)")),
        "{}",
        run.out
    );
    // details/ is a file: refused, and report.html is never written.
    let blocked = temp_dir("cap-blocked");
    fs::create_dir_all(&blocked).unwrap();
    fs::write(blocked.join("details"), "not a folder").unwrap();
    let bp = blocked.display().to_string();
    let run = run_cli(
        &mut idle,
        limits(),
        &[
            "replay",
            fp.as_str(),
            "--out",
            bp.as_str(),
            "--force",
            "--max-page-bytes",
            cap.as_str(),
        ],
    );
    assert_ne!(run.code, 0);
    assert!(
        !blocked.join("report.html").exists(),
        "no summary pointing at pages that were not written"
    );
}
