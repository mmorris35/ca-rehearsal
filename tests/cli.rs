//! The command-line binary itself, run as a process: replay of the committed synthetic snapshots
//! (no network), the refusal of a folder that is not empty, the usage error for a bad client id,
//! and the help text. The live path is tested inside the binary with recorded pages (src/bin/ca-rehearsal/tests.rs).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ca-rehearsal"))
}

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("ca-rehearsal-cli-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    p
}

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/replay-snapshot")
}

fn text(o: &[u8]) -> String {
    String::from_utf8_lossy(o).into_owned()
}

fn replay(out: &Path, extra: &[&str]) -> Output {
    bin()
        .arg("replay")
        .arg(fixture())
        .arg("--out")
        .arg(out)
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn replay_writes_the_report_and_prints_the_summary() {
    let out = temp_dir("replay");
    let o = replay(&out, &[]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    let stdout = text(&o.stdout);
    assert!(stdout.contains(&out.display().to_string()));
    assert!(stdout.contains("users 3 (3 enabled), policies 2 (2 counted), cases 107"));
    for name in [
        "snapshot.json",
        "matrix.csv",
        "outcomes.csv",
        "traces.json",
        "report.html",
    ] {
        assert!(out.join(name).exists(), "{name}");
    }
    // The eligible-role read was recorded as unavailable; the run says so on stderr.
    assert!(text(&o.stderr).contains(
        "read roleEligibilityScheduleInstances: unavailable (HTTP 403, Authorization_RequestDenied)"
    ));
}

#[test]
fn replay_refuses_a_folder_that_is_not_empty() {
    let out = temp_dir("notempty");
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("keep.txt"), "keep").unwrap();
    let o = replay(&out, &[]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o.stderr).contains("exists and is not empty"));
    assert!(!out.join("report.html").exists());
    let o = replay(&out, &["--force"]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(fs::read_to_string(out.join("keep.txt")).unwrap(), "keep");
}

#[test]
fn coverage_with_a_bad_client_id_is_a_usage_error() {
    let out = temp_dir("badclient");
    let o = bin()
        .args(["coverage", "--out"])
        .arg(&out)
        .args(["--client-id", "not-a-guid"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o.stderr).contains("--client-id must be an application (client) id"));
    assert!(!out.exists(), "nothing is created on a usage error");
}

#[test]
fn help_names_the_permissions_and_the_default_flow() {
    let o = bin().arg("--help").output().unwrap();
    assert!(o.status.success());
    let help = text(&o.stdout);
    for p in [
        "Policy.Read.All",
        "User.Read.All",
        "GroupMember.Read.All",
        "RoleManagement.Read.Directory",
    ] {
        assert!(help.contains(p), "{p}");
    }
    assert!(!help.contains("Directory.Read.All"));
    assert!(help.contains("--device-code"));
    assert!(help.contains("No app registration is needed"));
}

fn rehearsal_fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rehearsal-snapshot")
}

/// Check 7: `replay` on the rehearsal fixture writes report.html, report.json and groups.csv;
/// the CSV and JSON equal the committed goldens; the formula cell and the script name are inert.
#[test]
fn replay_writes_the_rehearsal_files_that_match_the_goldens() {
    let out = temp_dir("rehearsal");
    let o = bin()
        .arg("replay")
        .arg(rehearsal_fixture())
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    let stdout = text(&o.stdout);
    assert!(
        stdout.contains(
            "ready to enforce: no (days of data 8 of minimum 7, unexplained or ambiguous groups 1, \
             fix-first groups 3)"
        ),
        "{stdout}"
    );
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for (name, golden) in [
        ("groups.csv", "rehearsal-groups.csv"),
        ("report.json", "rehearsal-report.json"),
    ] {
        let got = fs::read_to_string(out.join(name)).unwrap();
        let want = fs::read_to_string(fixtures.join(golden)).unwrap();
        assert!(
            got == want,
            "{name} differs from tests/fixtures/{golden}; got:\n{got}"
        );
    }
    let csv = fs::read_to_string(out.join("groups.csv")).unwrap();
    assert!(
        csv.contains("\"'=HYPERLINK(\"\"http://example.invalid/x\"\")\""),
        "{csv}"
    );
    let json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(out.join("report.json")).unwrap()).unwrap();
    assert_eq!(json["schemaVersion"], 3);
    let html = fs::read_to_string(out.join("report.html")).unwrap();
    assert!(html.contains("<h1>Conditional Access rehearsal</h1>"));
    assert!(html.contains("<h1>Conditional Access coverage</h1>"));
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("ready to enforce: no"));
}
