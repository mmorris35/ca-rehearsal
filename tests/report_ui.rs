//! The HTML report's interactive layer: the pinned Content-Security-Policy, the inert data embeds
//! and the display-only script. Each check is a function here, used by the test that proves the
//! written page passes it and by the mutant test that proves a broken page fails it.

use ca_rehearsal::coverage::CoverageReport;
use ca_rehearsal::report::{csp_hash, rehearsal_json, report_html_with_rehearsal};
use ca_rehearsal::RehearsalReport;
use serde_json::Value;
use std::path::Path;

fn fixture(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

fn reports() -> (CoverageReport, RehearsalReport) {
    (
        serde_json::from_str(&fixture("coverage-report.json")).unwrap(),
        serde_json::from_str(&fixture("rehearsal-report.json")).unwrap(),
    )
}

fn page() -> (String, RehearsalReport) {
    let (c, r) = reports();
    (report_html_with_rehearsal(&c, &r), r)
}

// ---------------------------------------------------------------------------------------------
// The checks.

fn between<'a>(s: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let a = s.find(start)? + start.len();
    let b = a + s[a..].find(end)?;
    Some(&s[a..b])
}

/// The one executable inline script: the `<script>` element with no attributes.
fn inline_script(html: &str) -> &str {
    between(html, "<script>", "</script>").expect("one inline script")
}

fn inline_style(html: &str) -> &str {
    between(html, "<style>", "</style>").expect("one inline style")
}

/// The raw text of a data embed, as written.
fn embed<'a>(html: &'a str, id: &str) -> &'a str {
    let open = format!("<script type=\"application/json\" id=\"{id}\">");
    between(html, &open, "</script>").expect("the data embed")
}

/// Check 1: the policy meta exists, pins the script and style by their recomputed hashes, lets
/// nothing load, and allows no inline or evaluated code.
fn csp_is_pinned(html: &str) -> Result<(), String> {
    let csp = between(
        html,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"",
        "\">",
    )
    .ok_or("no Content-Security-Policy meta")?;
    for part in [
        "default-src 'none'",
        "img-src 'none'",
        "connect-src 'none'",
        "form-action 'none'",
        "base-uri 'none'",
    ] {
        if !csp.contains(part) {
            return Err(format!("policy lacks {part}"));
        }
    }
    for bad in ["unsafe-inline", "unsafe-eval", "unsafe-hashes", "http"] {
        if csp.contains(bad) {
            return Err(format!("policy allows {bad}"));
        }
    }
    let script_src = format!("script-src '{}'", csp_hash(inline_script(html)));
    if !csp.contains(&script_src) {
        return Err("script-src does not pin the written script".into());
    }
    let style_src = format!("style-src '{}'", csp_hash(inline_style(html)));
    if !csp.contains(&style_src) {
        return Err("style-src does not pin the written style".into());
    }
    if html.matches("<script>").count() != 1 || html.matches("<style>").count() != 1 {
        return Err("more than one inline script or style".into());
    }
    Ok(())
}

/// The script writes values with textContent only and evaluates no strings.
fn script_is_safe(script: &str) -> Result<(), String> {
    for bad in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "setTimeout(\"",
        "setInterval(\"",
        "javascript:",
        "srcdoc",
    ] {
        if script.contains(bad) {
            return Err(format!("the script uses {bad}"));
        }
    }
    if !script.contains("textContent") {
        return Err("the script does not use textContent".into());
    }
    Ok(())
}

/// Check 3: the raw embed holds no character that could close its element or break a line.
fn embed_is_inert(raw: &str) -> Result<(), String> {
    for (c, name) in [
        ('<', "<"),
        ('>', ">"),
        ('&', "&"),
        ('\u{2028}', "U+2028"),
        ('\u{2029}', "U+2029"),
    ] {
        if raw.contains(c) {
            return Err(format!("the embed holds a literal {name}"));
        }
    }
    Ok(())
}

/// Check 5: the script knows no outcome, state or verdict by name; those words reach the page
/// only inside the data the library wrote.
fn script_is_display_only(script: &str) -> Result<(), String> {
    let lower = script.to_lowercase();
    for name in [
        "blocked",
        "mfaplusdevice",
        "mfa plus device",
        "mfaonly",
        "mfa only",
        "deviceonly",
        "device only",
        "nothingrequired",
        "nothing required",
        "notevaluated",
        "not evaluated",
        "cannotbemet",
        "cannot be met",
        "inscope",
        "in scope",
        "excluded",
        "readytoenforce",
        "ready to enforce",
        "fixfirst",
        "fix first",
        "fix-first",
        "intended",
        "unexplained",
        "ambiguous",
        "wouldblock",
        "would block",
        "wouldchallenge",
        "would challenge",
        "verdict",
        "mfa",
    ] {
        if lower.contains(name) {
            return Err(format!("the script names {name:?}"));
        }
    }
    Ok(())
}

/// Every element tag with its attribute text, by a scan of the raw page.
fn tags(html: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(i) = rest.find('<') {
        rest = &rest[i + 1..];
        let Some(first) = rest.chars().next() else {
            break;
        };
        if !first.is_ascii_alphabetic() {
            continue;
        }
        let end = rest.find('>').unwrap_or(rest.len());
        let inside = &rest[..end];
        let (name, attrs) = inside
            .split_once(char::is_whitespace)
            .unwrap_or((inside, ""));
        out.push((name.to_lowercase(), attrs.to_string()));
        rest = &rest[end..];
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Check 1.

#[test]
fn csp_pins_the_inline_script_and_style_and_nothing_loads() {
    let (html, _) = page();
    csp_is_pinned(&html).unwrap();
    script_is_safe(inline_script(&html)).unwrap();
    let style = inline_style(&html);
    assert!(!style.contains("url(") && !style.contains("@import"));
    for (name, attrs) in tags(&html) {
        assert!(
            !["link", "img", "iframe", "object", "embed", "video", "audio", "source", "a"]
                .contains(&name.as_str()),
            "<{name}> loads or links"
        );
        assert!(
            !attrs.contains("src=")
                && !attrs.contains("href=")
                && !attrs.contains("http://")
                && !attrs.contains("https://")
                && !attrs.contains("//"),
            "<{name} {attrs}>"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Check 2.

#[test]
fn payloads_in_names_stay_inert_data() {
    let user_payload = "</script><img src=x onerror=alert(1)>";
    let policy_payload = "=HYPERLINK(\"http://example.invalid/x\")";
    let (mut c, mut r) = reports();
    c.users[0].display_name = user_payload.into();
    c.policies[0].name = policy_payload.into();
    r.groups[0].key.user_name = user_payload.into();
    r.groups[0].key.policy_name = policy_payload.into();
    let html = report_html_with_rehearsal(&c, &r);
    let t = tags(&html);
    let executable: Vec<_> = t
        .iter()
        .filter(|(n, a)| n == "script" && !a.contains("type="))
        .collect();
    assert_eq!(executable.len(), 1, "exactly one executable script");
    assert_eq!(
        t.iter()
            .filter(|(n, a)| n == "script" && a.contains("type=\"application/json\""))
            .count(),
        2,
        "two data embeds"
    );
    assert!(t.iter().all(|(n, _)| n != "img"), "no img element");
    assert!(!html.contains(user_payload));
    assert!(html.contains("&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;"));
    assert!(html.contains("\\u003c/script\\u003e\\u003cimg src=x onerror=alert(1)\\u003e"));
    // The formula stays text: it is shown as written and never in a cell that a spreadsheet
    // reads (the CSV files carry the guard).
    assert!(html.contains("=HYPERLINK(&quot;http://example.invalid/x&quot;)"));
    csp_is_pinned(&html).unwrap();
    embed_is_inert(embed(&html, "report-data")).unwrap();
    embed_is_inert(embed(&html, "coverage-data")).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Check 3.

#[test]
fn embedded_report_equals_report_json_and_is_inert() {
    let (html, r) = page();
    let raw = embed(&html, "report-data");
    embed_is_inert(raw).unwrap();
    let embedded: Value = serde_json::from_str(raw).unwrap();
    let written: Value = serde_json::from_str(&rehearsal_json(&r)).unwrap();
    assert_eq!(embedded, written);
    assert_eq!(embedded["schemaVersion"], ca_rehearsal::SCHEMA_VERSION);
    // The coverage view parses too and carries text cells only.
    let cov = embed(&html, "coverage-data");
    embed_is_inert(cov).unwrap();
    let view: Value = serde_json::from_str(cov).unwrap();
    for row in view["outcomes"].as_array().unwrap() {
        for (k, v) in row.as_object().unwrap() {
            assert!(
                v.is_string() || (k == "applies" && v.is_array()),
                "{k}: {v}"
            );
        }
    }
    assert!(!view["matrix"].as_array().unwrap().is_empty());
}

#[test]
fn line_separators_in_names_are_escaped_in_the_embed() {
    let (c, mut r) = reports();
    r.groups[0].key.user_name = "a\u{2028}b\u{2029}c".into();
    let html = report_html_with_rehearsal(&c, &r);
    let raw = embed(&html, "report-data");
    embed_is_inert(raw).unwrap();
    assert!(raw.contains("a\\u2028b\\u2029c"));
    let back: Value = serde_json::from_str(raw).unwrap();
    assert_eq!(back["groups"][0]["key"]["userName"], "a\u{2028}b\u{2029}c");
}

// ---------------------------------------------------------------------------------------------
// Check 5.

#[test]
fn the_script_derives_no_outcome() {
    let (html, _) = page();
    let script = inline_script(&html);
    script_is_display_only(script).unwrap();
    // A line that recomputes a verdict is caught.
    let mutant = format!(
        "{script}\nif (r.outcome === \"nothing required\") {{ r.verdict = \"ready to enforce\"; }}"
    );
    assert!(script_is_display_only(&mutant).is_err());
    let mutant = format!("{script}\nvar ok = o === \"nothingRequired\";");
    assert!(script_is_display_only(&mutant).is_err());
    let mutant = format!("{script}\nif (g.wouldBlock > 0) {{ word = \"fix-first\"; }}");
    assert!(script_is_display_only(&mutant).is_err());
}

// ---------------------------------------------------------------------------------------------
// Check 6: five mutants, each killed by a named check.

#[test]
fn mutant_inner_html_is_caught_by_script_is_safe() {
    let (html, _) = page();
    script_is_safe(inline_script(&html)).unwrap();
    let mutant = html.replace("textContent", "innerHTML");
    assert!(script_is_safe(inline_script(&mutant)).is_err());
    // The edit also changes the script, so the pin fails too.
    assert!(csp_is_pinned(&mutant).is_err());
}

#[test]
fn mutant_missing_csp_meta_is_caught_by_csp_is_pinned() {
    let (html, _) = page();
    csp_is_pinned(&html).unwrap();
    let start = html
        .find("<meta http-equiv=\"Content-Security-Policy\"")
        .unwrap();
    let end = start + html[start..].find('\n').unwrap() + 1;
    let mutant = format!("{}{}", &html[..start], &html[end..]);
    assert_eq!(
        csp_is_pinned(&mutant),
        Err("no Content-Security-Policy meta".into())
    );
}

#[test]
fn mutant_unescaped_embed_is_caught_by_embed_is_inert() {
    let (html, _) = page();
    let raw = embed(&html, "report-data");
    embed_is_inert(raw).unwrap();
    assert!(raw.contains("\\u003c"), "the fixture carries a < to escape");
    let mutant = raw.replace("\\u003c", "<").replace("\\u003e", ">");
    assert!(embed_is_inert(&mutant).is_err());
}

#[test]
fn mutant_unsafe_inline_is_caught_by_csp_is_pinned() {
    let (html, _) = page();
    let mutant = html.replace("script-src 'sha256-", "script-src 'unsafe-inline' 'sha256-");
    assert_ne!(mutant, html);
    assert_eq!(
        csp_is_pinned(&mutant),
        Err("policy allows unsafe-inline".into())
    );
    let mutant = html.replace("style-src 'sha256-", "style-src 'unsafe-inline' 'sha256-");
    assert!(csp_is_pinned(&mutant).is_err());
}

#[test]
fn mutant_script_edit_without_hash_update_is_caught_by_csp_is_pinned() {
    let (html, _) = page();
    let script = inline_script(&html);
    let mutant = html.replace(script, &format!("{script};var mutant = 1;"));
    assert_ne!(mutant, html);
    assert_eq!(
        csp_is_pinned(&mutant),
        Err("script-src does not pin the written script".into())
    );
    let style = inline_style(&html);
    let mutant = html.replace(style, &format!("{style}body{{color:red}}"));
    assert_eq!(
        csp_is_pinned(&mutant),
        Err("style-src does not pin the written style".into())
    );
}

// ---------------------------------------------------------------------------------------------
// The overview layer's mutants (its view-model tests are in tests/overview.rs).

#[test]
fn mutant_overview_caption_through_inner_html_is_caught_by_script_is_safe() {
    let (html, _) = page();
    let script = inline_script(&html);
    assert!(script.contains("byId(\"p-caption\").textContent"));
    let mutant = script.replace(
        "byId(\"p-caption\").textContent",
        "byId(\"p-caption\").innerHTML",
    );
    assert_ne!(mutant, script);
    assert_eq!(
        script_is_safe(&mutant),
        Err("the script uses innerHTML".into())
    );
    // The page hash no longer matches either.
    let page_mutant = html.replace(script, &mutant);
    assert!(csp_is_pinned(&page_mutant).is_err());
}

#[test]
fn mutant_overview_script_recomputing_an_ending_is_caught_by_script_is_display_only() {
    let (html, _) = page();
    let script = inline_script(&html);
    script_is_display_only(script).unwrap();
    let mutant = script.replace(
        "boards.forEach(function (b) { b.hidden = b.id !== id; });",
        "boards.forEach(function (b) { b.hidden = b.id !== id; });\n      \
         if (picked && picked.outcome === \"nothing required\") { id = \"board-0\"; }",
    );
    assert_ne!(mutant, script);
    assert!(script_is_display_only(&mutant).is_err());
}
