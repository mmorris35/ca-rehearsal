//! The report as pages (report paging design v4, C2; build delta keyed b0cab5b2). A report under
//! the page cap is one report.html, as before. Over it, report.html is a summary (every tab but the
//! rows, the traces and the boards) and each account class gets its own page,
//! `details/class-NNN.html`, holding its rows, the traces they name and its boards. A class page
//! over the cap is cut by case ranges into `class-NNN-a.html`, `-b`, and so on. Every page is
//! self-contained under the same pinned CSP; pages link to each other with plain hrefs only.

use crate::classes::{account_classes, AccountClass, ClassedOutcomes, THIS_ACCOUNT};
use crate::coverage::CoverageReport;
use crate::rehearsal::RehearsalReport;
use crate::report::{html_escape, report_page_mode, PageMode};
use std::collections::{BTreeMap, BTreeSet};

/// The folder the class pages are written in, next to report.html.
pub const DETAILS_DIR: &str = "details";

/// One class page (or one part of a class page cut by case ranges).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassPage {
    /// Relative to report.html: `details/class-NNN.html` or `details/class-NNN-a.html`.
    pub path: String,
    pub class_id: String,
    /// `None` for an uncut page; `Some('a')`, `Some('b')`... for the parts of a cut one.
    pub part: Option<char>,
    pub members: usize,
    pub enabled: bool,
    pub first_member: String,
    /// Outcome rows on the page (every member's, as the page expands them).
    pub rows: usize,
    pub case_ids: Vec<String>,
    pub html: String,
}

/// The report as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportPages {
    pub report_html: String,
    /// Empty when the report fits on one page.
    pub pages: Vec<ClassPage>,
}

/// Why the report could not be paged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageError {
    /// The summary alone is over the cap: a summary section grew. Never cut silently.
    SummaryTooBig {
        bytes: usize,
        max: usize,
    },
    /// One class's rows for a single case are over the cap: they can't be cut further.
    CaseTooBig {
        class_id: String,
        case_id: String,
        bytes: usize,
        max: usize,
    },
    Classes(String),
    /// A class page cut into more than 26 parts (a to z): refused by name rather than run past 'z'.
    TooManyParts {
        class_id: String,
    },
}

impl std::fmt::Display for PageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PageError::SummaryTooBig { bytes, max } => write!(
                f,
                "the summary page alone is {bytes} bytes, over maxPageBytes {max}: a summary \
                 section grew; refused rather than cut"
            ),
            PageError::CaseTooBig {
                class_id,
                case_id,
                bytes,
                max,
            } => write!(
                f,
                "class {class_id}'s page for case {case_id} alone is {bytes} bytes, over \
                 maxPageBytes {max}; refused"
            ),
            PageError::Classes(m) => write!(f, "account classes: {m}"),
            PageError::TooManyParts { class_id } => write!(
                f,
                "class {class_id}'s page would need more than 26 parts (a to z) under maxPageBytes; \
                 refused"
            ),
        }
    }
}

impl std::error::Error for PageError {}

/// The part of `report` for one class's members, limited to `cases` (all when `None`): their
/// users, matrix rows, outcome rows, the traces those rows name, and the cases.
fn class_report(
    report: &CoverageReport,
    class: &AccountClass,
    cases: Option<&BTreeSet<&str>>,
) -> CoverageReport {
    let members: BTreeSet<&str> = class.members.iter().map(String::as_str).collect();
    let keep_case = |c: &str| cases.is_none_or(|k| k.contains(c));
    let mut r = report.clone();
    r.users.retain(|u| members.contains(u.id.as_str()));
    r.matrix.retain(|m| members.contains(m.user_id.as_str()));
    r.outcomes
        .retain(|o| members.contains(o.user_id.as_str()) && keep_case(&o.case_id));
    let named: BTreeSet<&str> = r.outcomes.iter().map(|o| o.trace.as_str()).collect();
    r.traces.retain(|k, _| named.contains(k.as_str()));
    r.cases.retain(|c| keep_case(&c.id));
    r
}

fn class_note(class: &AccountClass, report: &CoverageReport, part: &str) -> String {
    let names: BTreeMap<&str, &str> = report
        .users
        .iter()
        .map(|u| (u.id.as_str(), u.display_name.as_str()))
        .collect();
    let mut s = format!(
        "<section class=\"ov\" id=\"class-note\"><p class=\"lead\">Class {}{}: {} {} account{} \
         with the same outcome in every case. Back to <a href=\"../report.html\">report.html</a>.\
         </p>\n<p>In this page's traces, &quot;{}&quot; stands for each member's own id.</p>\n<ul>",
        html_escape(&class.id),
        html_escape(part),
        class.members.len(),
        if class.enabled { "enabled" } else { "disabled" },
        if class.members.len() == 1 { "" } else { "s" },
        html_escape(THIS_ACCOUNT)
    );
    for m in &class.members {
        s.push_str(&format!(
            "<li>{} ({})</li>",
            html_escape(names.get(m.as_str()).copied().unwrap_or("")),
            html_escape(m)
        ));
    }
    s.push_str("</ul>\n</section>\n");
    s
}

fn page_name(class: &AccountClass, part: Option<char>) -> String {
    match part {
        None => format!("{DETAILS_DIR}/class-{}.html", &class.id[1..]),
        Some(p) => format!("{DETAILS_DIR}/class-{}-{p}.html", &class.id[1..]),
    }
}

/// One page of a class: its part letter, its cases, its HTML and its board index.
type PagePart = (Option<char>, Vec<String>, String, BTreeMap<String, usize>);

/// One class's pages: the whole class if it fits, else the case list cut into consecutive ranges,
/// each as large as fits.
fn class_pages(
    report: &CoverageReport,
    class: &AccountClass,
    max: usize,
) -> Result<Vec<PagePart>, PageError> {
    let all: Vec<String> = report.cases.iter().map(|c| c.id.clone()).collect();
    let build = |cases: &[String], part: Option<char>| {
        let set: BTreeSet<&str> = cases.iter().map(String::as_str).collect();
        let sub = class_report(report, class, Some(&set));
        let label = part.map(|p| format!(", part {p}")).unwrap_or_default();
        let note = class_note(class, report, &label);
        report_page_mode(&sub, None, &PageMode::Class { note: &note })
    };
    let (html, index) = build(&all, None);
    if html.len() <= max {
        return Ok(vec![(None, all, html, index)]);
    }
    // Cut into consecutive case ranges. The first guess sizes a range from the whole page's bytes
    // per case (90% of the cap); a range still over the cap is halved until it fits.
    let per_range = ((all.len() * max * 9) / (html.len() * 10)).max(1);
    let mut out = Vec::new();
    let mut start = 0;
    let mut part = b'a';
    while start < all.len() {
        let mut len = per_range.min(all.len() - start);
        loop {
            let (h, i) = build(&all[start..start + len], Some(part as char));
            if h.len() <= max {
                out.push((Some(part as char), all[start..start + len].to_vec(), h, i));
                break;
            }
            if len == 1 {
                return Err(PageError::CaseTooBig {
                    class_id: class.id.clone(),
                    case_id: all[start].clone(),
                    bytes: h.len(),
                    max,
                });
            }
            len /= 2;
        }
        start += len;
        if start < all.len() && part == b'z' {
            return Err(PageError::TooManyParts {
                class_id: class.id.clone(),
            });
        }
        part += 1;
    }
    Ok(out)
}

fn index_html(pages: &[ClassPage]) -> String {
    let mut s = String::from(
        "<h2>Pages</h2>\n<p class=\"lead\">This report is split into pages, one per class of \
         accounts with the same outcome in every case (cut by case ranges when a class's page is \
         too big). Each page holds that class's rows, traces and boards. The CSV files next to this \
         page hold every row.</p>\n<table id=\"page-index\">\n<thead><tr><th>page</th><th>class</th>\
         <th>accounts</th><th>status</th><th>first account</th><th>cases</th><th>rows</th>\
         <th>bytes</th></tr></thead>\n<tbody>\n",
    );
    for p in pages {
        s.push_str(&format!(
            "<tr><td><a href=\"{}\">{}</a></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
             <td>{}</td><td>{}</td><td>{}</td></tr>\n",
            html_escape(&p.path),
            html_escape(&p.path),
            html_escape(&p.class_id),
            p.members,
            if p.enabled { "enabled" } else { "disabled" },
            html_escape(&p.first_member),
            p.case_ids.len(),
            p.rows,
            p.html.len()
        ));
    }
    s.push_str("</tbody>\n</table>\n");
    s
}

/// The report as one page when it fits under `max` bytes, else a summary plus class pages.
pub fn report_pages(
    report: &CoverageReport,
    rehearsal: Option<&RehearsalReport>,
    max: usize,
) -> Result<ReportPages, PageError> {
    let (full, _) = report_page_mode(report, rehearsal, &PageMode::Full);
    if full.len() <= max {
        return Ok(ReportPages {
            report_html: full,
            pages: Vec::new(),
        });
    }
    let classed: ClassedOutcomes =
        account_classes(report).map_err(|e| PageError::Classes(e.to_string()))?;
    let names: BTreeMap<&str, &str> = report
        .users
        .iter()
        .map(|u| (u.id.as_str(), u.display_name.as_str()))
        .collect();
    let mut pages = Vec::new();
    let mut links: BTreeMap<(String, String), String> = BTreeMap::new();
    for class in &classed.classes {
        for (part, case_ids, html, index) in class_pages(report, class, max)? {
            let path = page_name(class, part);
            let cases: BTreeSet<&str> = case_ids.iter().map(String::as_str).collect();
            // The summary heatmap's cells: (the class's first member, case) to this page's board.
            for r in class
                .rows
                .iter()
                .filter(|r| !r.activated && cases.contains(r.case_id.as_str()))
            {
                let href = match index.get(&format!("{}|{}", r.trace, r.case_id)) {
                    Some(n) => format!("{path}#board-{n}"),
                    None => path.clone(),
                };
                links.insert((class.members[0].clone(), r.case_id.clone()), href);
            }
            let rows = class
                .rows
                .iter()
                .filter(|r| cases.contains(r.case_id.as_str()))
                .count()
                * class.members.len();
            pages.push(ClassPage {
                path,
                class_id: class.id.clone(),
                part,
                members: class.members.len(),
                enabled: class.enabled,
                first_member: names
                    .get(class.members[0].as_str())
                    .copied()
                    .unwrap_or("")
                    .to_string(),
                rows,
                case_ids,
                html,
            });
        }
    }
    let index = index_html(&pages);
    let (summary, _) = report_page_mode(
        report,
        rehearsal,
        &PageMode::Summary {
            index: &index,
            links: &links,
        },
    );
    if summary.len() > max {
        return Err(PageError::SummaryTooBig {
            bytes: summary.len(),
            max,
        });
    }
    Ok(ReportPages {
        report_html: summary,
        pages,
    })
}

/// The bytes of each `<section ... id="...">` in a page, in page order (top-level and nested
/// sections both counted), and the bytes of each JSON data element; for the run summary.
pub fn section_sizes(html: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    for (open, close, tag) in [
        ("<section class=\"ov\"", "</section>", "section"),
        ("<script type=\"application/json\"", "</script>", "data"),
    ] {
        let mut at = 0;
        while let Some(i) = html[at..].find(open) {
            let start = at + i;
            let head_end = html[start..].find('>').map(|e| start + e).unwrap_or(start);
            let id = html[start..head_end]
                .split("id=\"")
                .nth(1)
                .and_then(|r| r.split('"').next())
                .unwrap_or("")
                .to_string();
            let end = html[head_end..]
                .find(close)
                .map(|e| head_end + e + close.len())
                .unwrap_or(html.len());
            if !id.is_empty() {
                out.push((format!("{tag} {id}"), end - start));
            }
            at = head_end;
        }
    }
    out
}
