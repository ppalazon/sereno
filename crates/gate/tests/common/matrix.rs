//! The results matrix of the published security tests document: the rows the differential suites
//! recorded, written between marker comments, and the check that the checked-in matrix is the
//! one a run produces.
//!
//! The matrix is a Markdown table, one line per row. The document also has a host block next to
//! it: the `GnuPG` version, the kernel and whether user namespaces were available when the rows
//! were produced. The host block is rewritten with the matrix and is never compared, because it
//! differs from host to host.
//!
//! # Comparing
//!
//! A run that ran every row (a full run) must produce the checked-in matrix exactly. A row that
//! did not run says nothing about the code, so on any other run the comparison covers the rows
//! that ran: each must be in the document, and equal to it unless the document marks that row
//! `not run`. Only a full run detects a document row the code no longer produces.
//!
//! The reference answers come from the `GnuPG` agent of the host, and another version can answer
//! differently. When the host's `GnuPG` is not the one named in the document's host block, the
//! reference answer and the verdict, which is derived from it, are not compared. The rows, their
//! order and the Gate's answers still are.

use std::fmt::Write as _;
use std::fs;

use super::differential::{Row, Verdict};

pub const MATRIX_BEGIN: &str = "<!-- matrix:begin -->";
pub const MATRIX_END: &str = "<!-- matrix:end -->";
pub const HOST_BEGIN: &str = "<!-- host:begin -->";
pub const HOST_END: &str = "<!-- host:end -->";

const HEADER: &str = "| Socket | Command or type | Reference answer | Gate answer | Verdict |";

/// The host that produced the rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    /// The first line of `gpg-agent --version`, or why there is none.
    pub gnupg: String,
    /// The kernel release.
    pub kernel: String,
    /// Whether an unprivileged process could create user and mount namespaces.
    pub user_namespaces: bool,
}

impl Host {
    pub fn detect() -> Self {
        let gnupg = std::process::Command::new("gpg-agent")
            .arg("--version")
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| {
                String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .next()
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "gpg-agent is not installed".to_owned());
        let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
            .map_or_else(|_| "unknown".to_owned(), |text| text.trim().to_owned());
        Self {
            gnupg,
            kernel,
            user_namespaces: super::user_namespaces_available(),
        }
    }
}

/// A row that did not run.
fn is_not_run(row: &Row) -> bool {
    matches!(row.verdict, Verdict::NotRun(_))
}

/// Joins the rows of every suite into the matrix: grouped by Socket in the order of
/// [`SocketKind`], in the order recorded within a Socket. A row recorded twice the same is one
/// row; two different rows for one case are an error, because the matrix could show only one of
/// them.
pub fn merge(rows: &[Row]) -> Result<Vec<Row>, String> {
    let mut out: Vec<Row> = Vec::new();
    for row in rows {
        match out
            .iter()
            .find(|seen| seen.socket == row.socket && seen.case == row.case)
        {
            None => out.push(row.clone()),
            Some(seen) if seen == row => {}
            Some(seen) => {
                return Err(format!(
                    "two different rows for {} `{}`: {seen:?} and {row:?}",
                    row.socket.as_str(),
                    row.case
                ));
            }
        }
    }
    out.sort_by_key(|row| row.socket);
    Ok(out)
}

fn cell(text: &str) -> String {
    text.replace('|', "\\|")
}

/// An answer as a cell: code, except the words that are not an answer.
fn answer_cell(text: &str) -> String {
    if matches!(text, "-" | "not run") {
        text.to_owned()
    } else {
        format!("`{}`", cell(text))
    }
}

/// The five cells of a row.
fn cells(row: &Row) -> [String; 5] {
    [
        row.socket.as_str().to_owned(),
        format!("`{}`", cell(&row.case)),
        answer_cell(&row.reference),
        answer_cell(&row.gate),
        cell(&row.verdict.to_string()),
    ]
}

/// The matrix: a header and one line per row.
pub fn render_table(rows: &[Row]) -> String {
    let mut out = format!("{HEADER}\n|---|---|---|---|---|\n");
    for row in rows {
        let _ = writeln!(out, "| {} |", cells(row).join(" | "));
    }
    out
}

/// What the host block says: where the rows come from and whether any did not run.
pub fn render_host(host: &Host, rows: &[Row]) -> String {
    let not_run = rows.iter().filter(|row| is_not_run(row)).count();
    let ran = rows.len() - not_run;
    let mut out = String::new();
    let _ = writeln!(out, "- GnuPG: {}", host.gnupg);
    let _ = writeln!(out, "- Kernel: Linux {}", host.kernel);
    let _ = writeln!(
        out,
        "- User namespaces: {}",
        if host.user_namespaces {
            "available"
        } else {
            "not available"
        }
    );
    let _ = writeln!(out, "- Rows: {ran} ran, {not_run} did not run");
    if not_run == 0 {
        out.push_str("\nThis was a full run: every row ran.\n");
    } else {
        out.push_str(
            "\nThis was not a full run. A row marked `not run` was not checked on this host, \
             so nothing is claimed for it.\n",
        );
    }
    out
}

/// The text between two marker lines, without the markers.
fn between<'a>(doc: &'a str, begin: &str, end: &str) -> Result<&'a str, String> {
    for marker in [begin, end] {
        if doc.matches(marker).count() != 1 {
            return Err(format!(
                "the document must have exactly one {marker} marker"
            ));
        }
    }
    let start = doc
        .find(begin)
        .ok_or_else(|| format!("the document has no {begin} marker"))?
        + begin.len();
    let stop = doc[start..]
        .find(end)
        .ok_or_else(|| format!("the document has no {end} marker after {begin}"))?
        + start;
    Ok(&doc[start..stop])
}

/// The document with the text between the markers replaced.
fn replace_between(doc: &str, begin: &str, end: &str, body: &str) -> Result<String, String> {
    let old = between(doc, begin, end)?;
    let from = doc.find(begin).unwrap_or_default() + begin.len();
    let mut out = String::with_capacity(doc.len() + body.len());
    out.push_str(&doc[..from]);
    out.push('\n');
    out.push_str(body.trim_end_matches('\n'));
    out.push('\n');
    out.push_str(&doc[from + old.len()..]);
    Ok(out)
}

/// The document with the host block and the matrix rewritten from `rows`.
pub fn update(doc: &str, host: &Host, rows: &[Row]) -> Result<String, String> {
    let doc = replace_between(doc, HOST_BEGIN, HOST_END, &render_host(host, rows))?;
    replace_between(&doc, MATRIX_BEGIN, MATRIX_END, &render_table(rows))
}

/// Splits a table line into its cells. A `|` escaped with a backslash is part of a cell.
fn split_cells(line: &str) -> Vec<String> {
    let line = line.trim().trim_start_matches('|').trim_end_matches('|');
    let mut out = vec![String::new()];
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'|') => {
                chars.next();
                if let Some(last) = out.last_mut() {
                    last.push_str("\\|");
                }
            }
            '|' => out.push(String::new()),
            _ => {
                if let Some(last) = out.last_mut() {
                    last.push(c);
                }
            }
        }
    }
    out.into_iter().map(|c| c.trim().to_owned()).collect()
}

/// The rows of the checked-in matrix, as cells.
fn checked_in(doc: &str) -> Result<Vec<Vec<String>>, String> {
    let table = between(doc, MATRIX_BEGIN, MATRIX_END)?;
    let mut lines = table.lines().map(str::trim).filter(|line| !line.is_empty());
    if lines.next() != Some(HEADER) {
        return Err(format!(
            "the matrix does not start with the header {HEADER}"
        ));
    }
    lines.next();
    Ok(lines.map(split_cells).collect())
}

fn show(cells: &[String]) -> String {
    cells.join(" | ")
}

/// The `GnuPG` line of the document's host block, without its label.
fn documented_gnupg(doc: &str) -> Result<Option<&str>, String> {
    let block = between(doc, HOST_BEGIN, HOST_END)?;
    Ok(block
        .lines()
        .find_map(|line| line.trim().strip_prefix("- GnuPG: ")))
}

/// Whether the checked-in matrix is the one `rows` make on `host`, under the rules of the module
/// documentation. The error lists what differs.
pub fn check(doc: &str, host: &Host, rows: &[Row]) -> Result<(), String> {
    let existing = checked_in(doc)?;
    let same_agent = documented_gnupg(doc)? == Some(host.gnupg.as_str());
    let compared: &[usize] = if same_agent {
        &[0, 1, 2, 3, 4]
    } else {
        &[0, 1, 3]
    };
    let full = !rows.iter().any(is_not_run);
    let mut problems = Vec::new();
    let find = |row: &Row| {
        let [socket, case, ..] = cells(row);
        existing
            .iter()
            .position(|old| old.first() == Some(&socket) && old.get(1) == Some(&case))
    };
    for row in rows {
        let new = cells(row);
        match find(row) {
            None if is_not_run(row) && !full => {}
            None => problems.push(format!("missing from the document: {}", show(&new))),
            Some(at) => {
                let old = &existing[at];
                let old_not_run = old.get(4).is_some_and(|v| v.starts_with("not run"));
                let differs = old.len() != new.len()
                    || compared.iter().any(|&column| old[column] != new[column]);
                if differs && (full || !(is_not_run(row) || old_not_run)) {
                    problems.push(format!(
                        "differs: document {} | generated {}",
                        show(old),
                        show(&new)
                    ));
                }
            }
        }
    }
    if full {
        let known: Vec<_> = rows.iter().map(cells).collect();
        for old in &existing {
            if !known
                .iter()
                .any(|new| old.first() == Some(&new[0]) && old.get(1) == Some(&new[1]))
            {
                problems.push(format!("no longer produced: {}", show(old)));
            }
        }
        let order: Vec<_> = known.iter().map(|c| (&c[0], &c[1])).collect();
        let listed: Vec<_> = existing
            .iter()
            .filter_map(|old| Some((old.first()?, old.get(1)?)))
            .collect();
        if problems.is_empty() && order != listed {
            problems.push("the rows are in another order".to_owned());
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        problems.truncate(10);
        Err(problems.join("\n"))
    }
}
