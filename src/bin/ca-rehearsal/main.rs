//! `ca-rehearsal`: the read-only command-line tool for the coverage report.
//!
//! It signs in as the operator with read-only delegated permissions, reads the tenant from
//! Microsoft Graph (only from the chosen cloud's Graph host), and writes the report files to a
//! local folder. It sends nothing anywhere else. All network, file and clock access lives here;
//! the library stays free of I/O.

mod app;
mod args;
mod auth;
mod build;
mod clouds;
mod encode;
mod graph;
mod http;
mod limits;
mod output;
#[cfg(test)]
mod tests;

use std::io::Write;

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut transport = http::UreqTransport::create();
    let mut clock = http::SystemClock;
    let code = {
        let stdout = std::io::stdout();
        let stderr = std::io::stderr();
        let mut out = stdout.lock();
        let mut err = stderr.lock();
        let mut deps = app::Deps {
            transport: &mut transport,
            clock: &mut clock,
            out: &mut out,
            err: &mut err,
            limits: limits::Limits::from_data(),
        };
        let code = app::run(&argv, &mut deps);
        let _ = out.flush();
        code
    };
    std::process::exit(code);
}
