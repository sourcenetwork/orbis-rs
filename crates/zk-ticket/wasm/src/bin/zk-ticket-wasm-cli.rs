//! A thin native entry point into this crate's own `#[wasm_bindgen]`
//! functions — not a browser build, a plain binary (Cargo's regular
//! `src/bin/` autodiscovery; no `wasm_bindgen`/JS involved at all here).
//!
//! Exists only so a caller *outside* this crate can run its real,
//! production `configure`/`issue_*_ticket_request`/`finish_*_ticket`/
//! `build_redemption` functions without a Rust `path` dependency on it —
//! Cargo refuses that (`error: multiple workspace roots found in the same
//! workspace`) for a crate that declares its own `[workspace]` table the
//! way this one does (see this crate's own `Cargo.toml` doc comment),
//! confirmed empirically while building `bin/orbis-node`'s e2e tests
//! against it. Invoking this binary via `cargo run --manifest-path
//! crates/zk-ticket/wasm/Cargo.toml --bin zk-ticket-wasm-cli -- <args>`
//! sidesteps that: Cargo treats this crate as its own workspace root,
//! same as if it were run directly from this crate's own directory,
//! because there is no path dependency crossing the boundary at all.
//!
//! Usage: `zk-ticket-wasm-cli <op> [arg]...`, one of this crate's own
//! function names as `<op>`, its string arguments following in order.
//! Prints the function's `Ok` result to stdout and exits 0, or prints its
//! error to stderr and exits 1 -- **on a genuine rejection only** (a
//! structurally well-formed call the library itself declines, e.g. a bad
//! `Signature`/grant). A *malformed* call (invalid JSON, wrong argument
//! count) aborts the whole process instead of returning cleanly: found
//! while building this binary -- `wasm_bindgen::JsValue::from_str` (what
//! every error path in this crate's own `err()` helper constructs) calls
//! into wasm-bindgen's JS-description machinery, which is simply not
//! implemented outside `wasm32-unknown-unknown` and panics across an
//! `extern "C"` boundary marked non-unwinding, so `catch_unwind` cannot
//! recover it either -- confirmed by hitting exactly this, a hard
//! `SIGABRT`, while smoke-testing this binary directly. Not fixable here:
//! it's inherent to running `#[wasm_bindgen]` code without a real JS
//! engine behind it, not a bug in this crate's own logic. Only safe to
//! call with input already known to be well-formed by construction (every
//! caller in this repo: `bin/orbis-node`'s e2e tests).

use std::process::ExitCode;

fn run(op: &str, args: &[String]) -> Result<String, String> {
    let as_str = |i: usize| -> Result<&str, String> {
        args.get(i)
            .map(String::as_str)
            .ok_or_else(|| format!("{op} needs an argument at position {i}"))
    };
    let to_js_err =
        |e: wasm_bindgen::JsValue| -> String { e.as_string().unwrap_or_else(|| format!("{e:?}")) };
    match op {
        "configure" => orbis_zk_ticket_wasm::configure(as_str(0)?).map_err(to_js_err),
        "issue_sign_ticket_request" => {
            orbis_zk_ticket_wasm::issue_sign_ticket_request(as_str(0)?).map_err(to_js_err)
        }
        "finish_sign_ticket" => {
            orbis_zk_ticket_wasm::finish_sign_ticket(as_str(0)?, as_str(1)?).map_err(to_js_err)
        }
        "issue_pre_ticket_request" => {
            orbis_zk_ticket_wasm::issue_pre_ticket_request(as_str(0)?).map_err(to_js_err)
        }
        "finish_pre_ticket" => {
            orbis_zk_ticket_wasm::finish_pre_ticket(as_str(0)?, as_str(1)?).map_err(to_js_err)
        }
        "build_redemption" => {
            orbis_zk_ticket_wasm::build_redemption(as_str(0)?, as_str(1)?, as_str(2)?)
                .map_err(to_js_err)
        }
        other => Err(format!("unknown op: {other}")),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some((op, args)) = argv.split_first() else {
        eprintln!("usage: zk-ticket-wasm-cli <op> [arg]...");
        return ExitCode::FAILURE;
    };
    match run(op, args) {
        Ok(result) => {
            println!("{result}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
