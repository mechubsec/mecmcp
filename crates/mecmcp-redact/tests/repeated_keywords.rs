//! Repeating a value-type keyword must not cost stack or quadratic time.
//!
//! `authentication-key` is both a denylisted key and a keyword the value search
//! steps over. One stack frame per keyword overflowed a server thread, which
//! aborts the process, on input far below the request size limit.

use std::time::{Duration, Instant};

/// About 1 MB. A release build of the old code overflowed at 40 000.
const REPEATS: usize = 60_000;

/// Run `redact` on a thread with the stack of a tokio worker.
fn on_worker_stack(input: String, redact: fn(&str) -> String) -> String {
    let started = Instant::now();
    let output = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || redact(&input))
        .expect("spawn")
        .join()
        .expect("redact");
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(20), "took {elapsed:?}");
    output
}

#[test]
fn a_long_run_of_keywords_is_redacted_without_overflowing() {
    for redact in [
        mecmcp_redact::redact_text,
        mecmcp_redact::junos::redact_text,
        |input| mecmcp_redact::junos::redact_log_artefact(input).expect("redacted"),
    ] as [fn(&str) -> String; 3]
    {
        let run = "authentication-key ".repeat(REPEATS);
        let output = on_worker_stack(format!("{run}fake-secret-value"), redact);
        assert!(!output.contains("fake-secret-value"));
        on_worker_stack(run, redact);
    }
}

#[test]
fn a_long_run_of_snmpv3_keywords_is_redacted_without_overflowing() {
    let run = format!("snmp-server user u {}", "auth md5 ".repeat(REPEATS));
    let output = on_worker_stack(
        format!("{run}fake-secret-value"),
        mecmcp_redact::redact_text,
    );
    assert!(!output.contains("fake-secret-value"));
    on_worker_stack(run, mecmcp_redact::redact_text);
}

/// Each key on a line of prose used to rescan the rest of the line.
#[test]
fn a_long_run_of_keys_in_junos_prose_stays_fast() {
    for run in [
        format!("x {}is", "password ".repeat(REPEATS)),
        format!("x {}", "password ".repeat(REPEATS)),
        format!("x {}fake-secret-value", "password is ".repeat(REPEATS)),
    ] {
        let output = on_worker_stack(run, mecmcp_redact::junos::redact_text);
        assert!(!output.contains("fake-secret-value"));
    }
}
