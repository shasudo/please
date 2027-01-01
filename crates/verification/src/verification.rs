//! Verification runner: turn check outcomes into an honest status.
//!
//! Mapping, from the product spec:
//!
//! - every check passed → `verified`
//! - no check passed → `failed`
//! - a mix → `partially_verified`
//! - no checks at all → `unknown` (no evidence either way)
//! - budget exhausted first → `verification_timeout`
//!
//! # Example
//!
//! ```
//! use please_verification::check::PathExists;
//! use please_verification::verification::verify;
//! use please_core::VerificationStatus;
//!
//! let dir = std::env::temp_dir();
//! let checks: [&dyn please_verification::check::Check; 1] =
//!     [&PathExists::new(&dir)];
//! let report = verify(&checks);
//! assert_eq!(report.status, VerificationStatus::Verified);
//! ```

use std::time::{Duration, Instant};

use please_core::VerificationStatus;

use crate::check::Check;

/// One check's outcome, with its name attached for the report.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CheckResult {
    pub name: String,
    pub passed: bool,
    pub observed: String,
}

/// The aggregated verdict over a set of checks.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct VerificationReport {
    pub status: VerificationStatus,
    pub results: Vec<CheckResult>,
    /// Wall-clock time spent running checks, in milliseconds.
    pub elapsed_ms: u64,
}

/// Run every check and aggregate. No timeout: prefer
/// [`verify_with_timeout`] when the caller cannot wait.
#[must_use]
pub fn verify(checks: &[&dyn Check]) -> VerificationReport {
    verify_with_timeout(checks, u64::MAX)
}

/// Run checks until they all complete or `timeout_ms` elapses.
///
/// Checks that already ran keep their results; checks that never ran are
/// simply absent, and the status says so honestly.
#[must_use]
pub fn verify_with_timeout(checks: &[&dyn Check], timeout_ms: u64) -> VerificationReport {
    let started = Instant::now();
    let budget = Duration::from_millis(timeout_ms);
    let mut results = Vec::with_capacity(checks.len());
    let mut timed_out = false;

    for check in checks {
        if started.elapsed() >= budget {
            timed_out = true;
            break;
        }
        let outcome = check.run();
        results.push(CheckResult {
            name: check.name().to_string(),
            passed: outcome.passed,
            observed: outcome.observed,
        });
    }
    if !timed_out && started.elapsed() >= budget {
        timed_out = true;
    }

    let status = if timed_out {
        VerificationStatus::VerificationTimeout
    } else if results.is_empty() {
        VerificationStatus::Unknown
    } else if results.iter().all(|r| r.passed) {
        VerificationStatus::Verified
    } else if results.iter().all(|r| !r.passed) {
        VerificationStatus::Failed
    } else {
        VerificationStatus::PartiallyVerified
    };

    VerificationReport {
        status,
        results,
        elapsed_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::{FileContentsEqual, PathExists};

    fn scratch(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("please-runner-{}-{name}", std::process::id()))
    }

    #[test]
    fn all_passing_verifies() {
        let dir = scratch("ok");
        std::fs::create_dir_all(&dir).unwrap();
        let exists = PathExists::new(&dir);
        let checks: [&dyn Check; 1] = [&exists];
        let report = verify(&checks);
        assert_eq!(report.status, VerificationStatus::Verified);
        assert_eq!(report.results.len(), 1);
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn all_failing_fails() {
        let missing = PathExists::new(&scratch("absent").join("nope"));
        let checks: [&dyn Check; 1] = [&missing];
        let report = verify(&checks);
        assert_eq!(report.status, VerificationStatus::Failed);
    }

    #[test]
    fn mixed_results_partially_verify() {
        let dir = scratch("mixed");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.txt");
        std::fs::write(&file, "actual").unwrap();
        let exists = PathExists::new(&dir);
        let contents = FileContentsEqual::new(&file, "expected");
        let checks: [&dyn Check; 2] = [&exists, &contents];
        let report = verify(&checks);
        assert_eq!(report.status, VerificationStatus::PartiallyVerified);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_checks_means_unknown() {
        let report = verify(&[]);
        assert_eq!(report.status, VerificationStatus::Unknown);
    }

    #[test]
    fn exhausted_budget_times_out() {
        #[derive(Debug)]
        struct Slow;
        impl Check for Slow {
            fn name(&self) -> &str {
                "test.slow"
            }
            fn run(&self) -> crate::check::CheckOutcome {
                std::thread::sleep(Duration::from_millis(200));
                crate::check::CheckOutcome {
                    passed: true,
                    observed: "slow".to_string(),
                }
            }
        }
        let slow = Slow;
        let checks: [&dyn Check; 1] = [&slow];
        let report = verify_with_timeout(&checks, 1);
        assert_eq!(report.status, VerificationStatus::VerificationTimeout);
    }

    #[test]
    fn report_serializes_for_audit() {
        let missing = PathExists::new(&scratch("json").join("nope"));
        let checks: [&dyn Check; 1] = [&missing];
        let report = verify(&checks);
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("path.exists"));
    }
}
