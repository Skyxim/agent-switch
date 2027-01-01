#![cfg(unix)]

use agent_switch::vault::{Account, Registry, Store};
use chrono::Utc;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use tempfile::TempDir;

struct Fixture {
    root: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        for (agent, key, email) in [
            ("codex", "codex:test", "codex@example.com"),
            ("agy", "google:agy@example.com", "agy@example.com"),
        ] {
            let store = Store::new(root.path().join("vault").join(agent));
            let account = Account {
                key: key.into(),
                alias: Some(format!("{agent}-test")),
                email: email.into(),
                plan: Some("Test plan".into()),
                mode: None,
                added_at: Utc::now(),
                updated_at: None,
            };
            let mut accounts = vec![account];
            if agent == "agy" {
                accounts.push(Account {
                    key: "google:other@example.com".into(),
                    alias: Some("other".into()),
                    email: "other@example.com".into(),
                    plan: None,
                    mode: None,
                    added_at: Utc::now(),
                    updated_at: None,
                });
            }
            let registry = Registry {
                active: accounts.last().map(|account| account.key.clone()),
                accounts,
                ..Registry::default()
            };
            store.save_registry(&registry).unwrap();
        }
        let agy = root.path().join("agy");
        let report = root.path().join("report");
        fs::write(
            &report,
            concat!(
                "Gemini Models\tWeekly Limit Remaining\t92%\t2027-01-07T06:43:35Z\n",
                "Gemini Models\tFive Hour Limit Remaining\t100%\t2027-01-01T12:14:33Z\n",
            ),
        )
        .unwrap();
        fs::write(
            &agy,
            "#!/bin/sh\n[ \"$1\" = '-p' ] && [ \"$2\" = '/usage' ] && [ \"$#\" = 2 ] || exit 2\nprintf called >> \"$CALL_LOG\"\n[ ! -f \"$FAIL_FILE\" ] || exit 3\n/bin/cat \"$REPORT_FILE\"\n",
        )
        .unwrap();
        fs::set_permissions(agy, fs::Permissions::from_mode(0o700)).unwrap();
        Self { root }
    }

    fn run(&self, args: &[&str]) -> String {
        self.run_with_login(args, r#"{"id_token_email":"agy@example.com"}"#)
    }

    fn run_with_login(&self, args: &[&str], login: &str) -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_ags"))
            .args(args)
            .env_clear()
            .env("PATH", self.root.path())
            .env("HOME", self.root.path())
            .env("AGS_HOME", self.root.path().join("vault"))
            .env("CODEX_HOME", self.root.path().join("codex"))
            .env("ANTIGRAVITY_HOME", self.root.path().join("antigravity"))
            .env("AGY_KEYRING_DATA", login)
            .env("CALL_LOG", self.root.path().join("calls"))
            .env("FAIL_FILE", self.root.path().join("fail"))
            .env("REPORT_FILE", self.root.path().join("report"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn calls(&self) -> usize {
        fs::read_to_string(self.root.path().join("calls"))
            .unwrap_or_default()
            .matches("called")
            .count()
    }
}

#[test]
fn default_and_explicit_lists_include_live_agy_usage() {
    let f = Fixture::new();
    for (index, args) in [
        &[][..],
        &["list"],
        &["ls"],
        &["agy"],
        &["agy", "list"],
        &["agy", "ls"],
        &["list", "agy"],
        &["ls", "agy"],
    ]
    .iter()
    .enumerate()
    {
        let out = f.run(args);
        assert!(!out.contains("agy@example.com"), "{args:?}: {out}");
        assert!(out.contains("[hidden]"), "{args:?}: {out}");
        assert!(
            out.contains("#1 agy-test [hidden] Test plan"),
            "{args:?}: {out}"
        );
        assert!(
            out.contains("#2 other [hidden] [*active]"),
            "{args:?}: {out}"
        );
        let first = out.find("#1 agy-test").unwrap();
        let current = out.find("(current login)").unwrap();
        let second = out.find("#2 other").unwrap();
        let placeholder = out.find("Not queried").unwrap();
        assert!(
            first < current && current < second && second < placeholder,
            "{args:?}: {out}"
        );
        assert!(out.contains("Gemini Models"), "{args:?}: {out}");
        assert!(out.contains("5h"), "{args:?}: {out}");
        assert!(out.contains("Weekly"), "{args:?}: {out}");
        assert!(out.contains("100.0% left"), "{args:?}: {out}");
        assert!(out.contains("92.0% left"), "{args:?}: {out}");
        assert!(
            out.contains("[█████████████████████████]"),
            "{args:?}: {out}"
        );
        assert!(!out.contains("2027-01-01T12:14:33Z"), "{args:?}: {out}");
        assert!(!out.contains("2027-01-07T06:43:35Z"), "{args:?}: {out}");
        let five_hour_line = out
            .lines()
            .find(|line| line.contains("5h") && line.contains("% left"))
            .unwrap_or_else(|| panic!("missing 5h quota line: {out}"));
        let weekly_line = out
            .lines()
            .find(|line| line.contains("Weekly") && line.contains("% left"))
            .unwrap_or_else(|| panic!("missing Weekly quota line: {out}"));
        assert_eq!(
            five_hour_line.find("% left").unwrap(),
            weekly_line.find("% left").unwrap(),
            "{args:?}: {out}"
        );
        assert!(out.contains("(current login)"), "{args:?}: {out}");
        assert!(out.contains("Not queried"), "{args:?}: {out}");
        assert_eq!(f.calls(), index + 1, "{args:?}");
    }
}

#[test]
fn unknown_login_does_not_assign_zero_quota_to_the_active_account() {
    let f = Fixture::new();
    let out = f.run_with_login(&["agy"], "{}");
    assert_eq!(out.matches("Not queried").count(), 2);
    assert!(out.contains("not matched to a saved account"), "{out}");
    assert_eq!(out.matches("5h").count(), 1);
    assert_eq!(out.matches("Weekly").count(), 1);
}

#[test]
fn agy_failure_keeps_the_account_list() {
    let f = Fixture::new();
    fs::write(f.root.path().join("fail"), b"").unwrap();
    let out = f.run(&["agy"]);
    assert!(!out.contains("agy@example.com"), "{out}");
    assert!(!out.contains("other@example.com"), "{out}");
    assert!(out.contains("#1 agy-test [hidden] Test plan"), "{out}");
    assert!(out.contains("#2 other [hidden] [*active]"), "{out}");
    assert_eq!(out.matches("Not queried").count(), 2);
    assert!(out.contains("Failed to query Antigravity usage"), "{out}");
    assert_eq!(f.calls(), 1);
}

#[test]
fn agy_unknown_output_falls_back_to_original_text() {
    let f = Fixture::new();
    fs::write(f.root.path().join("report"), "Gemini 5h 80%\n").unwrap();
    let out = f.run(&["agy"]);
    assert!(out.contains("Gemini 5h 80%"), "{out}");
    assert!(out.contains("#1 agy-test [hidden] Test plan"), "{out}");
    assert!(out.contains("(current login)"), "{out}");
    assert!(out.contains("Not queried"), "{out}");
    assert!(!out.contains("agy@example.com"), "{out}");
}

#[test]
fn agy_unmatched_login_and_unregistered_output_emails_are_redacted() {
    let f = Fixture::new();
    fs::write(
        f.root.path().join("report"),
        "Gemini Models\tWeekly Limit Remaining\t92%\t2027-01-07T06:43:35Z\n\
         Gemini Models\tFive Hour Limit Remaining\t100%\t2027-01-01T12:14:33Z\n",
    )
    .unwrap();
    let out = f.run_with_login(&["agy"], r#"{"id_token_email":"unmatched@example.net"}"#);
    assert!(!out.contains("unmatched@example.net"), "{out}");
    assert!(out.contains("not matched to a saved account"), "{out}");
    assert!(out.contains("[hidden]"), "{out}");

    fs::write(
        f.root.path().join("report"),
        "Gemini 5h 80% for hidden@example.net and agy@example.com\n",
    )
    .unwrap();
    let out = f.run(&["agy"]);
    assert!(
        out.contains("Gemini 5h 80% for [hidden] and [hidden]"),
        "{out}"
    );
    assert!(!out.contains("hidden@example.net"), "{out}");
    assert!(!out.contains("agy@example.com"), "{out}");

    let shown = f.run(&["agy", "--show-email"]);
    assert!(shown.contains("hidden@example.net"), "{shown}");
    assert!(shown.contains("agy@example.com"), "{shown}");
}

#[test]
fn no_usage_skips_queries_for_all_list_entry_points() {
    let f = Fixture::new();
    for args in [
        &["--no-usage"][..],
        &["list", "--no-usage"],
        &["ls", "--no-usage"],
        &["codex", "--no-usage"],
        &["codex", "list", "--no-usage"],
        &["codex", "ls", "--no-usage"],
        &["agy", "--no-usage"],
        &["agy", "list", "--no-usage"],
        &["agy", "ls", "--no-usage"],
        &["list", "codex", "--no-usage"],
        &["list", "agy", "--no-usage"],
    ] {
        let out = f.run(args);
        assert!(out.contains("[hidden]"), "{args:?}: {out}");
        assert!(!out.contains("@example.com"), "{args:?}: {out}");
        assert!(!out.contains("Gemini Models"), "{args:?}: {out}");
        assert!(!out.contains("Failed to query quota"), "{args:?}: {out}");
        assert_eq!(f.calls(), 0, "{args:?}");
    }
}

#[test]
fn codex_lists_report_usage_errors_without_losing_accounts() {
    let f = Fixture::new();
    for args in [
        &["codex"][..],
        &["codex", "list"],
        &["codex", "ls"],
        &["list", "codex"],
    ] {
        let out = f.run(args);
        assert!(!out.contains("codex@example.com"));
        assert!(
            out.contains("#1 codex-test [hidden] Test plan [*active]"),
            "{args:?}: {out}"
        );
        assert!(out.contains("Failed to query quota"), "{args:?}: {out}");
        assert_eq!(f.calls(), 0);
    }
}

#[test]
fn show_email_works_for_all_lists_with_and_without_usage() {
    let f = Fixture::new();
    for base in [
        &[][..],
        &["list"],
        &["ls"],
        &["codex"],
        &["codex", "list"],
        &["codex", "ls"],
        &["agy"],
        &["agy", "list"],
        &["agy", "ls"],
        &["list", "codex"],
        &["ls", "codex"],
        &["list", "agy"],
        &["ls", "agy"],
    ] {
        for no_usage in [false, true] {
            let mut args = base.to_vec();
            args.push("--show-email");
            if no_usage {
                args.push("--no-usage");
            }
            let out = f.run(&args);
            assert!(out.contains("@example.com"), "{args:?}: {out}");
            assert!(!out.contains("[hidden]"), "{args:?}: {out}");
        }
    }
}

#[test]
fn usage_lists_hide_email_unless_explicitly_requested() {
    let f = Fixture::new();
    for base in [&["usage", "codex"][..], &["codex", "usage"]] {
        let hidden = f.run(base);
        assert!(!hidden.contains("codex@example.com"), "{base:?}: {hidden}");
        assert!(hidden.contains("[hidden]"), "{base:?}: {hidden}");
        let mut args = base.to_vec();
        args.push("--show-email");
        assert!(f.run(&args).contains("codex@example.com"));
    }
}
