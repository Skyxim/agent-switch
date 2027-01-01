pub mod progress;
pub mod table;

pub(crate) fn redact_emails<'a>(text: &str, emails: impl Iterator<Item = &'a str>) -> String {
    let mut emails: Vec<_> = emails.filter(|email| email.contains('@')).collect();
    emails.sort_unstable_by_key(|email| std::cmp::Reverse(email.len()));
    emails.into_iter().fold(text.to_owned(), |text, email| {
        text.replace(email, "[hidden]")
    })
}

pub use progress::{
    format_quota_line, format_usage_report, render_progress_bar, render_quota_line,
    render_usage_report, ColorThresholdMode, ProgressBar,
};
pub use table::{
    pad_cell, render_account_table, strip_ansi, visible_width, AccountTableItem,
    AccountTableOptions, Table, TableAlignment, TableColumn, TableRow,
};
