pub mod progress;
pub mod table;

/// Replace email-shaped tokens while preserving surrounding punctuation, fields, and ANSI styling.
pub(crate) fn redact_emails(text: &str) -> String {
    let visible = visible_chars(text);
    let mut output = String::with_capacity(text.len());
    let mut copied_until = 0;

    for (at_index, &(at, ch)) in visible.iter().enumerate() {
        if ch != '@' || at < copied_until {
            continue;
        }
        let start_index = visible[..at_index]
            .iter()
            .rposition(|&(_, ch)| !is_email_local_char(ch))
            .map(|index| index + 1)
            .unwrap_or(0);
        let end_index = at_index
            + 1
            + visible[at_index + 1..]
                .iter()
                .take_while(|&&(_, ch)| is_email_domain_char(ch))
                .count();
        let start = visible[start_index].0;
        let end = visible[end_index - 1].0 + visible[end_index - 1].1.len_utf8();

        let local = &text[start..at];
        let domain = &text[at + ch.len_utf8()..end];
        if local.is_empty()
            || domain.is_empty()
            || !domain.contains('.')
            || domain.starts_with('.')
            || domain.ends_with('.')
            || domain.contains("..")
        {
            continue;
        }

        output.push_str(&text[copied_until..start]);
        output.push_str("[hidden]");
        copied_until = end;
    }
    output.push_str(&text[copied_until..]);
    output
}

fn visible_chars(text: &str) -> Vec<(usize, char)> {
    let mut visible = Vec::new();
    let mut chars = text.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        if ch == '\x1b' && matches!(chars.peek(), Some(&(_, '['))) {
            chars.next();
            for (_, next) in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        visible.push((index, ch));
    }
    visible
}

fn is_email_local_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '%' | '+' | '-')
}

fn is_email_domain_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_')
}

pub use progress::{
    format_quota_line, format_usage_report, render_progress_bar, render_quota_line,
    render_usage_report, ColorThresholdMode, ProgressBar,
};
pub use table::{
    pad_cell, render_account_table, strip_ansi, visible_width, AccountTableItem,
    AccountTableOptions, Table, TableAlignment, TableColumn, TableRow,
};

#[cfg(test)]
mod tests {
    use super::redact_emails;

    #[test]
    fn redact_emails_replaces_embedded_email_and_keeps_other_fields() {
        let input = "Gemini 5h 80% for user@example.com; note=contact:other@example.org, tag=beta";
        let output = redact_emails(input);

        assert_eq!(
            output,
            "Gemini 5h 80% for [hidden]; note=contact:[hidden], tag=beta"
        );
    }

    #[test]
    fn redact_emails_keeps_non_emails_and_preserves_ansi() {
        let input = "contact \x1b[36muser@example.com\x1b[0m; email: a.b+tag@sub.example.co.uk; note=foo@bar, tag=beta";
        let output = redact_emails(input);

        assert_eq!(
            output,
            "contact \x1b[36m[hidden]\x1b[0m; email: [hidden]; note=foo@bar, tag=beta"
        );
    }
}
