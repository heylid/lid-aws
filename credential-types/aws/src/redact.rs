//! Messages that leave the type: an upstream's text is cut to a known field, at most 200
//! characters, printable only, with every secret the type knows (and its base64 and URL-encoded
//! forms) replaced by `[redacted]` (contract §1.7; the host redacts again).

use crate::util::{base64, uri_encode};

pub const UPSTREAM_MAX: usize = 200;

#[derive(Default)]
pub struct Redactor {
    secrets: Vec<String>,
}

impl Redactor {
    pub fn add(&mut self, secret: &str) {
        if secret.len() < 4 {
            return;
        }
        for form in [
            secret.to_string(),
            base64(secret.as_bytes()),
            uri_encode(secret.as_bytes(), false),
        ] {
            if !self.secrets.contains(&form) {
                self.secrets.push(form);
            }
        }
        // Longest first, so a secret containing another is replaced whole.
        self.secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    }

    /// Redacts, then keeps printable characters (whitespace collapsed), at most `max` of them.
    pub fn clean(&self, text: &str, max: usize) -> String {
        let mut t = text.to_string();
        for s in &self.secrets {
            t = t.replace(s.as_str(), "[redacted]");
        }
        let t = t
            .split(|c: char| c.is_whitespace() || c.is_control())
            .filter(|w| !w.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let mut out: String = t.chars().take(max).collect();
        if t.chars().count() > max {
            out.push('…');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_every_form() {
        let mut r = Redactor::default();
        r.add("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
        r.add("abc");
        let msg = "key wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY b64 d0phbHJYVXRuRkVNSS9LN01ERU5HK2JQeFJmaUNZRVhBTVBMRUtFWQ== url wJalrXUtnFEMI%2FK7MDENG%2BbPxRfiCYEXAMPLEKEY abc\u{7}\n\tend";
        assert_eq!(
            r.clean(msg, 500),
            "key [redacted] b64 [redacted] url [redacted] abc end"
        );
        assert_eq!(
            r.clean(&"x".repeat(300), UPSTREAM_MAX).chars().count(),
            UPSTREAM_MAX + 1
        );
    }
}
