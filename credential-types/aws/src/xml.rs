//! Just enough XML for STS's answers: the text of a leaf element, entities decoded.

/// The text of the first `<tag>…</tag>` that holds text only. `None` when it is missing, holds
/// markup or an unknown entity.
pub fn leaf(doc: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = doc.find(&open)? + open.len();
    let len = doc[start..].find(&close)?;
    let text = &doc[start..start + len];
    if text.contains('<') {
        return None;
    }
    unescape(text)
}

fn unescape(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let end = rest[i..].find(';')? + i;
        out.push(match &rest[i + 1..end] {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => return None,
        });
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::leaf;

    #[test]
    fn leaves() {
        let d = "<A><B>x &amp; y</B><C><D>1</D></C><E>&#1;</E></A>";
        assert_eq!(leaf(d, "B").as_deref(), Some("x & y"));
        assert_eq!(leaf(d, "D").as_deref(), Some("1"));
        assert_eq!(leaf(d, "C"), None);
        assert_eq!(leaf(d, "E"), None);
        assert_eq!(leaf(d, "F"), None);
        assert_eq!(leaf("<B>unterminated", "B"), None);
    }
}
