use chrono::{DateTime, Utc};
use std::fmt::Write as _;

const MAX_PROPFIND_BODY_BYTES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropfindMode {
    AllProp,
    PropName,
}

#[derive(Debug, PartialEq, Eq)]
pub enum XmlError {
    TooLarge,
    InvalidUtf8,
    ForbiddenConstruct,
}

/// Validates and parses a `PROPFIND` request body.
/// Rejects oversized bodies and `<!DOCTYPE` / `<!ENTITY` declarations (XXE / XML bomb defense).
pub fn parse_propfind_body(body: &[u8]) -> Result<PropfindMode, XmlError> {
    if body.len() > MAX_PROPFIND_BODY_BYTES {
        return Err(XmlError::TooLarge);
    }
    let text = std::str::from_utf8(body).map_err(|_| XmlError::InvalidUtf8)?;
    let upper = text.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        return Err(XmlError::ForbiddenConstruct);
    }

    if text.contains("propname") {
        Ok(PropfindMode::PropName)
    } else {
        Ok(PropfindMode::AllProp)
    }
}

/// Metadata for a single WebDAV resource rendered in a `207 Multi-Status` response.
#[derive(Debug, Clone)]
pub struct DavResource {
    pub href: String,
    pub is_collection: bool,
    pub content_length: u64,
    pub etag: Option<String>,
    pub last_modified: DateTime<Utc>,
    pub content_type: Option<String>,
}

/// Escapes XML special characters to prevent XML injection.
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders an RFC 4918 `207 Multi-Status` XML document.
pub fn render_multistatus(resources: &[DavResource], mode: PropfindMode) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
"#,
    );

    for res in resources {
        let _ = writeln!(xml, "  <D:response>");
        let _ = writeln!(xml, "    <D:href>{}</D:href>", xml_escape(&res.href));
        let _ = writeln!(xml, "    <D:propstat>");
        let _ = writeln!(xml, "      <D:prop>");

        if res.is_collection {
            let _ = writeln!(xml, "        <D:resourcetype><D:collection/></D:resourcetype>");
        } else {
            let _ = writeln!(xml, "        <D:resourcetype/>");
        }

        if mode == PropfindMode::AllProp {
            if !res.is_collection {
                let _ = writeln!(
                    xml,
                    "        <D:getcontentlength>{}</D:getcontentlength>",
                    res.content_length
                );
                if let Some(ct) = &res.content_type {
                    let _ = writeln!(
                        xml,
                        "        <D:getcontenttype>{}</D:getcontenttype>",
                        xml_escape(ct)
                    );
                }
            }
            if let Some(etag) = &res.etag {
                let _ = writeln!(xml, "        <D:getetag>{}</D:getetag>", xml_escape(etag));
            }
            let rfc1123 = res.last_modified.format("%a, %d %b %Y %H:%M:%S GMT");
            let rfc3339 = res.last_modified.format("%Y-%m-%dT%H:%M:%SZ");
            let _ = writeln!(xml, "        <D:getlastmodified>{rfc1123}</D:getlastmodified>");
            let _ = writeln!(xml, "        <D:creationdate>{rfc3339}</D:creationdate>");
        }

        let _ = writeln!(xml, "      </D:prop>");
        let _ = writeln!(xml, "      <D:status>HTTP/1.1 200 OK</D:status>");
        let _ = writeln!(xml, "    </D:propstat>");
        let _ = writeln!(xml, "  </D:response>");
    }

    xml.push_str("</D:multistatus>\n");
    xml
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_xxe_and_oversized_propfind() {
        assert_eq!(parse_propfind_body(b""), Ok(PropfindMode::AllProp));
        assert_eq!(
            parse_propfind_body(b"<D:propfind xmlns:D=\"DAV:\"><D:propname/></D:propfind>"),
            Ok(PropfindMode::PropName)
        );
        assert_eq!(
            parse_propfind_body(b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>"),
            Err(XmlError::ForbiddenConstruct)
        );
        let big = vec![b' '; MAX_PROPFIND_BODY_BYTES + 1];
        assert_eq!(parse_propfind_body(&big), Err(XmlError::TooLarge));
    }

    #[test]
    fn escapes_xml_and_renders_multistatus() {
        assert_eq!(xml_escape("a&b<c>\"d'"), "a&amp;b&lt;c&gt;&quot;d&apos;");
        let res = DavResource {
            href: "/vaults/my&db.kdbx".to_string(),
            is_collection: false,
            content_length: 1024,
            etag: Some("\"abc123\"".to_string()),
            last_modified: DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
            content_type: Some("application/octet-stream".to_string()),
        };
        let xml = render_multistatus(&[res], PropfindMode::AllProp);
        assert!(xml.contains("<D:href>/vaults/my&amp;db.kdbx</D:href>"));
        assert!(xml.contains("<D:getcontentlength>1024</D:getcontentlength>"));
        assert!(xml.contains("<D:getetag>&quot;abc123&quot;</D:getetag>"));
        assert!(xml.contains("HTTP/1.1 200 OK"));
    }
}
