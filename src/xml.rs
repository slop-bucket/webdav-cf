use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::fmt::Write as _;

const MAX_PROPFIND_BODY_BYTES: usize = 65_536;
const DAV_NS: &str = "DAV:";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PropName {
    pub ns: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropfindMode {
    AllProp,
    PropName,
    Prop(Vec<PropName>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropPatchOp {
    Set { prop: PropName, value_xml: String },
    Remove { prop: PropName },
}

#[derive(Debug, PartialEq, Eq)]
pub enum XmlError {
    TooLarge,
    InvalidUtf8,
    ForbiddenConstruct,
    InvalidXml,
}

fn check_xml_safety(body: &[u8]) -> Result<&str, XmlError> {
    if body.len() > MAX_PROPFIND_BODY_BYTES {
        return Err(XmlError::TooLarge);
    }
    let text = std::str::from_utf8(body).map_err(|_| XmlError::InvalidUtf8)?;
    let upper = text.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        return Err(XmlError::ForbiddenConstruct);
    }
    Ok(text)
}

fn parse_xml_doc(text: &str) -> Result<roxmltree::Document<'_>, XmlError> {
    let doc = roxmltree::Document::parse(text).map_err(|_| XmlError::InvalidXml)?;
    let has_empty_prefixed_ns = doc.descendants().any(|n| {
        n.namespaces()
            .any(|ns| ns.name().is_some() && ns.uri().is_empty())
    });
    if has_empty_prefixed_ns {
        return Err(XmlError::InvalidXml);
    }
    Ok(doc)
}

/// Validates and parses a `PROPFIND` request body.
/// Rejects oversized bodies, `<!DOCTYPE` / `<!ENTITY` declarations, and malformed XML.
pub fn parse_propfind_body(body: &[u8]) -> Result<PropfindMode, XmlError> {
    let text = check_xml_safety(body)?;
    if text.trim().is_empty() {
        return Ok(PropfindMode::AllProp);
    }

    let doc = parse_xml_doc(text)?;
    let root = doc.root_element();
    if root.tag_name().namespace() != Some(DAV_NS) || root.tag_name().name() != "propfind" {
        return Err(XmlError::InvalidXml);
    }

    for child in root.children().filter(|n| n.is_element()) {
        if child.tag_name().namespace() != Some(DAV_NS) {
            continue;
        }
        match child.tag_name().name() {
            "allprop" => return Ok(PropfindMode::AllProp),
            "propname" => return Ok(PropfindMode::PropName),
            "prop" => {
                let mut props = Vec::new();
                for p in child.children().filter(|n| n.is_element()) {
                    props.push(PropName {
                        ns: p.tag_name().namespace().unwrap_or("").to_string(),
                        name: p.tag_name().name().to_string(),
                    });
                }
                return Ok(PropfindMode::Prop(props));
            }
            _ => {}
        }
    }

    Err(XmlError::InvalidXml)
}

/// Validates and parses a `PROPPATCH` request body in document order.
pub fn parse_proppatch_body(body: &[u8]) -> Result<Vec<PropPatchOp>, XmlError> {
    let text = check_xml_safety(body)?;
    let doc = parse_xml_doc(text)?;
    let root = doc.root_element();
    if root.tag_name().namespace() != Some(DAV_NS) || root.tag_name().name() != "propertyupdate" {
        return Err(XmlError::InvalidXml);
    }

    let mut ops = Vec::new();
    for child in root.children().filter(|n| n.is_element()) {
        if child.tag_name().namespace() != Some(DAV_NS) {
            continue;
        }
        match child.tag_name().name() {
            "set" => {
                for prop_el in child.children().filter(|n| {
                    n.is_element()
                        && n.tag_name().namespace() == Some(DAV_NS)
                        && n.tag_name().name() == "prop"
                }) {
                    for p in prop_el.children().filter(|n| n.is_element()) {
                        ops.push(PropPatchOp::Set {
                            prop: PropName {
                                ns: p.tag_name().namespace().unwrap_or("").to_string(),
                                name: p.tag_name().name().to_string(),
                            },
                            value_xml: serialize_inner_xml(p),
                        });
                    }
                }
            }
            "remove" => {
                for prop_el in child.children().filter(|n| {
                    n.is_element()
                        && n.tag_name().namespace() == Some(DAV_NS)
                        && n.tag_name().name() == "prop"
                }) {
                    for p in prop_el.children().filter(|n| n.is_element()) {
                        ops.push(PropPatchOp::Remove {
                            prop: PropName {
                                ns: p.tag_name().namespace().unwrap_or("").to_string(),
                                name: p.tag_name().name().to_string(),
                            },
                        });
                    }
                }
            }
            _ => {}
        }
    }

    Ok(ops)
}

fn serialize_inner_xml(node: roxmltree::Node) -> String {
    let mut out = String::new();
    for child in node.children() {
        match child.node_type() {
            roxmltree::NodeType::Text => {
                if let Some(t) = child.text() {
                    out.push_str(&xml_escape(t));
                }
            }
            roxmltree::NodeType::Element => {
                let name = child.tag_name().name();
                let ns = child.tag_name().namespace().unwrap_or("");
                let _ = write!(out, "<{name} xmlns=\"{}\"", xml_escape(ns));
                for attr in child.attributes() {
                    let _ = write!(out, " {}=\"{}\"", attr.name(), xml_escape(attr.value()));
                }
                let inner = serialize_inner_xml(child);
                if inner.is_empty() {
                    out.push_str("/>");
                } else {
                    out.push('>');
                    out.push_str(&inner);
                    let _ = write!(out, "</{name}>");
                }
            }
            _ => {}
        }
    }
    out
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
    pub dead_props: BTreeMap<(String, String), String>,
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

fn write_prop_element(xml: &mut String, ns: &str, name: &str, inner_xml: Option<&str>) {
    let (open, close) = if ns == DAV_NS {
        (format!("D:{name}"), format!("D:{name}"))
    } else if ns.is_empty() {
        (format!("{name} xmlns=\"\""), name.to_string())
    } else {
        (
            format!("P:{name} xmlns:P=\"{}\"", xml_escape(ns)),
            format!("P:{name}"),
        )
    };

    match inner_xml {
        Some(val) if !val.is_empty() => {
            let _ = writeln!(xml, "        <{open}>{val}</{close}>");
        }
        _ => {
            let _ = writeln!(xml, "        <{open}/>");
        }
    }
}

fn live_prop_value(res: &DavResource, name: &str) -> Option<String> {
    match name {
        "resourcetype" => {
            if res.is_collection {
                Some("<D:collection/>".to_string())
            } else {
                Some(String::new())
            }
        }
        "getcontentlength" if !res.is_collection => Some(res.content_length.to_string()),
        "getcontenttype" if !res.is_collection => res.content_type.as_deref().map(xml_escape),
        "getetag" => res.etag.as_deref().map(xml_escape),
        "getlastmodified" => Some(
            res.last_modified
                .format("%a, %d %b %Y %H:%M:%S GMT")
                .to_string(),
        ),
        "creationdate" => Some(res.last_modified.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
        _ => None,
    }
}

/// Renders an RFC 4918 `207 Multi-Status` XML document for `PROPFIND`.
pub fn render_multistatus(resources: &[DavResource], mode: &PropfindMode) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
"#,
    );

    for res in resources {
        let _ = writeln!(xml, "  <D:response>");
        let _ = writeln!(xml, "    <D:href>{}</D:href>", xml_escape(&res.href));

        match mode {
            PropfindMode::AllProp => {
                let _ = writeln!(xml, "    <D:propstat>");
                let _ = writeln!(xml, "      <D:prop>");
                for live in [
                    "resourcetype",
                    "getcontentlength",
                    "getcontenttype",
                    "getetag",
                    "getlastmodified",
                    "creationdate",
                ] {
                    if let Some(val) = live_prop_value(res, live) {
                        write_prop_element(&mut xml, DAV_NS, live, Some(&val));
                    }
                }
                for ((ns, name), val) in &res.dead_props {
                    write_prop_element(&mut xml, ns, name, Some(val));
                }
                let _ = writeln!(xml, "      </D:prop>");
                let _ = writeln!(xml, "      <D:status>HTTP/1.1 200 OK</D:status>");
                let _ = writeln!(xml, "    </D:propstat>");
            }
            PropfindMode::PropName => {
                let _ = writeln!(xml, "    <D:propstat>");
                let _ = writeln!(xml, "      <D:prop>");
                for live in [
                    "resourcetype",
                    "getcontentlength",
                    "getcontenttype",
                    "getetag",
                    "getlastmodified",
                    "creationdate",
                ] {
                    if live_prop_value(res, live).is_some() {
                        write_prop_element(&mut xml, DAV_NS, live, None);
                    }
                }
                for (ns, name) in res.dead_props.keys() {
                    write_prop_element(&mut xml, ns, name, None);
                }
                let _ = writeln!(xml, "      </D:prop>");
                let _ = writeln!(xml, "      <D:status>HTTP/1.1 200 OK</D:status>");
                let _ = writeln!(xml, "    </D:propstat>");
            }
            PropfindMode::Prop(requested) => {
                let mut found: Vec<(&PropName, String)> = Vec::new();
                let mut missing: Vec<&PropName> = Vec::new();

                for p in requested {
                    if p.ns == DAV_NS {
                        if let Some(val) = live_prop_value(res, &p.name) {
                            found.push((p, val));
                            continue;
                        }
                    }
                    if let Some(val) = res.dead_props.get(&(p.ns.clone(), p.name.clone())) {
                        found.push((p, val.clone()));
                    } else {
                        missing.push(p);
                    }
                }

                if !found.is_empty() {
                    let _ = writeln!(xml, "    <D:propstat>");
                    let _ = writeln!(xml, "      <D:prop>");
                    for (p, val) in found {
                        write_prop_element(&mut xml, &p.ns, &p.name, Some(&val));
                    }
                    let _ = writeln!(xml, "      </D:prop>");
                    let _ = writeln!(xml, "      <D:status>HTTP/1.1 200 OK</D:status>");
                    let _ = writeln!(xml, "    </D:propstat>");
                }

                if !missing.is_empty() {
                    let _ = writeln!(xml, "    <D:propstat>");
                    let _ = writeln!(xml, "      <D:prop>");
                    for p in missing {
                        write_prop_element(&mut xml, &p.ns, &p.name, None);
                    }
                    let _ = writeln!(xml, "      </D:prop>");
                    let _ = writeln!(xml, "      <D:status>HTTP/1.1 404 Not Found</D:status>");
                    let _ = writeln!(xml, "    </D:propstat>");
                }
            }
        }

        let _ = writeln!(xml, "  </D:response>");
    }

    xml.push_str("</D:multistatus>\n");
    xml
}

/// Renders an RFC 4918 `207 Multi-Status` XML document for `PROPPATCH`.
pub fn render_proppatch_multistatus(href: &str, props: &[PropName]) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
"#,
    );
    let _ = writeln!(xml, "  <D:response>");
    let _ = writeln!(xml, "    <D:href>{}</D:href>", xml_escape(href));
    let _ = writeln!(xml, "    <D:propstat>");
    let _ = writeln!(xml, "      <D:prop>");
    for p in props {
        write_prop_element(&mut xml, &p.ns, &p.name, None);
    }
    let _ = writeln!(xml, "      </D:prop>");
    let _ = writeln!(xml, "      <D:status>HTTP/1.1 200 OK</D:status>");
    let _ = writeln!(xml, "    </D:propstat>");
    let _ = writeln!(xml, "  </D:response>");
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
    fn rejects_malformed_xml_and_invalid_namespaces() {
        assert_eq!(parse_propfind_body(b"<foo>"), Err(XmlError::InvalidXml));
        assert_eq!(
            parse_propfind_body(
                b"<D:propfind xmlns:D=\"DAV:\"><D:prop><bar:foo xmlns:bar=\"\"/></D:prop></D:propfind>"
            ),
            Err(XmlError::InvalidXml)
        );
        assert_eq!(
            parse_propfind_body(
                b"<?xml version=\"1.0\" encoding=\"utf-8\" ?><propfind xmlns=\"DAV:\"><foobar/><allprop/></propfind>"
            ),
            Ok(PropfindMode::AllProp)
        );
    }

    #[test]
    fn parses_proppatch_document_order_and_namespaces() {
        let xml = br#"<?xml version="1.0" encoding="utf-8" ?>
<propertyupdate xmlns="DAV:">
  <remove><prop><removeset xmlns="http://example.com/"/></prop></remove>
  <set><prop><removeset xmlns="http://example.com/">x</removeset></prop></set>
  <set><prop><nonamespace xmlns="">val</nonamespace></prop></set>
  <set><prop><high xmlns="http://example.com/">&#65536;</high></prop></set>
  <set><prop><t:valnspace xmlns:t="http://example.com/"><foo xmlns="http://bar"/></t:valnspace></prop></set>
</propertyupdate>"#;

        let ops = parse_proppatch_body(xml).unwrap();
        assert_eq!(ops.len(), 5);
        assert!(matches!(&ops[0], PropPatchOp::Remove { prop } if prop.name == "removeset"));
        assert!(matches!(&ops[1], PropPatchOp::Set { value_xml, .. } if value_xml == "x"));
        assert!(
            matches!(&ops[2], PropPatchOp::Set { prop, value_xml } if prop.ns.is_empty() && value_xml == "val")
        );
        assert!(matches!(&ops[3], PropPatchOp::Set { value_xml, .. } if value_xml == "\u{10000}"));
        assert!(
            matches!(&ops[4], PropPatchOp::Set { value_xml, .. } if value_xml == r#"<foo xmlns="http://bar"/>"#)
        );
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
            dead_props: BTreeMap::new(),
        };
        let xml = render_multistatus(&[res], &PropfindMode::AllProp);
        assert!(xml.contains("<D:href>/vaults/my&amp;db.kdbx</D:href>"));
        assert!(xml.contains("<D:getcontentlength>1024</D:getcontentlength>"));
        assert!(xml.contains("<D:getetag>&quot;abc123&quot;</D:getetag>"));
        assert!(xml.contains("HTTP/1.1 200 OK"));
    }
}
