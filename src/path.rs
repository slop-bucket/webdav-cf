use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, CONTROLS};

const MAX_PATH_BYTES: usize = 512;
const MAX_PATH_DEPTH: usize = 16;

/// Characters to percent-encode in WebDAV `<D:href>` path segments.
const SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'&')
    .add(b'+')
    .add(b';')
    .add(b'=')
    .add(b'@')
    .add(b':');

/// Validated, normalized WebDAV path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DavPath {
    segments: Vec<String>,
    is_dir_hint: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PathError {
    TooLong,
    TooDeep,
    InvalidEncoding,
    ForbiddenCharacter,
    TraversalAttempt,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DestinationError {
    InvalidPath(PathError),
    CrossOrigin,
    MalformedUrl,
}

impl DavPath {
    pub fn root() -> Self {
        Self {
            segments: Vec::new(),
            is_dir_hint: true,
        }
    }

    pub fn is_root(&self) -> bool {
        self.segments.is_empty()
    }

    pub fn is_dir_hint(&self) -> bool {
        self.is_dir_hint || self.segments.is_empty()
    }

    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// R2 object key for a file (e.g. `vaults/personal.kdbx`).
    /// Returns `None` for root `/`.
    pub fn r2_file_key(&self) -> Option<String> {
        if self.segments.is_empty() {
            None
        } else {
            Some(self.segments.join("/"))
        }
    }

    /// R2 marker key for a directory (e.g. `vaults/`).
    /// Returns `None` for root `/` (root always exists virtually).
    pub fn r2_dir_key(&self) -> Option<String> {
        if self.segments.is_empty() {
            None
        } else {
            let mut key = self.segments.join("/");
            key.push('/');
            Some(key)
        }
    }

    /// Returns the parent directory path, or `None` if this is root `/`.
    pub fn parent(&self) -> Option<DavPath> {
        if self.segments.is_empty() {
            None
        } else {
            Some(DavPath {
                segments: self.segments[..self.segments.len() - 1].to_vec(),
                is_dir_hint: true,
            })
        }
    }

    /// Joins a child segment onto this path.
    pub fn child(&self, name: &str, is_dir: bool) -> Result<DavPath, PathError> {
        validate_segment(name)?;
        if self.segments.len() >= MAX_PATH_DEPTH {
            return Err(PathError::TooDeep);
        }
        let mut segments = self.segments.clone();
        segments.push(name.to_string());
        Ok(DavPath {
            segments,
            is_dir_hint: is_dir,
        })
    }

    /// Returns a percent-encoded `<D:href>` path with leading `/` and trailing `/` for collections.
    pub fn href(&self, is_collection: bool) -> String {
        if self.segments.is_empty() {
            return "/".to_string();
        }
        let encoded: Vec<String> = self
            .segments
            .iter()
            .map(|seg| utf8_percent_encode(seg, SEGMENT_ENCODE_SET).to_string())
            .collect();
        let mut out = format!("/{}", encoded.join("/"));
        if is_collection {
            out.push('/');
        }
        out
    }
}

/// Parses and validates a raw URL path into a `DavPath`.
pub fn parse_dav_path(raw: &str) -> Result<DavPath, PathError> {
    if raw.len() > MAX_PATH_BYTES {
        return Err(PathError::TooLong);
    }
    if raw.contains('\\') || raw.contains('\0') || raw.contains('#') {
        return Err(PathError::ForbiddenCharacter);
    }

    let path_only = raw.split('?').next().unwrap_or(raw);
    let is_dir_hint = path_only.ends_with('/') || path_only.is_empty();

    let mut segments = Vec::new();
    for raw_seg in path_only.split('/') {
        if raw_seg.is_empty() {
            continue;
        }
        let decoded = percent_decode_str(raw_seg)
            .decode_utf8()
            .map_err(|_| PathError::InvalidEncoding)?
            .into_owned();

        validate_segment(&decoded)?;
        segments.push(decoded);

        if segments.len() > MAX_PATH_DEPTH {
            return Err(PathError::TooDeep);
        }
    }

    Ok(DavPath {
        segments,
        is_dir_hint,
    })
}

fn validate_segment(seg: &str) -> Result<(), PathError> {
    if seg == "." || seg == ".." {
        return Err(PathError::TraversalAttempt);
    }
    if seg.contains('/') || seg.contains('\\') || seg.contains('\0') {
        return Err(PathError::ForbiddenCharacter);
    }
    if seg.chars().any(|c| c.is_control()) {
        return Err(PathError::ForbiddenCharacter);
    }
    Ok(())
}

/// Parses a WebDAV `Destination` header, enforcing same-origin when an absolute URL is provided.
pub fn parse_destination_header(
    dest: &str,
    request_scheme: &str,
    request_host: &str,
) -> Result<DavPath, DestinationError> {
    let trimmed = dest.trim();
    if trimmed.starts_with('/') {
        return parse_dav_path(trimmed).map_err(DestinationError::InvalidPath);
    }

    let uri: http::Uri = trimmed.parse().map_err(|_| DestinationError::MalformedUrl)?;
    let scheme = uri.scheme_str().ok_or(DestinationError::MalformedUrl)?;
    let authority = uri.authority().ok_or(DestinationError::MalformedUrl)?;

    if !scheme.eq_ignore_ascii_case(request_scheme)
        || !authority.as_str().eq_ignore_ascii_case(request_host)
    {
        return Err(DestinationError::CrossOrigin);
    }

    parse_dav_path(uri.path()).map_err(DestinationError::InvalidPath)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_paths() {
        let root = parse_dav_path("/").unwrap();
        assert!(root.is_root());
        assert_eq!(root.href(true), "/");
        assert_eq!(root.r2_file_key(), None);

        let file = parse_dav_path("/vaults/My%20Database.kdbx").unwrap();
        assert!(!file.is_root());
        assert!(!file.is_dir_hint());
        assert_eq!(file.r2_file_key().as_deref(), Some("vaults/My Database.kdbx"));
        assert_eq!(file.href(false), "/vaults/My%20Database.kdbx");
        assert_eq!(
            file.parent().unwrap().r2_dir_key().as_deref(),
            Some("vaults/")
        );
    }

    #[test]
    fn rejects_traversal_and_forbidden_chars() {
        assert_eq!(
            parse_dav_path("/vaults/../secret.kdbx"),
            Err(PathError::TraversalAttempt)
        );
        assert_eq!(
            parse_dav_path("/vaults/%2e%2e/secret.kdbx"),
            Err(PathError::TraversalAttempt)
        );
        assert_eq!(
            parse_dav_path("/vaults/./db.kdbx"),
            Err(PathError::TraversalAttempt)
        );
        assert_eq!(
            parse_dav_path("/vaults\\db.kdbx"),
            Err(PathError::ForbiddenCharacter)
        );
        assert_eq!(
            parse_dav_path("/vaults/%00db.kdbx"),
            Err(PathError::ForbiddenCharacter)
        );
        assert_eq!(
            parse_dav_path("/%FF"),
            Err(PathError::InvalidEncoding)
        );
        assert_eq!(
            parse_dav_path("/frag/#ment"),
            Err(PathError::ForbiddenCharacter)
        );
        let encoded_hash = parse_dav_path("/put%23test").unwrap();
        assert_eq!(encoded_hash.r2_file_key().as_deref(), Some("put#test"));
    }

    #[test]
    fn destination_header_enforces_same_origin() {
        let ok_rel = parse_destination_header("/new/db.kdbx", "https", "dav.example.com").unwrap();
        assert_eq!(ok_rel.r2_file_key().as_deref(), Some("new/db.kdbx"));

        let ok_abs = parse_destination_header(
            "https://dav.example.com/new/db.kdbx",
            "https",
            "dav.example.com",
        )
        .unwrap();
        assert_eq!(ok_abs.r2_file_key().as_deref(), Some("new/db.kdbx"));

        assert_eq!(
            parse_destination_header(
                "https://evil.example.com/new/db.kdbx",
                "https",
                "dav.example.com",
            ),
            Err(DestinationError::CrossOrigin)
        );
        assert_eq!(
            parse_destination_header(
                "http://dav.example.com/new/db.kdbx",
                "https",
                "dav.example.com",
            ),
            Err(DestinationError::CrossOrigin)
        );
    }
}
