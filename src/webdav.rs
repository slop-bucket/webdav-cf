use chrono::Utc;
use http::{HeaderMap, StatusCode};

use crate::path::{parse_dav_path, parse_destination_header, DavPath, DestinationError};
use crate::storage::{Storage, StorageConditional, StorageError, StoredObjectMeta};
use crate::xml::{parse_propfind_body, render_multistatus, DavResource, PropfindMode, XmlError};

const DIR_CONTENT_TYPE: &str = "httpd/unix-directory";
const ALLOWED_METHODS: &str = "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, MKCOL, MOVE, COPY";

#[derive(Debug, Clone)]
pub struct WebDavConfig {
    pub max_file_size: u64,
}

impl Default for WebDavConfig {
    fn default() -> Self {
        Self {
            max_file_size: 50 * 1024 * 1024,
        }
    }
}

pub struct WebDavRequest {
    pub method: String,
    pub path: String,
    pub scheme: String,
    pub host: String,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

pub struct WebDavResponse {
    pub status: StatusCode,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl WebDavResponse {
    fn empty(status: StatusCode) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn text(status: StatusCode, msg: &str) -> Self {
        Self {
            status,
            headers: vec![(
                "Content-Type".to_string(),
                "text/plain; charset=utf-8".to_string(),
            )],
            body: msg.as_bytes().to_vec(),
        }
    }

    fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }
}

/// Main WebDAV Class 1 request dispatcher.
pub async fn handle_webdav_request(
    storage: &dyn Storage,
    req: WebDavRequest,
    config: &WebDavConfig,
) -> WebDavResponse {
    let dav_path = match parse_dav_path(&req.path) {
        Ok(p) => p,
        Err(_) => return WebDavResponse::text(StatusCode::BAD_REQUEST, "Invalid path"),
    };

    match req.method.as_str() {
        "OPTIONS" => handle_options(),
        "GET" => handle_get_or_head(storage, &dav_path, &req.headers, false).await,
        "HEAD" => handle_get_or_head(storage, &dav_path, &req.headers, true).await,
        "PUT" => handle_put(storage, &dav_path, &req.headers, req.body, config).await,
        "DELETE" => handle_delete(storage, &dav_path).await,
        "PROPFIND" => handle_propfind(storage, &dav_path, &req.headers, &req.body).await,
        "MKCOL" => handle_mkcol(storage, &dav_path, &req.body).await,
        "MOVE" => {
            handle_move_or_copy(storage, &dav_path, &req.headers, &req.scheme, &req.host, true)
                .await
        }
        "COPY" => {
            handle_move_or_copy(storage, &dav_path, &req.headers, &req.scheme, &req.host, false)
                .await
        }
        _ => WebDavResponse::text(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed")
            .with_header("Allow", ALLOWED_METHODS),
    }
}

fn handle_options() -> WebDavResponse {
    WebDavResponse::empty(StatusCode::NO_CONTENT)
        .with_header("DAV", "1")
        .with_header("Allow", ALLOWED_METHODS)
        .with_header("MS-Author-Via", "DAV")
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn strip_etag(etag: &str) -> String {
    etag.trim()
        .strip_prefix("W/")
        .unwrap_or(etag.trim())
        .trim_matches('"')
        .to_string()
}

fn parse_conditional(headers: &HeaderMap) -> StorageConditional {
    let etag_matches = header_str(headers, "if-match")
        .filter(|v| *v != "*")
        .map(strip_etag);
    let etag_does_not_match = header_str(headers, "if-none-match").map(|v| {
        if v.trim() == "*" {
            "*".to_string()
        } else {
            strip_etag(v)
        }
    });
    StorageConditional {
        etag_matches,
        etag_does_not_match,
    }
}

async fn exists_as_collection(storage: &dyn Storage, path: &DavPath) -> Result<bool, StorageError> {
    if path.is_root() {
        return Ok(true);
    }
    let Some(dir_key) = path.r2_dir_key() else {
        return Ok(true);
    };
    if storage.head(&dir_key).await?.is_some() {
        return Ok(true);
    }
    let listed = storage.list(Some(&dir_key), Some("/"), None).await?;
    Ok(!listed.objects.is_empty() || !listed.delimited_prefixes.is_empty())
}

async fn handle_get_or_head(
    storage: &dyn Storage,
    path: &DavPath,
    headers: &HeaderMap,
    head_only: bool,
) -> WebDavResponse {
    let Some(key) = path.r2_file_key() else {
        return WebDavResponse::empty(StatusCode::METHOD_NOT_ALLOWED)
            .with_header("Allow", ALLOWED_METHODS);
    };

    if path.is_dir_hint() {
        return WebDavResponse::empty(StatusCode::NOT_FOUND);
    }

    let cond = parse_conditional(headers);
    let has_if_match = header_str(headers, "if-match").is_some();
    let has_if_none_match = header_str(headers, "if-none-match").is_some();
    let only_if = if has_if_match || has_if_none_match {
        Some(cond)
    } else {
        None
    };

    let obj = match storage.get(&key, only_if).await {
        Ok(Some(o)) => o,
        Ok(None) => return WebDavResponse::empty(StatusCode::NOT_FOUND),
        Err(_) => return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error"),
    };

    let mut resp = if obj.body.is_none() {
        if has_if_none_match {
            WebDavResponse::empty(StatusCode::NOT_MODIFIED)
        } else {
            WebDavResponse::empty(StatusCode::PRECONDITION_FAILED)
        }
    } else {
        let body = if head_only {
            Vec::new()
        } else {
            obj.body.unwrap_or_default()
        };
        WebDavResponse {
            status: StatusCode::OK,
            headers: Vec::new(),
            body,
        }
    };

    let ct = obj
        .meta
        .content_type
        .as_deref()
        .unwrap_or("application/octet-stream");
    resp = resp
        .with_header("Content-Type", ct)
        .with_header("Content-Length", obj.meta.size.to_string())
        .with_header("ETag", &obj.meta.http_etag)
        .with_header(
            "Last-Modified",
            obj.meta
                .uploaded
                .format("%a, %d %b %Y %H:%M:%S GMT")
                .to_string(),
        );
    resp
}

async fn handle_put(
    storage: &dyn Storage,
    path: &DavPath,
    headers: &HeaderMap,
    body: Vec<u8>,
    config: &WebDavConfig,
) -> WebDavResponse {
    if path.is_root() || path.is_dir_hint() {
        return WebDavResponse::text(StatusCode::METHOD_NOT_ALLOWED, "Cannot PUT to a collection");
    }
    if body.len() as u64 > config.max_file_size {
        return WebDavResponse::text(StatusCode::PAYLOAD_TOO_LARGE, "Payload too large");
    }

    let Some(key) = path.r2_file_key() else {
        return WebDavResponse::text(StatusCode::BAD_REQUEST, "Invalid path");
    };

    if let Some(parent) = path.parent() {
        match exists_as_collection(storage, &parent).await {
            Ok(true) => {}
            Ok(false) => {
                return WebDavResponse::text(StatusCode::CONFLICT, "Parent collection missing")
            }
            Err(_) => {
                return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error")
            }
        }
    }

    let existed = match storage.head(&key).await {
        Ok(Some(_)) => true,
        Ok(None) => false,
        Err(_) => return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error"),
    };

    let if_match = header_str(headers, "if-match");
    let if_none_match = header_str(headers, "if-none-match");

    if if_match.is_some() && !existed {
        return WebDavResponse::empty(StatusCode::PRECONDITION_FAILED);
    }
    if let Some(inm) = if_none_match {
        if inm.trim() == "*" && existed {
            return WebDavResponse::empty(StatusCode::PRECONDITION_FAILED);
        }
    }

    let cond = parse_conditional(headers);
    let only_if = if if_match.is_some() || if_none_match.is_some() {
        Some(cond)
    } else {
        None
    };

    let content_type = header_str(headers, "content-type")
        .unwrap_or("application/octet-stream")
        .to_string();

    let meta = match storage.put(&key, body, Some(content_type), only_if).await {
        Ok(Some(m)) => m,
        Ok(None) => return WebDavResponse::empty(StatusCode::PRECONDITION_FAILED),
        Err(_) => return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error"),
    };

    let status = if existed {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::CREATED
    };
    WebDavResponse::empty(status).with_header("ETag", meta.http_etag)
}

async fn handle_delete(storage: &dyn Storage, path: &DavPath) -> WebDavResponse {
    if path.is_root() {
        return WebDavResponse::text(StatusCode::FORBIDDEN, "Cannot delete root");
    }

    if !path.is_dir_hint() {
        if let Some(file_key) = path.r2_file_key() {
            if let Ok(Some(_)) = storage.head(&file_key).await {
                return match storage.delete(&file_key).await {
                    Ok(()) => WebDavResponse::empty(StatusCode::NO_CONTENT),
                    Err(_) => {
                        WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error")
                    }
                };
            }
        }
    }

    let Some(dir_key) = path.r2_dir_key() else {
        return WebDavResponse::empty(StatusCode::NOT_FOUND);
    };
    match exists_as_collection(storage, path).await {
        Ok(true) => {}
        Ok(false) => return WebDavResponse::empty(StatusCode::NOT_FOUND),
        Err(_) => return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error"),
    }

    let mut keys_to_delete = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let listed = match storage.list(Some(&dir_key), None, cursor.as_deref()).await {
            Ok(l) => l,
            Err(_) => {
                return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error")
            }
        };
        for obj in listed.objects {
            keys_to_delete.push(obj.key);
        }
        if listed.cursor.is_none() {
            break;
        }
        cursor = listed.cursor;
    }

    if keys_to_delete.is_empty() {
        keys_to_delete.push(dir_key);
    }

    match storage.delete_multiple(keys_to_delete).await {
        Ok(()) => WebDavResponse::empty(StatusCode::NO_CONTENT),
        Err(_) => WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error"),
    }
}

async fn handle_mkcol(storage: &dyn Storage, path: &DavPath, body: &[u8]) -> WebDavResponse {
    if !body.is_empty() {
        return WebDavResponse::text(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "MKCOL does not accept a request body",
        );
    }
    if path.is_root() {
        return WebDavResponse::text(StatusCode::METHOD_NOT_ALLOWED, "Root already exists");
    }

    if let Some(parent) = path.parent() {
        match exists_as_collection(storage, &parent).await {
            Ok(true) => {}
            Ok(false) => {
                return WebDavResponse::text(StatusCode::CONFLICT, "Parent collection missing")
            }
            Err(_) => {
                return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error")
            }
        }
    }

    if let Some(file_key) = path.r2_file_key() {
        if let Ok(Some(_)) = storage.head(&file_key).await {
            return WebDavResponse::text(StatusCode::METHOD_NOT_ALLOWED, "Resource exists");
        }
    }

    match exists_as_collection(storage, path).await {
        Ok(true) => {
            return WebDavResponse::text(StatusCode::METHOD_NOT_ALLOWED, "Collection exists")
        }
        Ok(false) => {}
        Err(_) => return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error"),
    }

    let Some(dir_key) = path.r2_dir_key() else {
        return WebDavResponse::empty(StatusCode::BAD_REQUEST);
    };

    match storage
        .put(&dir_key, Vec::new(), Some(DIR_CONTENT_TYPE.to_string()), None)
        .await
    {
        Ok(_) => WebDavResponse::empty(StatusCode::CREATED),
        Err(_) => WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error"),
    }
}

async fn handle_propfind(
    storage: &dyn Storage,
    path: &DavPath,
    headers: &HeaderMap,
    body: &[u8],
) -> WebDavResponse {
    let depth = header_str(headers, "depth").unwrap_or("1").trim();
    if depth.eq_ignore_ascii_case("infinity") {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>"#;
        return WebDavResponse {
            status: StatusCode::FORBIDDEN,
            headers: vec![(
                "Content-Type".to_string(),
                "application/xml; charset=utf-8".to_string(),
            )],
            body: xml.as_bytes().to_vec(),
        };
    }
    if depth != "0" && depth != "1" {
        return WebDavResponse::text(StatusCode::BAD_REQUEST, "Invalid Depth header");
    }

    let mode = match parse_propfind_body(body) {
        Ok(m) => m,
        Err(XmlError::TooLarge) => {
            return WebDavResponse::text(StatusCode::PAYLOAD_TOO_LARGE, "PROPFIND body too large")
        }
        Err(_) => return WebDavResponse::text(StatusCode::BAD_REQUEST, "Invalid XML"),
    };

    if !path.is_root() && !path.is_dir_hint() {
        if let Some(file_key) = path.r2_file_key() {
            if let Ok(Some(meta)) = storage.head(&file_key).await {
                let res = meta_to_resource(path.href(false), false, &meta);
                return multistatus_response(&[res], mode);
            }
        }
    }

    match exists_as_collection(storage, path).await {
        Ok(true) => {}
        Ok(false) => return WebDavResponse::empty(StatusCode::NOT_FOUND),
        Err(_) => return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error"),
    }

    let mut resources = vec![DavResource {
        href: path.href(true),
        is_collection: true,
        content_length: 0,
        etag: None,
        last_modified: Utc::now(),
        content_type: None,
    }];

    if depth == "1" {
        let prefix = path.r2_dir_key();
        let mut seen_dirs = std::collections::BTreeSet::new();
        let mut cursor: Option<String> = None;

        loop {
            let listed = match storage
                .list(prefix.as_deref(), Some("/"), cursor.as_deref())
                .await
            {
                Ok(l) => l,
                Err(_) => {
                    return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error")
                }
            };

            for dp in listed.delimited_prefixes {
                if Some(dp.as_str()) == prefix.as_deref() {
                    continue;
                }
                if seen_dirs.insert(dp.clone()) {
                    let name = dp
                        .trim_end_matches('/')
                        .rsplit('/')
                        .next()
                        .unwrap_or_default();
                    if let Ok(child_path) = path.child(name, true) {
                        resources.push(DavResource {
                            href: child_path.href(true),
                            is_collection: true,
                            content_length: 0,
                            etag: None,
                            last_modified: Utc::now(),
                            content_type: None,
                        });
                    }
                }
            }

            for obj in listed.objects {
                if Some(obj.key.as_str()) == prefix.as_deref() || obj.key.ends_with('/') {
                    continue;
                }
                let name = obj.key.rsplit('/').next().unwrap_or_default();
                if let Ok(child_path) = path.child(name, false) {
                    resources.push(meta_to_resource(child_path.href(false), false, &obj));
                }
            }

            if listed.cursor.is_none() {
                break;
            }
            cursor = listed.cursor;
        }
    }

    multistatus_response(&resources, mode)
}

fn meta_to_resource(href: String, is_collection: bool, meta: &StoredObjectMeta) -> DavResource {
    DavResource {
        href,
        is_collection,
        content_length: meta.size,
        etag: Some(meta.http_etag.clone()),
        last_modified: meta.uploaded,
        content_type: meta.content_type.clone(),
    }
}

fn multistatus_response(resources: &[DavResource], mode: PropfindMode) -> WebDavResponse {
    let xml = render_multistatus(resources, mode);
    WebDavResponse {
        status: StatusCode::MULTI_STATUS,
        headers: vec![(
            "Content-Type".to_string(),
            "application/xml; charset=utf-8".to_string(),
        )],
        body: xml.into_bytes(),
    }
}

async fn handle_move_or_copy(
    storage: &dyn Storage,
    src_path: &DavPath,
    headers: &HeaderMap,
    scheme: &str,
    host: &str,
    is_move: bool,
) -> WebDavResponse {
    if src_path.is_root() {
        return WebDavResponse::text(StatusCode::FORBIDDEN, "Cannot move or copy root");
    }

    let Some(dest_raw) = header_str(headers, "destination") else {
        return WebDavResponse::text(StatusCode::BAD_REQUEST, "Missing Destination header");
    };
    let dest_path = match parse_destination_header(dest_raw, scheme, host) {
        Ok(p) => p,
        Err(DestinationError::CrossOrigin) => {
            return WebDavResponse::text(StatusCode::BAD_GATEWAY, "Cross-origin destination")
        }
        Err(_) => return WebDavResponse::text(StatusCode::BAD_REQUEST, "Invalid Destination"),
    };

    if dest_path.is_root() {
        return WebDavResponse::text(StatusCode::FORBIDDEN, "Invalid destination");
    }

    let overwrite = header_str(headers, "overwrite")
        .map(|v| !v.trim().eq_ignore_ascii_case("F"))
        .unwrap_or(true);

    let Some(src_key) = src_path.r2_file_key() else {
        return WebDavResponse::empty(StatusCode::NOT_FOUND);
    };
    let Some(dest_key) = dest_path.r2_file_key() else {
        return WebDavResponse::empty(StatusCode::BAD_REQUEST);
    };

    if src_key == dest_key {
        return WebDavResponse::text(StatusCode::FORBIDDEN, "Source and destination are identical");
    }

    if let Some(parent) = dest_path.parent() {
        match exists_as_collection(storage, &parent).await {
            Ok(true) => {}
            Ok(false) => {
                return WebDavResponse::text(StatusCode::CONFLICT, "Parent collection missing")
            }
            Err(_) => {
                return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error")
            }
        }
    }

    let src_obj = match storage.get(&src_key, None).await {
        Ok(Some(o)) => o,
        Ok(None) => return WebDavResponse::empty(StatusCode::NOT_FOUND),
        Err(_) => return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error"),
    };

    let dest_existed = match storage.head(&dest_key).await {
        Ok(Some(_)) => true,
        Ok(None) => false,
        Err(_) => return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error"),
    };

    if dest_existed && !overwrite {
        return WebDavResponse::empty(StatusCode::PRECONDITION_FAILED);
    }

    let data = src_obj.body.unwrap_or_default();
    if storage
        .put(&dest_key, data, src_obj.meta.content_type, None)
        .await
        .is_err()
    {
        return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error");
    }

    if is_move && storage.delete(&src_key).await.is_err() {
        return WebDavResponse::text(StatusCode::INTERNAL_SERVER_ERROR, "Storage error");
    }

    if dest_existed {
        WebDavResponse::empty(StatusCode::NO_CONTENT)
    } else {
        WebDavResponse::empty(StatusCode::CREATED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::test_support::InMemoryStorage;
    use futures_executor::block_on;

    fn req(method: &str, path: &str) -> WebDavRequest {
        WebDavRequest {
            method: method.to_string(),
            path: path.to_string(),
            scheme: "https".to_string(),
            host: "dav.example.com".to_string(),
            headers: HeaderMap::new(),
            body: Vec::new(),
        }
    }

    #[test]
    fn keepass_safe_save_flow() {
        block_on(async {
            let store = InMemoryStorage::default();
            let cfg = WebDavConfig::default();

            let r = handle_webdav_request(&store, req("MKCOL", "/vaults"), &cfg).await;
            assert_eq!(r.status, StatusCode::CREATED);

            let mut put_tmp = req("PUT", "/vaults/db.kdbx.tmp");
            put_tmp.body = b"kdbx-binary-payload".to_vec();
            let r = handle_webdav_request(&store, put_tmp, &cfg).await;
            assert_eq!(r.status, StatusCode::CREATED);

            let mut mv = req("MOVE", "/vaults/db.kdbx.tmp");
            mv.headers
                .insert("destination", "/vaults/db.kdbx".parse().unwrap());
            let r = handle_webdav_request(&store, mv, &cfg).await;
            assert_eq!(r.status, StatusCode::CREATED);

            let r = handle_webdav_request(&store, req("GET", "/vaults/db.kdbx"), &cfg).await;
            assert_eq!(r.status, StatusCode::OK);
            assert_eq!(r.body, b"kdbx-binary-payload");

            let r = handle_webdav_request(&store, req("GET", "/vaults/db.kdbx.tmp"), &cfg).await;
            assert_eq!(r.status, StatusCode::NOT_FOUND);
        });
    }

    #[test]
    fn etag_preconditions_and_conditional_get() {
        block_on(async {
            let store = InMemoryStorage::default();
            let cfg = WebDavConfig::default();

            let mut put1 = req("PUT", "/db.kdbx");
            put1.body = b"v1".to_vec();
            let r1 = handle_webdav_request(&store, put1, &cfg).await;
            assert_eq!(r1.status, StatusCode::CREATED);
            let etag = r1
                .headers
                .iter()
                .find(|(k, _)| k == "ETag")
                .unwrap()
                .1
                .clone();

            let mut get_inm = req("GET", "/db.kdbx");
            get_inm
                .headers
                .insert("if-none-match", etag.parse().unwrap());
            let r_inm = handle_webdav_request(&store, get_inm, &cfg).await;
            assert_eq!(r_inm.status, StatusCode::NOT_MODIFIED);

            let mut put_bad = req("PUT", "/db.kdbx");
            put_bad.headers.insert("if-match", "\"wrong\"".parse().unwrap());
            put_bad.body = b"v2".to_vec();
            let r_bad = handle_webdav_request(&store, put_bad, &cfg).await;
            assert_eq!(r_bad.status, StatusCode::PRECONDITION_FAILED);

            let mut put_ok = req("PUT", "/db.kdbx");
            put_ok.headers.insert("if-match", etag.parse().unwrap());
            put_ok.body = b"v2".to_vec();
            let r_ok = handle_webdav_request(&store, put_ok, &cfg).await;
            assert_eq!(r_ok.status, StatusCode::NO_CONTENT);
        });
    }

    #[test]
    fn propfind_depth_and_security_limits() {
        block_on(async {
            let store = InMemoryStorage::default();
            let cfg = WebDavConfig { max_file_size: 10 };

            let mut put_big = req("PUT", "/big.kdbx");
            put_big.body = vec![0u8; 11];
            let r = handle_webdav_request(&store, put_big, &cfg).await;
            assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);

            let mut pf_inf = req("PROPFIND", "/");
            pf_inf.headers.insert("depth", "infinity".parse().unwrap());
            let r = handle_webdav_request(&store, pf_inf, &cfg).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN);

            let mut pf_xxe = req("PROPFIND", "/");
            pf_xxe.headers.insert("depth", "0".parse().unwrap());
            pf_xxe.body = b"<!DOCTYPE foo>".to_vec();
            let r = handle_webdav_request(&store, pf_xxe, &cfg).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST);

            let r_trav = handle_webdav_request(&store, req("GET", "/../secret"), &cfg).await;
            assert_eq!(r_trav.status, StatusCode::BAD_REQUEST);

            let mut mkcol_body = req("MKCOL", "/mkcolbody");
            mkcol_body.body = b"afafafaf".to_vec();
            let r_mkcol = handle_webdav_request(&store, mkcol_body, &cfg).await;
            assert_eq!(r_mkcol.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        });
    }
}
