mod auth;
mod path;
mod storage;
mod webdav;
mod xml;

use http::{HeaderMap, HeaderValue, StatusCode};
use http_body_util::BodyExt;
use serde::Serialize;
use worker::*;

use crate::auth::{verify_basic_auth, AuthConfig};
use crate::webdav::{handle_webdav_request, WebDavConfig, WebDavRequest, WebDavResponse};

const DEFAULT_MAX_FILE_SIZE: u64 = 50 * 1024 * 1024;
const MAX_PROPFIND_BODY_BYTES: u64 = 64 * 1024;

#[derive(Serialize)]
struct AuditLog<'a> {
    method: &'a str,
    path: &'a str,
    status: u16,
    auth: &'a str,
}

#[event(fetch)]
async fn fetch(req: HttpRequest, env: Env, _ctx: Context) -> Result<http::Response<worker::Body>> {
    let method = req.method().as_str().to_string();
    let uri = req.uri().clone();
    let path = uri.path().to_string();
    let scheme = uri.scheme_str().unwrap_or("https").to_string();
    let host = uri
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| {
            req.headers()
                .get("host")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        })
        .unwrap_or_default();

    // 1. Enforce HTTPS (allow HTTP only on localhost when ALLOW_HTTP_LOCAL=true).
    if !is_transport_allowed(&scheme, &host, &env) {
        let resp = build_http_response(WebDavResponse {
            status: StatusCode::FORBIDDEN,
            headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
            body: b"HTTPS required".to_vec(),
        });
        log_audit(
            &method,
            &path,
            StatusCode::FORBIDDEN.as_u16(),
            "tls_rejected",
        );
        return Ok(resp);
    }

    // 2. Fail-closed Basic Auth configuration.
    let auth_cfg = match load_auth_config(&env) {
        Some(cfg) => cfg,
        None => {
            console_error!(
                "{{\"message\":\"auth_misconfigured\",\"method\":\"{}\",\"path\":\"{}\"}}",
                method,
                path
            );
            let resp = build_http_response(WebDavResponse {
                status: StatusCode::SERVICE_UNAVAILABLE,
                headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
                body: b"Server authentication not configured".to_vec(),
            });
            return Ok(resp);
        }
    };

    // 3. Verify HTTP Basic Auth on ALL methods (including OPTIONS).
    let auth_header = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok());
    if !verify_basic_auth(auth_header, &auth_cfg) {
        let resp = build_http_response(WebDavResponse {
            status: StatusCode::UNAUTHORIZED,
            headers: vec![
                (
                    "WWW-Authenticate".into(),
                    r#"Basic realm="KeePass WebDAV", charset="UTF-8""#.into(),
                ),
                ("Content-Type".into(), "text/plain; charset=utf-8".into()),
            ],
            body: b"Unauthorized".to_vec(),
        });
        log_audit(&method, &path, StatusCode::UNAUTHORIZED.as_u16(), "denied");
        return Ok(resp);
    }

    // 4. Read request body with a hard byte cap.
    let max_file_size = env
        .var("MAX_FILE_SIZE_BYTES")
        .ok()
        .and_then(|v| v.to_string().parse::<u64>().ok())
        .unwrap_or(DEFAULT_MAX_FILE_SIZE);

    let body_limit = match method.as_str() {
        "PUT" => max_file_size,
        "PROPFIND" | "PROPPATCH" => MAX_PROPFIND_BODY_BYTES,
        _ => 0,
    };

    let (parts, mut body) = req.into_parts();
    let req_body = match read_body_capped(&mut body, body_limit).await {
        Ok(b) => b,
        Err(StatusCode::PAYLOAD_TOO_LARGE) if method == "MKCOL" => vec![0u8],
        Err(status) => {
            let msg = if status == StatusCode::BAD_REQUEST {
                b"Bad request".as_slice()
            } else {
                b"Payload too large".as_slice()
            };
            let resp = build_http_response(WebDavResponse {
                status,
                headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
                body: msg.to_vec(),
            });
            log_audit(&method, &path, status.as_u16(), "ok");
            return Ok(resp);
        }
    };

    // 5. Dispatch to WebDAV handler backed by R2.
    let dav_resp = dispatch_with_r2(
        &env,
        WebDavRequest {
            method: method.clone(),
            path: path.clone(),
            scheme,
            host,
            headers: parts.headers,
            body: req_body,
        },
        WebDavConfig { max_file_size },
    )
    .await;

    let status_code = dav_resp.status.as_u16();
    log_audit(&method, &path, status_code, "ok");
    Ok(build_http_response(dav_resp))
}

#[cfg(target_arch = "wasm32")]
async fn dispatch_with_r2(env: &Env, req: WebDavRequest, config: WebDavConfig) -> WebDavResponse {
    let bucket = match env.bucket("WEBDAV_BUCKET") {
        Ok(b) => b,
        Err(_) => {
            return WebDavResponse {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
                body: b"Storage binding missing".to_vec(),
            };
        }
    };
    let storage = crate::storage::R2Storage::new(bucket);
    handle_webdav_request(&storage, req, &config).await
}

#[cfg(not(target_arch = "wasm32"))]
async fn dispatch_with_r2(
    _env: &Env,
    _req: WebDavRequest,
    _config: WebDavConfig,
) -> WebDavResponse {
    WebDavResponse {
        status: StatusCode::NOT_IMPLEMENTED,
        headers: Vec::new(),
        body: Vec::new(),
    }
}

fn is_transport_allowed(scheme: &str, host: &str, env: &Env) -> bool {
    if scheme.eq_ignore_ascii_case("https") {
        return true;
    }
    let allow_local = env
        .var("ALLOW_HTTP_LOCAL")
        .ok()
        .map(|v| v.to_string().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !allow_local {
        return false;
    }
    let hostname = host.split(':').next().unwrap_or("");
    hostname.eq_ignore_ascii_case("localhost") || hostname == "127.0.0.1"
}

fn load_auth_config(env: &Env) -> Option<AuthConfig> {
    let username = env.secret("WEBDAV_USERNAME").ok().map(|s| s.to_string());
    let password = env.secret("WEBDAV_PASSWORD").ok().map(|s| s.to_string());
    let password_hash = env
        .secret("WEBDAV_PASSWORD_HASH")
        .ok()
        .map(|s| s.to_string());
    AuthConfig::from_parts(
        username.as_deref(),
        password.as_deref(),
        password_hash.as_deref(),
    )
    .ok()
}

async fn read_body_capped(
    body: &mut worker::Body,
    limit: u64,
) -> std::result::Result<Vec<u8>, StatusCode> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(data) = frame.into_data() {
            if (out.len() as u64).saturating_add(data.len() as u64) > limit {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

fn build_http_response(dav: WebDavResponse) -> http::Response<worker::Body> {
    let mut builder = http::Response::builder().status(dav.status);
    if let Some(headers) = builder.headers_mut() {
        for (k, v) in dav.headers {
            if let (Ok(name), Ok(val)) = (
                http::header::HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(&v),
            ) {
                headers.insert(name, val);
            }
        }
        apply_security_headers(headers);
    }

    let body = if dav.body.is_empty() {
        worker::Body::empty()
    } else {
        let stream =
            futures_util::stream::once(
                async move { Ok::<Vec<u8>, std::convert::Infallible>(dav.body) },
            );
        worker::Body::from_stream(stream).unwrap_or_else(|_| worker::Body::empty())
    };

    builder
        .body(body)
        .unwrap_or_else(|_| http::Response::new(worker::Body::empty()))
}

fn apply_security_headers(headers: &mut HeaderMap) {
    let pairs = [
        (
            "strict-transport-security",
            "max-age=63072000; includeSubDomains; preload",
        ),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        (
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'",
        ),
        ("referrer-policy", "no-referrer"),
        (
            "cache-control",
            "no-store, no-cache, must-revalidate, private",
        ),
        ("pragma", "no-cache"),
        ("x-robots-tag", "noindex, nofollow"),
    ];
    for (k, v) in pairs {
        if let (Ok(name), Ok(val)) = (
            http::header::HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.insert(name, val);
        }
    }
}

fn log_audit(method: &str, path: &str, status: u16, auth: &str) {
    let entry = AuditLog {
        method,
        path,
        status,
        auth,
    };
    if let Ok(json) = serde_json::to_string(&entry) {
        console_log!("{}", json);
    }
}
