use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap};
use async_trait::async_trait;

pub type CustomProps = BTreeMap<(String, String), String>;

#[derive(Debug, Clone)]
pub struct StoredObjectMeta {
    pub key: String,
    pub size: u64,
    pub http_etag: String,
    pub uploaded: DateTime<Utc>,
    pub content_type: Option<String>,
    pub custom_props: CustomProps,
}

pub fn encode_custom_props(props: &CustomProps) -> String {
    let items: Vec<(&str, &str, &str)> = props
        .iter()
        .map(|((ns, name), val)| (ns.as_str(), name.as_str(), val.as_str()))
        .collect();
    let json = serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_string());
    let mut ascii = String::with_capacity(json.len());
    for ch in json.chars() {
        let code = ch as u32;
        if code <= 0x7F {
            ascii.push(ch);
        } else if code <= 0xFFFF {
            ascii.push_str(&format!("\\u{code:04X}"));
        } else {
            let n = code - 0x10000;
            let high = 0xD800 + (n >> 10);
            let low = 0xDC00 + (n & 0x3FF);
            ascii.push_str(&format!("\\u{high:04X}\\u{low:04X}"));
        }
    }
    ascii
}

pub fn decode_custom_props(raw: &str) -> CustomProps {
    let items: Vec<(String, String, String)> =
        serde_json::from_str(raw).unwrap_or_default();
    items
        .into_iter()
        .map(|(ns, name, val)| ((ns, name), val))
        .collect()
}

#[derive(Debug, Clone)]
pub struct StoredObject {
    pub meta: StoredObjectMeta,
    /// `None` when a conditional `get` precondition failed (e.g. `If-None-Match` matched).
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct ListResult {
    pub objects: Vec<StoredObjectMeta>,
    pub delimited_prefixes: Vec<String>,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct StorageConditional {
    pub etag_matches: Option<String>,
    pub etag_does_not_match: Option<String>,
}

#[derive(Debug)]
pub enum StorageError {
    #[allow(dead_code)]
    Backend(String),
}

#[async_trait(?Send)]
pub trait Storage {
    async fn head(&self, key: &str) -> Result<Option<StoredObjectMeta>, StorageError>;

    async fn get(
        &self,
        key: &str,
        only_if: Option<StorageConditional>,
    ) -> Result<Option<StoredObject>, StorageError>;

    /// Returns `Ok(None)` when `only_if` precondition failed.
    async fn put(
        &self,
        key: &str,
        data: Vec<u8>,
        content_type: Option<String>,
        only_if: Option<StorageConditional>,
        custom_props: Option<CustomProps>,
    ) -> Result<Option<StoredObjectMeta>, StorageError>;

    async fn delete(&self, key: &str) -> Result<(), StorageError>;

    async fn delete_multiple(&self, keys: Vec<String>) -> Result<(), StorageError>;

    async fn list(
        &self,
        prefix: Option<&str>,
        delimiter: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<ListResult, StorageError>;
}

#[cfg(target_arch = "wasm32")]
pub struct R2Storage {
    bucket: worker::Bucket,
}

#[cfg(target_arch = "wasm32")]
impl R2Storage {
    pub fn new(bucket: worker::Bucket) -> Self {
        Self { bucket }
    }

    fn map_meta(obj: &worker::Object) -> StoredObjectMeta {
        let millis = obj.uploaded().as_millis() as i64;
        let uploaded = DateTime::from_timestamp_millis(millis).unwrap_or_else(Utc::now);
        let custom_props = obj
            .custom_metadata()
            .ok()
            .and_then(|m| m.get("webdav_props").map(|s| decode_custom_props(s)))
            .unwrap_or_default();
        StoredObjectMeta {
            key: obj.key(),
            size: obj.size(),
            http_etag: obj.http_etag(),
            uploaded,
            content_type: obj.http_metadata().content_type,
            custom_props,
        }
    }

    fn map_conditional(cond: StorageConditional) -> worker::Conditional {
        worker::Conditional {
            etag_matches: cond.etag_matches,
            etag_does_not_match: cond.etag_does_not_match,
            uploaded_before: None,
            uploaded_after: None,
        }
    }
}

#[cfg(target_arch = "wasm32")]
#[async_trait(?Send)]
impl Storage for R2Storage {
    async fn head(&self, key: &str) -> Result<Option<StoredObjectMeta>, StorageError> {
        let obj = self
            .bucket
            .head(key)
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(obj.as_ref().map(Self::map_meta))
    }

    async fn get(
        &self,
        key: &str,
        only_if: Option<StorageConditional>,
    ) -> Result<Option<StoredObject>, StorageError> {
        let mut builder = self.bucket.get(key);
        if let Some(cond) = only_if {
            builder = builder.only_if(Self::map_conditional(cond));
        }
        let Some(obj) = builder
            .execute()
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?
        else {
            return Ok(None);
        };

        let meta = Self::map_meta(&obj);
        let body = match obj.body() {
            Some(b) => Some(
                b.bytes()
                    .await
                    .map_err(|e| StorageError::Backend(e.to_string()))?,
            ),
            None => None,
        };
        Ok(Some(StoredObject { meta, body }))
    }

    async fn put(
        &self,
        key: &str,
        data: Vec<u8>,
        content_type: Option<String>,
        only_if: Option<StorageConditional>,
        custom_props: Option<CustomProps>,
    ) -> Result<Option<StoredObjectMeta>, StorageError> {
        let mut builder = self.bucket.put(key, worker::Data::Bytes(data));
        if let Some(ct) = content_type {
            builder = builder.http_metadata(worker::HttpMetadata {
                content_type: Some(ct),
                ..Default::default()
            });
        }
        if let Some(props) = custom_props {
            if !props.is_empty() {
                let mut map = HashMap::new();
                map.insert("webdav_props".to_string(), encode_custom_props(&props));
                builder = builder.custom_metadata(map);
            }
        }
        if let Some(cond) = only_if {
            builder = builder.only_if(Self::map_conditional(cond));
        }
        let obj = builder
            .execute()
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(obj.as_ref().map(Self::map_meta))
    }

    async fn delete(&self, key: &str) -> Result<(), StorageError> {
        self.bucket
            .delete(key)
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))
    }

    async fn delete_multiple(&self, keys: Vec<String>) -> Result<(), StorageError> {
        if keys.is_empty() {
            return Ok(());
        }
        for chunk in keys.chunks(1000) {
            let chunk_vec: Vec<&str> = chunk.iter().map(String::as_str).collect();
            self.bucket
                .delete_multiple(chunk_vec)
                .await
                .map_err(|e| StorageError::Backend(e.to_string()))?;
        }
        Ok(())
    }

    async fn list(
        &self,
        prefix: Option<&str>,
        delimiter: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<ListResult, StorageError> {
        let mut builder = self
            .bucket
            .list()
            .include(vec![
                worker::Include::HttpMetadata,
                worker::Include::CustomMetadata,
            ]);
        if let Some(p) = prefix {
            builder = builder.prefix(p);
        }
        if let Some(d) = delimiter {
            builder = builder.delimiter(d);
        }
        if let Some(c) = cursor {
            builder = builder.cursor(c);
        }
        let res = builder
            .execute()
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        let objects = res.objects().iter().map(Self::map_meta).collect();
        let delimited_prefixes = res.delimited_prefixes();
        let cursor = if res.truncated() { res.cursor() } else { None };
        Ok(ListResult {
            objects,
            delimited_prefixes,
            cursor,
        })
    }
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Clone)]
    struct Entry {
        data: Vec<u8>,
        meta: StoredObjectMeta,
    }

    #[derive(Default)]
    pub struct InMemoryStorage {
        entries: RefCell<BTreeMap<String, Entry>>,
    }

    fn compute_http_etag(data: &[u8]) -> String {
        let digest = Sha256::digest(data);
        let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        format!("\"{hex}\"")
    }

    fn strip_quotes(s: &str) -> &str {
        s.trim()
            .strip_prefix("W/")
            .unwrap_or(s.trim())
            .trim_matches('"')
    }

    fn matches_cond(existing_etag: Option<&str>, cond: &StorageConditional) -> bool {
        if let Some(expected) = &cond.etag_matches {
            match existing_etag {
                Some(actual) if strip_quotes(actual) == strip_quotes(expected) => {}
                _ => return false,
            }
        }
        if let Some(not_expected) = &cond.etag_does_not_match {
            if let Some(actual) = existing_etag {
                if not_expected == "*" || strip_quotes(actual) == strip_quotes(not_expected) {
                    return false;
                }
            }
        }
        true
    }

    #[async_trait(?Send)]
    impl Storage for InMemoryStorage {
        async fn head(&self, key: &str) -> Result<Option<StoredObjectMeta>, StorageError> {
            Ok(self.entries.borrow().get(key).map(|e| e.meta.clone()))
        }

        async fn get(
            &self,
            key: &str,
            only_if: Option<StorageConditional>,
        ) -> Result<Option<StoredObject>, StorageError> {
            let entries = self.entries.borrow();
            let Some(entry) = entries.get(key) else {
                return Ok(None);
            };
            if let Some(cond) = only_if {
                if !matches_cond(Some(&entry.meta.http_etag), &cond) {
                    return Ok(Some(StoredObject {
                        meta: entry.meta.clone(),
                        body: None,
                    }));
                }
            }
            Ok(Some(StoredObject {
                meta: entry.meta.clone(),
                body: Some(entry.data.clone()),
            }))
        }

        async fn put(
            &self,
            key: &str,
            data: Vec<u8>,
            content_type: Option<String>,
            only_if: Option<StorageConditional>,
            custom_props: Option<CustomProps>,
        ) -> Result<Option<StoredObjectMeta>, StorageError> {
            let mut entries = self.entries.borrow_mut();
            let existing_etag = entries.get(key).map(|e| e.meta.http_etag.as_str());
            if let Some(cond) = only_if {
                if !matches_cond(existing_etag, &cond) {
                    return Ok(None);
                }
            }
            let meta = StoredObjectMeta {
                key: key.to_string(),
                size: data.len() as u64,
                http_etag: compute_http_etag(&data),
                uploaded: Utc::now(),
                content_type,
                custom_props: custom_props.unwrap_or_default(),
            };
            entries.insert(
                key.to_string(),
                Entry {
                    data,
                    meta: meta.clone(),
                },
            );
            Ok(Some(meta))
        }

        async fn delete(&self, key: &str) -> Result<(), StorageError> {
            self.entries.borrow_mut().remove(key);
            Ok(())
        }

        async fn delete_multiple(&self, keys: Vec<String>) -> Result<(), StorageError> {
            let mut entries = self.entries.borrow_mut();
            for k in keys {
                entries.remove(&k);
            }
            Ok(())
        }

        async fn list(
            &self,
            prefix: Option<&str>,
            delimiter: Option<&str>,
            _cursor: Option<&str>,
        ) -> Result<ListResult, StorageError> {
            let prefix = prefix.unwrap_or("");
            let entries = self.entries.borrow();
            let mut objects = Vec::new();
            let mut prefixes = BTreeSet::new();

            for (key, entry) in entries.iter() {
                if !key.starts_with(prefix) {
                    continue;
                }
                let rest = &key[prefix.len()..];
                if let Some(delim) = delimiter {
                    if let Some(idx) = rest.find(delim) {
                        let full_prefix = format!("{prefix}{}", &rest[..idx + delim.len()]);
                        prefixes.insert(full_prefix);
                        continue;
                    }
                }
                objects.push(entry.meta.clone());
            }

            Ok(ListResult {
                objects,
                delimited_prefixes: prefixes.into_iter().collect(),
                cursor: None,
            })
        }
    }
}
