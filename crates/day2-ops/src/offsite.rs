//! Copy a verified backup bundle to Google Cloud Storage, one object per file.
//!
//! Used by `day2-backup --upload-gcs` in the runtime image (scheduled GKE
//! backups). The credential is the pod's Workload Identity access token from
//! the GKE metadata server; there is no key. Every object is a JSON API media
//! upload with `ifGenerationMatch=0`, so an existing object is never replaced
//! (the uploader identity may only create objects anyway). Files are streamed,
//! and each response must be a success naming the object with the file's exact
//! size. The `COMPLETE` marker is written last and lists every object: a prefix
//! without it is a partial upload, never a backup. Nothing is retried; a
//! failed run retains partial/unknown remote effects. It never retries a request
//! or turns an ambiguous COMPLETE acknowledgement into local success.
use anyhow::{Context, Result, bail, ensure};
use reqwest::{
    Url,
    blocking::{Body, Client},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const METADATA_TOKEN_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
pub const GCS_UPLOAD_URL: &str = "https://storage.googleapis.com/upload/storage/v1";
pub const COMPLETE: &str = "COMPLETE";

const MAX_FILES: usize = 32_768;
const MAX_DEPTH: usize = 16;
const OBJECT_TIMEOUT: Duration = Duration::from_secs(900);
mod complete;
mod response;

/// Where the token and the uploads go. `day2-backup` always uses
/// [`Endpoints::google`]; tests pass a local mock.
pub struct Endpoints {
    pub metadata_token: String,
    pub upload: String,
}

impl Endpoints {
    pub fn google() -> Self {
        Self {
            metadata_token: METADATA_TOKEN_URL.into(),
            upload: GCS_UPLOAD_URL.into(),
        }
    }
}

/// A GCS bucket name without dots (3-63 lowercase letters, digits, `-`, `_`).
pub fn validate_bucket(bucket: &str) -> Result<()> {
    let bytes = bucket.as_bytes();
    ensure!(
        (3..=63).contains(&bytes.len())
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
            && bytes[0].is_ascii_alphanumeric()
            && bytes[bytes.len() - 1].is_ascii_alphanumeric()
            && !bucket.starts_with("goog"),
        "invalid GCS bucket name"
    );
    Ok(())
}

/// `/`-separated segments of ASCII letters, digits, `-` and `_`.
pub fn validate_prefix(prefix: &str) -> Result<()> {
    ensure!(
        !prefix.is_empty()
            && prefix.len() <= 256
            && prefix.split('/').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            }),
        "object prefix must be /-separated segments of [A-Za-z0-9_-]"
    );
    Ok(())
}

/// `yyyymmddThhmmssZ` in UTC, e.g. `20260925T051700Z`.
pub fn utc_stamp(at: SystemTime) -> Result<String> {
    let seconds = at.duration_since(UNIX_EPOCH)?.as_secs();
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Howard Hinnant's civil_from_days, for days since 1970-01-01.
    let z = i64::try_from(days)? + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    Ok(format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    ))
}

fn files(root: &Path, directory: &Path, depth: usize, found: &mut Vec<PathBuf>) -> Result<()> {
    ensure!(depth <= MAX_DEPTH, "backup directory depth");
    let mut entries = fs::read_dir(directory)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let kind = entry.file_type()?;
        if kind.is_dir() {
            files(root, &entry.path(), depth + 1, found)?;
        } else {
            ensure!(
                kind.is_file(),
                "backup symlinks and special files forbidden"
            );
            found.push(entry.path().strip_prefix(root)?.to_owned());
            ensure!(found.len() <= MAX_FILES, "backup file count");
        }
    }
    Ok(())
}

fn object_name(prefix: &str, relative: &Path) -> Result<String> {
    let mut name = prefix.to_owned();
    for component in relative.components() {
        let std::path::Component::Normal(part) = component else {
            bail!("backup path component");
        };
        let part = part.to_str().context("backup file names must be UTF-8")?;
        ensure!(
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
            "unexpected backup file name {part}"
        );
        name.push('/');
        name.push_str(part);
    }
    Ok(name)
}

fn access_token(client: &Client, url: &str) -> Result<response::PrivateText> {
    let mut response = client
        .get(url)
        .header("Metadata-Flavor", "Google")
        .timeout(Duration::from_secs(30))
        .send()
        .map_err(|_| response::Refused::transport(response::Stage::Metadata))?;
    let status = response.status();
    Ok(response::token(&mut response, status.as_u16())?)
}

/// Create-only uploads into one bucket, with one bearer token. App CI's store
/// step (`ci_store`) uploads through this too, so its objects get the same
/// total request deadline and the same closed provider replies.
pub(crate) struct Uploader<'a> {
    client: Client,
    endpoint: Url,
    bucket: &'a str,
    token: response::PrivateText,
}

/// What one create-only upload sends with an object's bytes.
#[derive(Clone, Copy)]
enum Upload<'m> {
    /// A media upload: the object's name in the query, then its bytes.
    Media,
    /// A multipart upload: the object's resource with this custom metadata,
    /// then its bytes. The reply must echo exactly that metadata.
    Multipart(&'m BTreeMap<String, String>),
}

impl<'a> Uploader<'a> {
    /// An uploader for a bearer token obtained elsewhere (app CI's federated
    /// access token).
    pub(crate) fn new(
        client: Client,
        endpoint: &str,
        bucket: &'a str,
        token: String,
    ) -> Result<Self> {
        validate_bucket(bucket)?;
        Ok(Self {
            client,
            endpoint: Url::parse(endpoint)?,
            bucket,
            token: response::PrivateText::new(token),
        })
    }

    fn put(&self, name: &str, body: Body, bytes: u64, content_type: &str) -> Result<Value> {
        self.put_bounded(name, body, bytes, content_type, OBJECT_TIMEOUT)
    }

    /// One create-only multipart upload under the fixed production bound: the
    /// object's resource (its name, content type and custom `metadata`), then
    /// its bytes. The boundary is derived from the bytes' sha256, which those
    /// bytes cannot contain without a hash collision.
    pub(crate) fn put_with_metadata(
        &self,
        name: &str,
        bytes: &[u8],
        content_type: &str,
        metadata: &BTreeMap<String, String>,
    ) -> Result<Value> {
        let boundary = format!("day2-{}", &day2::digest(bytes)["sha256:".len()..]);
        let resource = json!({"name": name, "contentType": content_type, "metadata": metadata});
        let mut body = format!(
            "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{resource}\r\n\
             --{boundary}\r\nContent-Type: {content_type}\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let multipart = format!("multipart/related; boundary={boundary}");
        self.send(
            name,
            Upload::Multipart(metadata),
            Body::from(body),
            u64::try_from(bytes.len())?,
            &multipart,
            OBJECT_TIMEOUT,
        )
    }

    // The same fixed production bound is explicit on the asynchronous request,
    // so repeated blocking reads cannot restart its total body deadline. The
    // private Duration parameter also lets a real wire test use a short bound;
    // no runtime/CLI/configuration selector or native grant is introduced.
    fn put_bounded(
        &self,
        name: &str,
        body: Body,
        bytes: u64,
        content_type: &str,
        timeout: Duration,
    ) -> Result<Value> {
        self.send(name, Upload::Media, body, bytes, content_type, timeout)
    }

    /// The one request site for every upload: `bytes` is the object's size.
    fn send(
        &self,
        name: &str,
        upload: Upload<'_>,
        body: Body,
        bytes: u64,
        content_type: &str,
        timeout: Duration,
    ) -> Result<Value> {
        let mut url = self.endpoint.clone();
        url.path_segments_mut()
            .map_err(|()| anyhow::anyhow!("GCS upload URL"))?
            .extend(["b", self.bucket, "o"]);
        let (kind, fields) = match upload {
            Upload::Media => ("media", "name,bucket,size,generation"),
            Upload::Multipart(_) => ("multipart", "name,bucket,size,generation,metadata"),
        };
        url.query_pairs_mut()
            .append_pair("uploadType", kind)
            .append_pair("ifGenerationMatch", "0")
            // GCS's common fields parameter applies to JSON API uploads too.
            // Select the exact response contract rather than parsing its full
            // Object resource or keeping arbitrary provider metadata.
            .append_pair("fields", fields);
        if let Upload::Media = upload {
            url.query_pairs_mut().append_pair("name", name);
        }
        let mut response = self
            .client
            .post(url)
            .bearer_auth(self.token.for_header())
            .header("Content-Type", content_type)
            .body(body)
            .timeout(timeout)
            .send()
            .map_err(|_| response::Refused::transport(response::Stage::Object))?;
        let status = response.status().as_u16();
        let generation = match upload {
            Upload::Media => response::object(&mut response, status, name, self.bucket, bytes)?,
            Upload::Multipart(metadata) => response::object_with_metadata(
                &mut response,
                status,
                name,
                self.bucket,
                bytes,
                metadata,
            )?,
        };
        Ok(json!({"name":name,"bytes":bytes,"generation":generation.to_string()}))
    }
}

/// Upload every file of `bundle` (a verified backup directory) as
/// `<prefix>/<relative path>`, then `<prefix>/COMPLETE` listing them.
pub fn upload_gcs(
    bundle: &Path,
    bucket: &str,
    prefix: &str,
    endpoints: &Endpoints,
) -> Result<Value> {
    validate_bucket(bucket)?;
    validate_prefix(prefix)?;
    ensure!(
        fs::symlink_metadata(bundle.join("backup.json"))?.is_file(),
        "upload requires a completed backup bundle"
    );
    let mut relative = Vec::new();
    files(bundle, bundle, 0, &mut relative)?;
    let manifest = fs::read(bundle.join("backup.json"))?;
    let manifest_digest = day2::digest(&manifest);
    let manifest_bytes = u64::try_from(manifest.len())?;
    let mut manifest = Some(manifest);
    let inventory = relative
        .iter()
        .map(|path| {
            let name =
                object_name(prefix, path).map_err(|_| anyhow::anyhow!("offsite_complete_name"))?;
            let bytes = if path == Path::new("backup.json") {
                manifest_bytes
            } else {
                fs::metadata(bundle.join(path))?.len()
            };
            Ok((name, bytes))
        })
        .collect::<Result<Vec<_>>>()?;
    let marker = complete::prepare_marker_data(prefix, &manifest_digest, inventory)?;
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(OBJECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let token = access_token(&client, &endpoints.metadata_token)?;
    let uploader = Uploader {
        client,
        endpoint: Url::parse(&endpoints.upload)?,
        bucket,
        token,
    };
    let mut objects = Vec::new();
    let mut total = 0_u64;
    for path in &relative {
        let name = object_name(prefix, path)?;
        let (body, bytes) = if path == Path::new("backup.json") {
            // Hash, preflight inventory and actual upload share these exact
            // captured bytes. Never reopen the pathname for this member.
            let captured = manifest.take().context("offsite_complete_manifest")?;
            let bytes = u64::try_from(captured.len())?;
            // Preserve the other streamed members' non-replayable body shape.
            (Body::sized(std::io::Cursor::new(captured), bytes), bytes)
        } else {
            let file = fs::File::open(bundle.join(path))?;
            let bytes = file.metadata()?.len();
            (Body::sized(file, bytes), bytes)
        };
        objects.push(uploader.put(&name, body, bytes, "application/octet-stream")?);
        total = total.checked_add(bytes).context("offsite_complete_bytes")?;
    }
    ensure!(manifest.is_none(), "offsite_complete_manifest");
    let acknowledged = objects
        .iter()
        .map(|object| {
            Ok((
                object["name"]
                    .as_str()
                    .context("offsite_complete_reply")?
                    .to_owned(),
                object["bytes"].as_u64().context("offsite_complete_reply")?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    complete::verify_marker_data(&marker, prefix, &manifest_digest, &acknowledged)?;
    let marker_name = format!("{prefix}/{COMPLETE}");
    let marker_bytes = u64::try_from(marker.len())?;
    uploader.put(
        &marker_name,
        Body::from(marker),
        marker_bytes,
        "application/json",
    )?;
    Ok(json!({
        "bucket": bucket,
        "prefix": prefix,
        "objects": objects.len() + 1,
        "bytes": total.checked_add(marker_bytes).context("offsite_complete_bytes")?,
        "complete": format!("gs://{bucket}/{marker_name}"),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::BTreeMap,
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        sync::{Arc, Mutex},
    };

    #[derive(Clone, Debug)]
    struct Seen {
        method: String,
        target: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    enum Fault {
        None,
        Status(u16, String),
        WrongSize(String),
        TokenStatus(u16),
        Reply {
            suffix: String,
            status: u16,
            body: String,
        },
        AcceptThenClose(String),
        ReplaceMemberOnFirstObject {
            path: PathBuf,
            replacement: Vec<u8>,
        },
    }

    /// A minimal in-process HTTP/1.1 server standing in for both the GKE
    /// metadata server and the GCS JSON API.
    fn mock(fault: Fault) -> Result<(Endpoints, Arc<Mutex<Vec<Seen>>>)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let base = format!("http://{}", listener.local_addr()?);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_owned();
                let target = parts.next().unwrap_or_default().to_owned();
                let mut headers = BTreeMap::new();
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    let header = header.trim_end();
                    if header.is_empty() {
                        break;
                    }
                    let (name, value) = header.split_once(':').unwrap();
                    headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
                }
                let length: usize = headers
                    .get("content-length")
                    .map_or(0, |value| value.parse().unwrap());
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let request = Seen {
                    method,
                    target,
                    headers,
                    body,
                };
                let (status, response, close) = if request.target == "/token" {
                    match fault {
                        Fault::TokenStatus(status) => (status, String::new(), false),
                        _ => (
                            200,
                            r#"{"access_token":"test-token","expires_in":3599,"token_type":"Bearer"}"#
                                .into(),
                            false,
                        ),
                    }
                } else {
                    let url = Url::parse(&format!("http://mock{}", request.target)).unwrap();
                    let name = url
                        .query_pairs()
                        .find(|(key, _)| key == "name")
                        .map(|(_, value)| value.into_owned())
                        .unwrap_or_default();
                    if let Fault::ReplaceMemberOnFirstObject { path, replacement } = &fault
                        && name.ends_with("/app.sqlite")
                    {
                        fs::write(path, replacement).unwrap();
                    }
                    match &fault {
                        Fault::Status(status, failing) if name.ends_with(failing.as_str()) => {
                            (*status, "{}".into(), false)
                        }
                        Fault::WrongSize(failing) if name.ends_with(failing.as_str()) => (
                            200,
                            json!({"name":name,"bucket":"example-backups","size":"1","generation":"7"})
                                .to_string(),
                            false,
                        ),
                        Fault::Reply { suffix, status, body } if name.ends_with(suffix) => (*status, body.clone(), false),
                        Fault::AcceptThenClose(suffix) if name.ends_with(suffix) => (200, String::new(), true),
                        _ => (
                            200,
                            json!({"name":name,"bucket":"example-backups",
                                "size":request.body.len().to_string(),"generation":"7"})
                            .to_string(),
                            false,
                        ),
                    }
                };
                log.lock().unwrap().push(request);
                if close {
                    continue;
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                    response.len()
                );
            }
        });
        Ok((
            Endpoints {
                metadata_token: format!("{base}/token"),
                upload: format!("{base}/upload/storage/v1"),
            },
            seen,
        ))
    }

    fn bundle() -> Result<tempfile::TempDir> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        fs::write(root.join("backup.json"), br#"{"format":2}"#)?;
        fs::write(root.join("app.sqlite"), vec![7_u8; 300_000])?;
        fs::create_dir_all(root.join("providers"))?;
        fs::write(root.join("providers/notifications.sqlite"), b"provider")?;
        fs::create_dir_all(root.join("artifacts/abc/web"))?;
        fs::write(root.join("artifacts/abc/artifact.json"), b"{}")?;
        fs::write(root.join("artifacts/abc/web/app.css"), b"")?;
        Ok(directory)
    }

    fn query(seen: &Seen, key: &str) -> Option<String> {
        Url::parse(&format!("http://mock{}", seen.target))
            .unwrap()
            .query_pairs()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.into_owned())
    }

    fn timeout_contract(source: &str) -> bool {
        let production = source.split("#[cfg(test)]").next().unwrap();
        let flat = production
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>();
        let Some((_, helper)) = flat.split_once("fnput_bounded(") else {
            return false;
        };
        let Some((helper, _)) = helper.split_once("///Uploadeveryfile") else {
            return false;
        };
        flat.matches("constOBJECT_TIMEOUT:Duration=Duration::from_secs(900);")
            .count()
            == 1
            && flat
                .matches("self.put_bounded(name,body,bytes,content_type,OBJECT_TIMEOUT)")
                .count()
                == 1
            && helper.matches(".post(").count() == 1
            && helper.matches(".send()").count() == 1
            && helper.matches(".timeout(").count() == 1
            && helper.contains(".body(body).timeout(timeout).send()")
    }

    #[test]
    fn actual_object_request_pins_one_total_deadline_for_all_body_reads() {
        let actual = include_str!("offsite.rs");
        assert!(timeout_contract(actual));
        for (before, after) in [
            (".timeout(timeout)", ""),
            (
                "content_type, OBJECT_TIMEOUT)",
                "content_type, Duration::from_secs(901))",
            ),
            ("Duration::from_secs(900);", "Duration::from_secs(901);"),
        ] {
            assert_eq!(
                actual
                    .split("#[cfg(test)]")
                    .next()
                    .unwrap()
                    .matches(before)
                    .count(),
                1
            );
            let changed = actual.replacen(before, after, 1);
            assert!(!timeout_contract(&changed));
        }
    }

    #[derive(PartialEq, Eq, Debug)]
    enum Drip {
        Completed,
        ClientClosed,
    }

    fn drip_server() -> Result<(String, std::thread::JoinHandle<Result<Drip>>)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = format!("http://{}", listener.local_addr()?);
        let handle = std::thread::spawn(move || -> Result<Drip> {
            let deadline = std::time::Instant::now() + Duration::from_secs(6);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(error) => return Err(error.into()),
                }
            };
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            stream.set_write_timeout(Some(Duration::from_secs(2)))?;
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                ensure!(headers.len() < 16_384, "bounded local test headers");
                let mut byte = [0];
                stream.read_exact(&mut byte)?;
                headers.push(byte[0]);
            }
            let mut request_body = [0];
            stream.read_exact(&mut request_body)?;
            ensure!(request_body == *b"x", "local request body");
            let mut body=br#"{"name":"app/x/member","bucket":"example-backups","size":"1","generation":"19"}"#.to_vec();
            body.resize(320, b' ');
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )?;
            for chunk in body.chunks(16) {
                if stream
                    .write_all(chunk)
                    .and_then(|()| stream.flush())
                    .is_err()
                {
                    return Ok(Drip::ClientClosed);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(Drip::Completed)
        });
        Ok((address, handle))
    }

    #[test]
    fn actual_dribbling_reply_expires_once_while_blocking_only_control_can_finish() -> Result<()> {
        let make_client = || {
            Client::builder()
                .connect_timeout(Duration::from_secs(1))
                .timeout(Duration::from_secs(2))
                .redirect(reqwest::redirect::Policy::none())
                .build()
        };
        let (address, server) = drip_server()?;
        let uploader = Uploader {
            client: make_client()?,
            endpoint: Url::parse(&address)?,
            bucket: "example-backups",
            token: response::token(
                &mut &br#"{"access_token":"test-token","token_type":"Bearer","expires_in":300}"#[..],
                200,
            )?,
        };
        let requested = uploader.put_bounded(
            "app/x/member",
            Body::from(b"x".to_vec()),
            1,
            "application/octet-stream",
            Duration::from_millis(500),
        );
        let closed = server
            .join()
            .map_err(|_| anyhow::anyhow!("local drip server panic"))??;
        let error = requested.unwrap_err();
        assert!(error.downcast_ref::<response::Refused>().is_some());
        assert!(
            error
                .to_string()
                .starts_with("offsite_Object_Read status=Some(200)")
        );
        assert!(!error.to_string().contains("body_bytes=0 "));
        assert_eq!(closed, Drip::ClientClosed);

        // Pinned blocking-only behavior: each read gets its own2s wait, so a
        // complete2s body succeeds despite being longer than the real500ms total.
        // This control is not an alternate production path or native owner.
        let (address, server) = drip_server()?;
        let requested = (|| -> Result<u64> {
            let mut reply = make_client()?.post(address).body(b"x".to_vec()).send()?;
            let status = reply.status().as_u16();
            Ok(response::object(
                &mut reply,
                status,
                "app/x/member",
                "example-backups",
                1,
            )?)
        })();
        let closed = server
            .join()
            .map_err(|_| anyhow::anyhow!("local control server panic"))??;
        assert_eq!(requested?, 19);
        assert_eq!(closed, Drip::Completed);
        Ok(())
    }

    #[test]
    fn uploads_each_file_once_without_overwrite_and_marks_completion_last() -> Result<()> {
        let bundle = bundle()?;
        let (endpoints, seen) = mock(Fault::None)?;
        let summary = upload_gcs(
            bundle.path(),
            "example-backups",
            "app/20260925T051700Z",
            &endpoints,
        )?;
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen[0].method, "GET");
        assert_eq!(seen[0].target, "/token");
        assert_eq!(seen[0].headers["metadata-flavor"], "Google");
        let uploads = &seen[1..];
        let names: Vec<_> = uploads.iter().map(|s| query(s, "name").unwrap()).collect();
        assert_eq!(
            names,
            [
                "app/20260925T051700Z/app.sqlite",
                "app/20260925T051700Z/artifacts/abc/artifact.json",
                "app/20260925T051700Z/artifacts/abc/web/app.css",
                "app/20260925T051700Z/backup.json",
                "app/20260925T051700Z/providers/notifications.sqlite",
                "app/20260925T051700Z/COMPLETE",
            ]
        );
        for upload in uploads {
            assert_eq!(upload.method, "POST");
            assert!(
                upload
                    .target
                    .starts_with("/upload/storage/v1/b/example-backups/o?")
            );
            assert_eq!(query(upload, "uploadType").as_deref(), Some("media"));
            assert_eq!(query(upload, "ifGenerationMatch").as_deref(), Some("0"));
            assert_eq!(
                query(upload, "fields").as_deref(),
                Some("name,bucket,size,generation")
            );
            let url = Url::parse(&format!("http://mock{}", upload.target))?;
            for field in ["fields", "name", "ifGenerationMatch", "uploadType"] {
                assert_eq!(url.query_pairs().filter(|(key, _)| key == field).count(), 1);
            }
            assert_eq!(upload.headers["authorization"], "Bearer test-token");
        }
        assert_eq!(uploads[0].body, vec![7_u8; 300_000]);
        assert_eq!(uploads[0].headers["content-length"], "300000");
        let marker: Value = serde_json::from_slice(&uploads[5].body)?;
        assert_eq!(marker["objects"].as_array().unwrap().len(), 5);
        assert_eq!(
            marker["backup_json_sha256"],
            day2::digest(br#"{"format":2}"#)
        );
        assert_eq!(summary["objects"], 6);
        assert_eq!(summary["bucket"], "example-backups");
        assert_eq!(summary["prefix"], "app/20260925T051700Z");
        assert_eq!(
            summary["bytes"],
            300_000 + 12 + 8 + 2 + uploads[5].body.len() as u64
        );
        Ok(())
    }

    #[test]
    fn a_refused_or_short_upload_fails_before_the_completion_marker() -> Result<()> {
        for (fault, expected) in [
            (Fault::Status(412, "backup.json".into()), "Some(412)"),
            (Fault::Status(503, "app.sqlite".into()), "503"),
            (
                Fault::WrongSize("notifications.sqlite".into()),
                "Object_Mismatch",
            ),
        ] {
            let bundle = bundle()?;
            let (endpoints, seen) = mock(fault)?;
            let error = upload_gcs(bundle.path(), "example-backups", "app/x", &endpoints)
                .expect_err("a failed object upload must fail the backup");
            assert!(format!("{error:#}").contains(expected), "{error:#}");
            let seen = seen.lock().unwrap();
            // Uploads stop at the failed object; the marker is never written.
            assert!(
                seen.iter()
                    .all(|s| query(s, "name").is_none_or(|name| !name.ends_with(COMPLETE)))
            );
        }
        let bundle = bundle()?;
        let (endpoints, seen) = mock(Fault::TokenStatus(404))?;
        let error = upload_gcs(bundle.path(), "example-backups", "app/x", &endpoints)
            .expect_err("no token, no upload");
        assert!(format!("{error:#}").contains("Some(404)"));
        assert_eq!(seen.lock().unwrap().len(), 1);
        Ok(())
    }

    #[test]
    fn private_provider_replies_are_closed_and_stop_before_later_objects_or_complete() -> Result<()>
    {
        let secret = "not-a-secret";
        for body in [
            json!({"name":secret,"bucket":"example-backups","size":"300000","generation":"7"}).to_string(),
            json!({"name":"app/x/app.sqlite","bucket":"example-backups","size":secret,"generation":"7"}).to_string(),
            json!({"name":"app/x/app.sqlite","bucket":"example-backups","size":"300000","generation":secret}).to_string(),
            format!("{{\"{secret}\":\"value\"}}"),
        ] {
            let directory = bundle()?;
            let (endpoints, seen) = mock(Fault::Reply { suffix:"app.sqlite".into(),status:200,body })?;
            let error = upload_gcs(directory.path(),"example-backups","app/x",&endpoints).unwrap_err();
            for shown in [format!("{error:#}"),format!("{error:?}")] { assert!(!shown.contains(secret)); }
            let requests = seen.lock().unwrap();
            assert_eq!(requests.len(),2);
            assert_eq!(query(&requests[1],"name").as_deref(),Some("app/x/app.sqlite"));
        }
        Ok(())
    }

    #[test]
    fn accepted_member_or_complete_with_lost_ack_remains_local_failure_without_retry() -> Result<()>
    {
        for suffix in ["app.sqlite", "backup.json", COMPLETE] {
            let directory = bundle()?;
            let (endpoints, seen) = mock(Fault::AcceptThenClose(suffix.into()))?;
            assert!(upload_gcs(directory.path(), "example-backups", "app/x", &endpoints).is_err());
            let requests = seen.lock().unwrap();
            let accepted = requests
                .iter()
                .filter(|request| query(request, "name").is_some_and(|name| name.ends_with(suffix)))
                .collect::<Vec<_>>();
            assert_eq!(
                accepted.len(),
                1,
                "no retry after ambiguous acknowledgement"
            );
            assert!(!accepted[0].body.is_empty());
            if suffix == COMPLETE {
                // The mock's accepted remote marker can persist even though
                // the client gets no acknowledgement and returns no success.
                let marker: Value = serde_json::from_slice(&accepted[0].body)?;
                assert_eq!(marker["objects"].as_array().unwrap().len(), 5);
                assert_eq!(requests.len(), 7);
            } else if suffix == "backup.json" {
                assert_eq!(requests.len(), 5);
                assert_eq!(accepted[0].body, br#"{"format":2}"#);
            } else {
                assert_eq!(requests.len(), 2);
            }
        }
        Ok(())
    }

    #[test]
    fn terminal_marker_status_or_malformed_success_never_returns_completion() -> Result<()> {
        let private = "SYNTHETIC_MARKER_REPLY_FIELD";
        // Independent fixed inventory for bundle(); no producer encoder or
        // filesystem enumeration computes this expected wire representation.
        let marker = serde_json::to_vec_pretty(&json!({
            "format": 1,
            "backup_json_sha256": day2::digest(br#"{"format":2}"#),
            "bytes": 300022,
            "objects": [
                {"name":"app/x/app.sqlite","bytes":300000},
                {"name":"app/x/artifacts/abc/artifact.json","bytes":2},
                {"name":"app/x/artifacts/abc/web/app.css","bytes":0},
                {"name":"app/x/backup.json","bytes":12},
                {"name":"app/x/providers/notifications.sqlite","bytes":8},
            ],
        }))?;
        let reply = json!({
            "name":"app/x/COMPLETE", "bucket":"example-backups",
            "size":marker.len().to_string(), "generation":"7"
        });
        let mut scenarios = vec![
            (Fault::Status(412, COMPLETE.into()), "Status", 412),
            (Fault::Status(503, COMPLETE.into()), "Status", 503),
        ];
        for (field, value, cause) in [
            ("generation", json!("0"), "Codec"),
            ("size", json!((marker.len() + 1).to_string()), "Mismatch"),
            ("name", json!(private), "Mismatch"),
            ("bucket", json!(private), "Mismatch"),
            ("unexpected", json!(private), "Codec"),
        ] {
            let mut changed = reply.clone();
            changed[field] = value;
            scenarios.push((
                Fault::Reply {
                    suffix: COMPLETE.into(),
                    status: 200,
                    body: changed.to_string(),
                },
                cause,
                200,
            ));
        }
        for (fault, cause, status) in scenarios {
            let directory = bundle()?;
            let (endpoints, seen) = mock(fault)?;
            let error = upload_gcs(directory.path(), "example-backups", "app/x", &endpoints)
                .expect_err("a rejected terminal marker is not local completion");
            assert!(error.downcast_ref::<response::Refused>().is_some());
            assert!(
                error
                    .to_string()
                    .starts_with(&format!("offsite_Object_{cause} status=Some({status}) "))
            );
            for shown in [format!("{error:#}"), format!("{error:?}")] {
                assert!(!shown.contains(private));
                assert!(!shown.contains("app/x/COMPLETE"));
            }
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 7, "one token, five member ACKs, one marker");
            assert_eq!(seen[0].target, "/token");
            let uploads = &seen[1..];
            let names: Vec<_> = uploads.iter().map(|r| query(r, "name").unwrap()).collect();
            assert_eq!(
                names,
                [
                    "app/x/app.sqlite",
                    "app/x/artifacts/abc/artifact.json",
                    "app/x/artifacts/abc/web/app.css",
                    "app/x/backup.json",
                    "app/x/providers/notifications.sqlite",
                    "app/x/COMPLETE",
                ]
            );
            assert_eq!(uploads[5].body, marker);
            for upload in uploads {
                assert_eq!(upload.method, "POST");
                assert_eq!(query(upload, "ifGenerationMatch").as_deref(), Some("0"));
            }
            // No overwrite, retry or rollback is inferred. Remote members or
            // a marker may already exist even though the local result refuses.
        }
        Ok(())
    }

    #[test]
    fn manifest_replacement_during_an_earlier_upload_cannot_split_body_and_marker_digest()
    -> Result<()> {
        let directory = bundle()?;
        let path = directory.path().join("backup.json");
        let captured = fs::read(&path)?;
        let replacement = br#"{"format":9}"#.to_vec();
        assert_eq!(captured.len(), replacement.len());
        assert_ne!(captured, replacement);
        let (endpoints, seen) = mock(Fault::ReplaceMemberOnFirstObject {
            path: path.clone(),
            replacement: replacement.clone(),
        })?;
        upload_gcs(directory.path(), "example-backups", "app/x", &endpoints)?;
        assert_eq!(fs::read(&path)?, replacement, "actual server-side cut ran");
        let requests = seen.lock().unwrap();
        let manifest = requests
            .iter()
            .find(|request| query(request, "name").as_deref() == Some("app/x/backup.json"))
            .unwrap();
        assert_eq!(
            manifest.body, captured,
            "send the exact captured bytes, not the later pathname"
        );
        let marker = requests.last().unwrap();
        assert_eq!(query(marker, "name").as_deref(), Some("app/x/COMPLETE"));
        let marker: Value = serde_json::from_slice(&marker.body)?;
        assert_eq!(marker["backup_json_sha256"], day2::digest(&manifest.body));
        assert_ne!(marker["backup_json_sha256"], day2::digest(&replacement));
        Ok(())
    }

    #[test]
    fn reserved_complete_member_refuses_before_metadata_or_any_object_send() -> Result<()> {
        let directory = bundle()?;
        fs::write(directory.path().join(COMPLETE), b"stale synthetic marker")?;
        let (endpoints, seen) = mock(Fault::None)?;
        let error =
            upload_gcs(directory.path(), "example-backups", "app/x", &endpoints).unwrap_err();
        assert_eq!(error.to_string(), "offsite_complete_name");
        assert!(seen.lock().unwrap().is_empty());
        Ok(())
    }

    #[test]
    fn later_member_size_changes_leave_partial_objects_but_never_publish_complete() -> Result<()> {
        for replacement in [Vec::new(), b"grew after inventory".to_vec()] {
            let directory = bundle()?;
            let path = directory.path().join("artifacts/abc/artifact.json");
            assert_eq!(fs::read(&path)?, b"{}");
            assert_ne!(replacement.len(), 2);
            let (endpoints, seen) = mock(Fault::ReplaceMemberOnFirstObject {
                path: path.clone(),
                replacement: replacement.clone(),
            })?;
            let error =
                upload_gcs(directory.path(), "example-backups", "app/x", &endpoints).unwrap_err();
            assert_eq!(error.to_string(), "offsite_complete_mismatch");
            assert_eq!(fs::read(path)?, replacement, "the real server cut ran");
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 6, "one token plus five successful member sends");
            assert_eq!(seen[0].target, "/token");
            let uploads = &seen[1..];
            let names: Vec<_> = uploads.iter().map(|r| query(r, "name").unwrap()).collect();
            assert_eq!(
                names,
                [
                    "app/x/app.sqlite",
                    "app/x/artifacts/abc/artifact.json",
                    "app/x/artifacts/abc/web/app.css",
                    "app/x/backup.json",
                    "app/x/providers/notifications.sqlite",
                ]
            );
            assert_eq!(uploads[1].body, replacement);
            for request in uploads {
                assert_eq!(request.method, "POST");
                assert_eq!(query(request, "ifGenerationMatch").as_deref(), Some("0"));
            }
            // Exact closed mismatch comes after validating every member ACK.
            // No retry or COMPLETE is allowed after either shrink or growth.
            assert!(!names.iter().any(|name| name.ends_with("/COMPLETE")));
        }
        Ok(())
    }

    #[test]
    fn refuses_incomplete_bundles_bad_names_and_symlinks() -> Result<()> {
        let (endpoints, seen) = mock(Fault::None)?;
        let empty = tempfile::tempdir()?;
        assert!(upload_gcs(empty.path(), "example-backups", "app/x", &endpoints).is_err());
        let bundle = bundle()?;
        for prefix in ["", "/app", "app/", "app//x", "app x", "app/../x"] {
            assert!(upload_gcs(bundle.path(), "example-backups", prefix, &endpoints).is_err());
        }
        for bucket in ["gs://example", "a.b.c", "Example", "googbucket", "x"] {
            assert!(upload_gcs(bundle.path(), bucket, "app/x", &endpoints).is_err());
        }
        std::os::unix::fs::symlink("/etc/hostname", bundle.path().join("link"))?;
        assert!(upload_gcs(bundle.path(), "example-backups", "app/x", &endpoints).is_err());
        assert!(seen.lock().unwrap().is_empty());
        Ok(())
    }

    #[test]
    fn utc_stamps_are_calendar_correct() -> Result<()> {
        let at = |seconds| UNIX_EPOCH + Duration::from_secs(seconds);
        assert_eq!(utc_stamp(at(0))?, "19700101T000000Z");
        assert_eq!(utc_stamp(at(951_782_400))?, "20000229T000000Z");
        assert_eq!(utc_stamp(at(1_790_313_420))?, "20260925T051700Z");
        assert_eq!(utc_stamp(at(4_102_444_799))?, "20991231T235959Z");
        Ok(())
    }
}
