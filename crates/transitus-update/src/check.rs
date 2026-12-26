//! The update check: ask the release source (GitHub, then GitLab when GitHub is rate limiting,
//! answers with an error status or is unreachable) for the latest stable release, compare it with
//! the running version and, when it is newer, fetch the release manifest and its minisign
//! signature and verify them against the embedded release keys.
//!
//! A release whose signature does not verify is a check error, so the app never announces a
//! version (or shows release notes) that was not signed. The install step verifies again on its
//! own before downloading anything. The only request data is a plain `User-Agent` of product and
//! version, plus the media type and API version headers of the GitHub release request - no
//! identifiers, no telemetry.
//!
//! [`UpdateChecker::download_to`] is the package transfer the install step uses: resumable with
//! a `Range` request, capped at the signed size, with throttled progress reports and a cancel
//! flag ([`DownloadObserver`]). Resumed bytes are untrusted until the install step's final size
//! and SHA-256 check over the whole file.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use semver::{BuildMetadata, Version};
use serde::Deserialize;
use transitus_core::settings::{
    EffectiveSettings, LockedFields, MAX_UPDATE_CHECK_INTERVAL_HOURS,
    MIN_UPDATE_CHECK_INTERVAL_HOURS,
};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use url::Url;

use crate::manifest::{
    MANIFEST_ASSET_NAME, MAX_MANIFEST_BYTES, ManifestError, SIGNATURE_ASSET_NAME,
};
use crate::proxy::{ProxyAuthSource, ProxyError, ProxyPlan};
use crate::socks4::Socks4UserId;
use crate::verify::{MAX_SIGNATURE_BYTES, TrustedKeys, VerifiedManifest, VerifyError};

mod source;

pub use source::{GitHubReleases, ReleaseSource};
use source::{ReleaseEndpoint, ReleaseShape};

/// The GitLab release permalink (GitLab resolves `latest` to the newest release): the fallback
/// when GitHub is rate limiting, answers with an error status or is unreachable.
const OFFICIAL_GITLAB_LATEST_RELEASE_URL: &str =
    "https://gitlab.wobig.tech/api/v4/projects/applications%2Ftransitus/releases/permalink/latest";
const MAX_RELEASE_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_REDIRECTS: u32 = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Whole-transfer limit for a release asset (packages run to a few hundred MB).
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// A progress report is due after this many new bytes or [`PROGRESS_INTERVAL`], whichever
/// comes first.
const PROGRESS_BYTES: u64 = 256 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);
const DOWNLOAD_BUFFER_BYTES: usize = 64 * 1024;

/// What the app shell needs to know about update checking, taken from the effective settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateSettings {
    /// `false` when the admin policy turned update checks off: no request is ever made.
    pub enabled: bool,
    /// Time between background checks.
    pub interval: Duration,
    pub proxy: ProxyPlan,
    /// `false` when the user turned background checks off: no scheduled check runs, but a check
    /// the user starts still does (only `enabled = false` blocks every request). the update settings fills it
    /// from the user setting.
    pub background_checks: bool,
}

impl UpdateSettings {
    pub fn from_effective(effective: &EffectiveSettings, locked: &LockedFields) -> Self {
        let hours = effective.update_check_interval_hours.clamp(
            MIN_UPDATE_CHECK_INTERVAL_HOURS,
            MAX_UPDATE_CHECK_INTERVAL_HOURS,
        );
        Self {
            enabled: effective.updates_enabled,
            interval: Duration::from_secs(u64::from(hours) * 3600),
            proxy: ProxyPlan::from_settings(&effective.proxy, locked.proxy),
            background_checks: effective.background_checks,
        }
    }
}

/// How hard to retry when the server pushes back (429, 502, 503, 504).
///
/// Unauthenticated rate limits of the self-hosted GitLab instance are unverified, so this honors
/// `Retry-After` (seconds) when present, otherwise backs off exponentially, and gives up
/// instead of waiting longer than `max_delay`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total requests per URL, first try included.
    pub max_attempts: u32,
    /// Delay before the first retry; doubles on each further one.
    pub base_delay: Duration,
    /// Longest single wait; a `Retry-After` beyond it ends the check as rate limited.
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay: Duration::from_secs(2),
            max_delay: Duration::from_secs(60),
        }
    }
}

/// A release newer than the running build, with its manifest, whose minisign signature verified
/// against an embedded release key during the check. The install step verifies the signature
/// again itself before it downloads anything (defense in depth).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailableUpdate {
    pub version: Version,
    pub tag: String,
    /// The signed manifest; its version equals `version`.
    pub manifest: VerifiedManifest,
    /// The exact bytes the signature covers.
    pub manifest_bytes: Vec<u8>,
    pub manifest_url: Url,
    /// Where the minisign signature of `manifest_bytes` lives.
    pub signature_url: Url,
    /// Every release asset link that passed the source's link rule ([`GitHubReleases`] for GitHub,
    /// the release API's origin for GitLab), by asset name. Links
    /// failing it are dropped, so an asset missing here cannot be downloaded.
    pub asset_urls: BTreeMap<String, Url>,
    /// The release's web page (`html_url`, or `_links.self` of a GitLab release), kept only when
    /// it passes the same link rule as the assets. Unsigned display data: a link for the user,
    /// nothing more.
    pub release_page: Option<Url>,
}

impl AvailableUpdate {
    /// The download link of the release asset called `name`, if the release offers one.
    pub fn asset_url(&self, name: &str) -> Option<&Url> {
        self.asset_urls.get(name)
    }

    /// The release notes from the signed manifest (never the unsigned release
    /// description): plain text, cleaned and at most
    /// [`crate::MAX_RELEASE_NOTES_BYTES`]. Show them as plain text only - not markup, not links.
    pub fn release_notes(&self) -> Option<&str> {
        self.manifest.manifest().release_notes.as_deref()
    }

    /// The Markdown notes from the signed manifest, when it carries them: untrusted input for
    /// a renderer that restricts what it draws.
    pub fn release_notes_markdown(&self) -> Option<&str> {
        self.manifest.manifest().release_notes_markdown.as_deref()
    }
}

/// Outcome of one update check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateCheckResult {
    /// The newest stable release is not newer than the running build.
    UpToDate {
        latest: Version,
        /// When that release's manifest was signed. `None` when the manifest could not be
        /// fetched or its signed comment carries no time.
        signed_at: Option<SystemTime>,
    },
    /// A newer stable release exists; its manifest is unverified.
    Available(Box<AvailableUpdate>),
    /// The latest release is marked as a draft, pre-release or upcoming, so there is nothing to
    /// offer. Not an error. A source without any release answers 404, which is one.
    NoRelease,
    /// An admin policy turned update checks off; nothing was requested.
    Disabled,
    Error(UpdateCheckError),
}

/// Why a check failed. Messages carry no response content beyond short field names.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UpdateCheckError {
    #[error(transparent)]
    Proxy(#[from] ProxyError),
    #[error("could not reach the update server: {0}")]
    Network(String),
    #[error("the update server answered with HTTP status {0}")]
    HttpStatus(u16),
    #[error("the update server is rate limiting requests (retry after {retry_after:?})")]
    RateLimited { retry_after: Option<Duration> },
    #[error("the update server's response was larger than allowed")]
    ResponseTooLarge,
    #[error("could not store the download: {0}")]
    Storage(String),
    #[error("the release data is not valid: {0}")]
    InvalidRelease(String),
    #[error("the release tag `{0}` is not a version")]
    InvalidTag(String),
    #[error("the release has no `{0}` asset")]
    MissingAsset(&'static str),
    #[error("the `{0}` asset link is not an https link on the update server")]
    UntrustedAssetUrl(&'static str),
    #[error("the update server redirected to a link that is not trusted")]
    UntrustedRedirect,
    #[error(transparent)]
    InvalidManifest(#[from] ManifestError),
    /// The manifest signature did not verify against an embedded release key.
    #[error("the release is not trusted: {0}")]
    Untrusted(VerifyError),
    #[error("the manifest is for {manifest} but the release is {release}")]
    ManifestVersionMismatch { release: Version, manifest: Version },
    #[error("the download ended after {received} of {expected} bytes")]
    Incomplete { received: u64, expected: u64 },
}

impl UpdateCheckError {
    /// Whether the next release source may be asked instead: the server is rate limiting,
    /// unreachable or not serving the release (any error status, so also a deleted or private
    /// repository). A refusal about the data itself (untrusted, invalid) is never
    /// worked around by asking elsewhere.
    fn allows_fallback(&self) -> bool {
        matches!(
            self,
            Self::RateLimited { .. } | Self::Network(_) | Self::HttpStatus(400..=599)
        )
    }
}

impl From<VerifyError> for UpdateCheckError {
    /// A signed manifest that does not parse stays an invalid manifest; everything else about
    /// the signature makes the release untrusted.
    fn from(err: VerifyError) -> Self {
        match err {
            VerifyError::Manifest(err) => Self::InvalidManifest(err),
            other => Self::Untrusted(other),
        }
    }
}

/// How far a package download has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DownloadProgress {
    /// Bytes of the package on disk, including bytes kept from an earlier, resumed attempt.
    pub done: u64,
    /// The signed package size.
    pub total: u64,
}

type ProgressCallback = dyn Fn(DownloadProgress) + Send + Sync;

/// Progress reports and cancellation for a package download
/// ([`crate::UpdateInstaller::prepare_with`]).
///
/// Clones share the callback and the cancel flag, so the thread running the download can hold
/// one clone while another thread calls [`DownloadObserver::cancel`]. Progress is reported once
/// the server's answer is accepted (with the resumed offset), then after every 256 KiB or 250 ms,
/// whichever comes first, and at the end; within one download `done` never goes down. Cancel is
/// seen between reads: the download stops with [`crate::InstallError::Cancelled`] and keeps its
/// `.part` file for a later resume.
#[derive(Clone, Default)]
pub struct DownloadObserver {
    progress: Option<Arc<ProgressCallback>>,
    cancel: Arc<AtomicBool>,
}

impl DownloadObserver {
    /// No progress callback and a fresh cancel flag.
    pub fn new() -> Self {
        Self::default()
    }

    /// Calls `callback` with each progress report, on the downloading thread; keep it short.
    pub fn on_progress(
        mut self,
        callback: impl Fn(DownloadProgress) + Send + Sync + 'static,
    ) -> Self {
        self.progress = Some(Arc::new(callback));
        self
    }

    /// Uses `flag` as the cancel flag, for callers that already own one.
    pub fn with_cancel_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancel = flag;
        self
    }

    /// Asks the download to stop at its next read.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    /// The shared cancel flag (setting it is the same as [`Self::cancel`]).
    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }

    fn report(&self, progress: DownloadProgress) {
        if let Some(callback) = &self.progress {
            callback(progress);
        }
    }

    fn stop_if_cancelled(&self) -> Result<(), DownloadError> {
        if self.is_cancelled() {
            Err(DownloadError::Cancelled)
        } else {
            Ok(())
        }
    }
}

impl fmt::Debug for DownloadObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DownloadObserver")
            .field("progress", &self.progress.is_some())
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

/// Rate-limits progress reports for one download: the first and the final report always go
/// out, the ones between after [`PROGRESS_BYTES`] or [`PROGRESS_INTERVAL`].
struct ProgressThrottle<'a> {
    observer: &'a DownloadObserver,
    total: u64,
    reported: u64,
    reported_at: Instant,
}

impl<'a> ProgressThrottle<'a> {
    fn start(observer: &'a DownloadObserver, done: u64, total: u64) -> Self {
        observer.report(DownloadProgress { done, total });
        Self {
            observer,
            total,
            reported: done,
            reported_at: Instant::now(),
        }
    }

    fn advance(&mut self, done: u64) {
        let due = done == self.total
            || done - self.reported >= PROGRESS_BYTES
            || self.reported_at.elapsed() >= PROGRESS_INTERVAL;
        if due && done > self.reported {
            self.observer.report(DownloadProgress {
                done,
                total: self.total,
            });
            self.reported = done;
            self.reported_at = Instant::now();
        }
    }
}

/// Why [`UpdateChecker::download_to`] stopped, and so what becomes of the partial file.
#[derive(Debug)]
pub(crate) enum DownloadError {
    /// The observer's cancel flag was set; the bytes so far stay for a resume.
    Cancelled,
    /// The transfer broke off (network, server status, early end); the bytes so far stay for a
    /// resume. They are never trusted on their own: only the final hash over the whole file is.
    Interrupted(UpdateCheckError),
    /// The partial file is unusable (more bytes than signed, or it could not be written) and
    /// should be removed.
    Failed(UpdateCheckError),
}

impl DownloadError {
    fn interrupted(err: impl Into<UpdateCheckError>) -> Self {
        Self::Interrupted(err.into())
    }

    fn storage(err: &io::Error) -> Self {
        Self::Failed(UpdateCheckError::Storage(err.to_string()))
    }
}

/// How to treat a download response, decided from its status and `Content-Range` before any
/// body byte is written.
#[derive(Debug, PartialEq, Eq)]
enum BodyPlan {
    /// `206` continuing exactly at the resume offset of the signed-size file: append.
    Append,
    /// `200`: the whole file follows; drop what is on disk and write from zero.
    FromZero,
    /// `416`, or a `206` that does not continue the file as signed: drop the partial file and
    /// ask again without `Range`.
    Restart,
    Error(UpdateCheckError),
}

impl BodyPlan {
    fn decide(status: u16, content_range: Option<&str>, offset: u64, total: u64) -> Self {
        match status {
            200 => Self::FromZero,
            206 if offset > 0 => {
                let continues = content_range.and_then(parse_content_range).is_some_and(
                    |(first, last, size)| {
                        first == offset && size == total && last.checked_add(1) == Some(total)
                    },
                );
                if continues {
                    Self::Append
                } else {
                    Self::Restart
                }
            }
            416 if offset > 0 => Self::Restart,
            other => Self::Error(UpdateCheckError::HttpStatus(other)),
        }
    }
}

/// `bytes FIRST-LAST/SIZE` (RFC 9110 14.4) as numbers; `None` for anything else, including an
/// unknown (`*`) size.
pub(crate) fn parse_content_range(value: &str) -> Option<(u64, u64, u64)> {
    let range = value.trim().strip_prefix("bytes ")?;
    let (span, size) = range.split_once('/')?;
    let (first, last) = span.split_once('-')?;
    let number = |text: &str| {
        (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
            .then(|| text.parse::<u64>().ok())
            .flatten()
    };
    let (first, last, size) = (number(first)?, number(last)?, number(size)?);
    (first <= last && last < size).then_some((first, last, size))
}

/// Bytes already in `file`, the resume point.
fn file_len(file: &File) -> Result<u64, DownloadError> {
    file.metadata()
        .map(|metadata| metadata.len())
        .map_err(|err| DownloadError::storage(&err))
}

/// Empties `file` for a download from zero.
fn truncate(file: &mut File) -> Result<(), DownloadError> {
    file.set_len(0)
        .and_then(|()| file.seek(SeekFrom::Start(0)).map(|_| ()))
        .map_err(|err| DownloadError::storage(&err))
}

/// `true` when `candidate` is a stable release newer than `current`. Pre-release candidates are
/// never newer on the stable channel, whatever their precedence, and build metadata is ignored as
/// SemVer requires.
pub fn is_newer_stable(current: &Version, candidate: &Version) -> bool {
    let without_build = |version: &Version| Version {
        build: BuildMetadata::EMPTY,
        ..version.clone()
    };
    candidate.pre.is_empty() && without_build(candidate) > without_build(current)
}

/// A release manifest that passed its signature check, with where it came from.
struct SignedManifest {
    manifest: VerifiedManifest,
    manifest_bytes: Vec<u8>,
    manifest_url: Url,
    signature_url: Url,
}

/// The release JSON of GitLab.
#[derive(Deserialize)]
pub(crate) struct Release {
    tag_name: String,
    #[serde(default)]
    upcoming_release: bool,
    #[serde(default)]
    assets: ReleaseAssets,
    /// GitLab's `_links` object; only `self` (the release web page) is read, leniently.
    #[serde(default, rename = "_links")]
    links: Option<serde_json::Value>,
}

#[derive(Default, Deserialize)]
struct ReleaseAssets {
    #[serde(default)]
    links: Vec<AssetLink>,
}

#[derive(Deserialize)]
struct AssetLink {
    name: String,
    url: String,
}

/// The release JSON of GitHub (`GET /repos/{owner}/{repo}/releases/latest`).
#[derive(Deserialize)]
pub(crate) struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
}

/// What a check needs from either release JSON.
struct ReleaseInfo {
    tag_name: String,
    /// `false` for a draft, a pre-release or an upcoming release.
    published: bool,
    assets: Vec<AssetLink>,
    page: Option<String>,
}

impl ReleaseInfo {
    fn parse(shape: ReleaseShape, body: &[u8]) -> Result<Self, UpdateCheckError> {
        let invalid = |err: serde_json::Error| UpdateCheckError::InvalidRelease(err.to_string());
        Ok(match shape {
            ReleaseShape::GitLab => serde_json::from_slice::<Release>(body)
                .map_err(invalid)?
                .into(),
            ReleaseShape::GitHub => serde_json::from_slice::<GitHubRelease>(body)
                .map_err(invalid)?
                .into(),
        })
    }
}

impl From<Release> for ReleaseInfo {
    fn from(release: Release) -> Self {
        let page = release
            .links
            .as_ref()
            .and_then(|links| links.get("self")?.as_str())
            .map(str::to_owned);
        Self {
            tag_name: release.tag_name,
            published: !release.upcoming_release,
            assets: release.assets.links,
            page,
        }
    }
}

impl From<GitHubRelease> for ReleaseInfo {
    fn from(release: GitHubRelease) -> Self {
        Self {
            tag_name: release.tag_name,
            published: !(release.draft || release.prerelease),
            assets: release
                .assets
                .into_iter()
                .map(|asset| AssetLink {
                    name: asset.name,
                    url: asset.browser_download_url,
                })
                .collect(),
            page: release.html_url,
        }
    }
}

struct Response {
    status: u16,
    body: Vec<u8>,
}

/// Checks the release server for updates.
pub struct UpdateChecker {
    current: Version,
    settings: UpdateSettings,
    source: ReleaseSource,
    retry: RetryPolicy,
    keys: TrustedKeys,
    proxy_auth: Option<Arc<dyn ProxyAuthSource>>,
}

impl UpdateChecker {
    /// `current` is the running build's version. Manifests are verified against the release
    /// keys embedded in this build (in an e2e hooks build: the release source and the test key
    /// instead, see [`crate::e2e`]).
    pub fn new(current: Version, settings: UpdateSettings) -> Self {
        Self {
            current,
            settings,
            source: ReleaseSource::for_build(),
            retry: RetryPolicy::default(),
            keys: TrustedKeys::for_build(),
            proxy_auth: None,
        }
    }

    pub fn with_retry_policy(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// Where a custom proxy's credential is resolved, each time a request is prepared.
    pub fn with_proxy_auth(mut self, source: Option<Arc<dyn ProxyAuthSource>>) -> Self {
        self.proxy_auth = source;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_source(mut self, source: ReleaseSource) -> Self {
        self.source = source;
        self
    }

    /// Test seam: throwaway keys in place of the release keys. Production code cannot reach it.
    #[cfg(test)]
    pub(crate) fn with_trusted_keys(mut self, keys: TrustedKeys) -> Self {
        self.keys = keys;
        self
    }

    pub fn settings(&self) -> &UpdateSettings {
        &self.settings
    }

    /// The running build's version every candidate is compared with.
    pub fn current_version(&self) -> &Version {
        &self.current
    }

    /// Runs one check now, blocking while it talks to the server. Make no request when the admin
    /// policy disabled updates.
    pub fn check_now(&self) -> UpdateCheckResult {
        if !self.settings.enabled {
            return UpdateCheckResult::Disabled;
        }
        match self.check() {
            Ok(result) => result,
            Err(err) => {
                tracing::warn!(error = %err, "update check failed");
                UpdateCheckResult::Error(err)
            }
        }
    }

    /// Asks the endpoints in order; the next one is asked only when the previous one is rate
    /// limiting, answers with an error status or is unreachable (a bad answer ends the check).
    /// When none can name a release, the last one's error is the result.
    fn check(&self) -> Result<UpdateCheckResult, UpdateCheckError> {
        let agent = self.build_agent(REQUEST_TIMEOUT)?;
        let endpoints = self.source.endpoints();
        let mut result = Err(UpdateCheckError::Network("no release source".into()));
        for (index, endpoint) in endpoints.iter().enumerate() {
            result = self.check_endpoint(&agent, endpoint);
            let more = index + 1 < endpoints.len();
            match &result {
                Err(err) if more && err.allows_fallback() => {
                    tracing::warn!(error = %err, "release source unavailable, trying the next one");
                }
                _ => break,
            }
        }
        result
    }

    fn check_endpoint(
        &self,
        agent: &ureq::Agent,
        endpoint: &ReleaseEndpoint,
    ) -> Result<UpdateCheckResult, UpdateCheckError> {
        let headers: &[(&str, &str)] = match endpoint.shape() {
            ReleaseShape::GitHub => &[
                ("Accept", GitHubReleases::ACCEPT),
                ("X-GitHub-Api-Version", GitHubReleases::API_VERSION),
            ],
            ReleaseShape::GitLab => &[],
        };
        let response = self.get(
            agent,
            endpoint.url().as_str(),
            MAX_RELEASE_JSON_BYTES,
            headers,
        )?;
        match response.status {
            200 => {}
            status => return Err(UpdateCheckError::HttpStatus(status)),
        }
        let release = ReleaseInfo::parse(endpoint.shape(), &response.body)?;
        if !release.published {
            return Ok(UpdateCheckResult::NoRelease);
        }

        let tag = release.tag_name.clone();
        let version = Version::parse(tag.strip_prefix('v').unwrap_or(&tag))
            .map_err(|_| UpdateCheckError::InvalidTag(tag.chars().take(64).collect()))?;
        if !is_newer_stable(&self.current, &version) {
            // The signing time shows whether "up to date" is only a release server that stopped
            // publishing. A server that cannot deliver the manifest does not turn the answer
            // into an error, but a manifest that fails its signature does.
            let signed_at = match self.signed_manifest(agent, endpoint, &release, &version) {
                Ok(signed) => signed.manifest.signed_at(),
                Err(
                    err @ (UpdateCheckError::Untrusted(_)
                    | UpdateCheckError::ManifestVersionMismatch { .. }),
                ) => return Err(err),
                Err(err) => {
                    tracing::debug!(error = %err, "the signing time of the latest release is unknown");
                    None
                }
            };
            return Ok(UpdateCheckResult::UpToDate {
                latest: version,
                signed_at,
            });
        }

        let SignedManifest {
            manifest,
            manifest_bytes,
            manifest_url,
            signature_url,
        } = self.signed_manifest(agent, endpoint, &release, &version)?;
        let allow_http = self.source.allow_http();
        let release_page = release
            .page
            .as_deref()
            .and_then(|link| endpoint.accept_release_page(link, allow_http));

        let asset_urls = release
            .assets
            .iter()
            .filter_map(|link| {
                let url = endpoint.accept_asset(&link.url, allow_http)?;
                Some((link.name.clone(), url))
            })
            .collect();

        Ok(UpdateCheckResult::Available(Box::new(AvailableUpdate {
            version,
            tag,
            manifest,
            manifest_bytes,
            manifest_url,
            signature_url,
            asset_urls,
            release_page,
        })))
    }

    /// Fetches the release manifest and its signature and verifies them against the release keys;
    /// the manifest must be for `version`, the release's tag.
    fn signed_manifest(
        &self,
        agent: &ureq::Agent,
        endpoint: &ReleaseEndpoint,
        release: &ReleaseInfo,
        version: &Version,
    ) -> Result<SignedManifest, UpdateCheckError> {
        let manifest_url = self.asset_url(endpoint, release, MANIFEST_ASSET_NAME)?;
        let signature_url = self.asset_url(endpoint, release, SIGNATURE_ASSET_NAME)?;

        let response = self.get(agent, manifest_url.as_str(), MAX_MANIFEST_BYTES, &[])?;
        if response.status != 200 {
            return Err(UpdateCheckError::HttpStatus(response.status));
        }
        let manifest_bytes = response.body;
        let signature = self.get(agent, signature_url.as_str(), MAX_SIGNATURE_BYTES, &[])?;
        if signature.status != 200 {
            return Err(UpdateCheckError::HttpStatus(signature.status));
        }
        // The signature is checked before any manifest field is read.
        let manifest = self
            .keys
            .verify_manifest(&manifest_bytes, &signature.body)?;
        if manifest.version() != version {
            return Err(UpdateCheckError::ManifestVersionMismatch {
                release: version.clone(),
                manifest: manifest.version().clone(),
            });
        }
        Ok(SignedManifest {
            manifest,
            manifest_bytes,
            manifest_url,
            signature_url,
        })
    }

    /// The link of the asset called `name`, found by exact name in the release's asset list.
    fn asset_url(
        &self,
        endpoint: &ReleaseEndpoint,
        release: &ReleaseInfo,
        name: &'static str,
    ) -> Result<Url, UpdateCheckError> {
        let link = release
            .assets
            .iter()
            .find(|link| link.name == name)
            .ok_or(UpdateCheckError::MissingAsset(name))?;
        endpoint
            .accept_asset(&link.url, self.source.allow_http())
            .ok_or(UpdateCheckError::UntrustedAssetUrl(name))
    }

    /// Fetches a small release file (the signature) on the check agent, refusing more than
    /// `max_bytes`. Anything but 200 is an error.
    pub(crate) fn fetch_small(
        &self,
        url: &Url,
        max_bytes: usize,
    ) -> Result<Vec<u8>, UpdateCheckError> {
        let agent = self.build_agent(REQUEST_TIMEOUT)?;
        let response = self.get(&agent, url.as_str(), max_bytes, &[])?;
        match response.status {
            200 => Ok(response.body),
            status => Err(UpdateCheckError::HttpStatus(status)),
        }
    }

    /// Downloads a release asset of the signed size `total` into `file` (the `.part` file),
    /// with the same TLS, proxy and retry handling as the check but a download-sized timeout.
    ///
    /// Bytes already in `file` are resumed with `Range: bytes={len}-`; only a `206` whose
    /// `Content-Range` starts at `len` and totals exactly `total` is appended. A `200` rewrites
    /// the file from zero; a `416` or any other mismatch empties it and asks once more without
    /// `Range`. A file already longer than `total` is emptied first; one exactly `total` long is
    /// left for the caller's hash check without a request. More than `total` bytes in all fail
    /// with [`UpdateCheckError::ResponseTooLarge`]. Nothing here is a trust decision: the
    /// caller checks size and SHA-256 of the whole file afterwards.
    pub(crate) fn download_to(
        &self,
        url: &Url,
        file: &mut File,
        total: u64,
        observer: &DownloadObserver,
    ) -> Result<(), DownloadError> {
        let mut offset = file_len(file)?;
        if offset > total {
            truncate(file)?;
            offset = 0;
        }
        if offset == total && total > 0 {
            return Ok(());
        }
        let agent = self
            .build_agent(DOWNLOAD_TIMEOUT)
            .map_err(DownloadError::interrupted)?;

        let mut restarted = false;
        loop {
            observer.stop_if_cancelled()?;
            let range = (offset > 0).then_some(offset);
            let response = self
                .send(&agent, url.as_str(), range, &[])
                .map_err(DownloadError::interrupted)?;
            let status = response.status().as_u16();
            let content_range = response
                .headers()
                .get("content-range")
                .and_then(|value| value.to_str().ok());
            match BodyPlan::decide(status, content_range, offset, total) {
                BodyPlan::Append => {
                    file.seek(SeekFrom::Start(offset))
                        .map_err(|err| DownloadError::storage(&err))?;
                }
                BodyPlan::FromZero => {
                    if offset > 0 {
                        tracing::debug!(status, "the server ignored the range; downloading again");
                    }
                    truncate(file)?;
                    offset = 0;
                }
                BodyPlan::Restart if !restarted => {
                    tracing::debug!(
                        status,
                        "the partial download cannot be resumed; starting over"
                    );
                    truncate(file)?;
                    offset = 0;
                    restarted = true;
                    continue;
                }
                BodyPlan::Restart => {
                    return Err(DownloadError::Failed(UpdateCheckError::HttpStatus(status)));
                }
                BodyPlan::Error(err) => return Err(DownloadError::Interrupted(err)),
            }
            return Self::stream_body(response, file, offset, total, observer);
        }
    }

    /// Appends the response body to `file` from `offset`, reading at most the bytes still
    /// missing (plus one, so an oversized body is detected rather than cut), reporting progress
    /// and stopping when cancelled.
    fn stream_body(
        response: ureq::http::Response<ureq::Body>,
        file: &mut File,
        offset: u64,
        total: u64,
        observer: &DownloadObserver,
    ) -> Result<(), DownloadError> {
        let remaining = total - offset;
        let mut reader = response
            .into_body()
            .into_reader()
            .take(remaining.saturating_add(1));
        let mut buffer = vec![0u8; DOWNLOAD_BUFFER_BYTES];
        let mut written = 0u64;
        let mut progress = ProgressThrottle::start(observer, offset, total);
        loop {
            observer.stop_if_cancelled()?;
            let read = match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(DownloadError::Interrupted(UpdateCheckError::Network(
                        err.to_string(),
                    )));
                }
            };
            written += read as u64;
            if written > remaining {
                return Err(DownloadError::Failed(UpdateCheckError::ResponseTooLarge));
            }
            file.write_all(&buffer[..read])
                .map_err(|err| DownloadError::storage(&err))?;
            progress.advance(offset + written);
        }
        if written < remaining {
            return Err(DownloadError::Interrupted(UpdateCheckError::Incomplete {
                received: offset + written,
                expected: total,
            }));
        }
        Ok(())
    }

    // rustls deprecates its `ring` provider constructor because `ring` has no post-quantum key
    // exchange; `ring` stays the provider here as on the other TLS legs (aws-lc-sys carries the
    // OpenSSL license, which `deny.toml` does not allow).
    #[allow(deprecated)]
    fn build_agent(&self, timeout: Duration) -> Result<ureq::Agent, UpdateCheckError> {
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        let builder = ureq::Agent::config_builder()
            .https_only(!self.source.allow_http())
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(timeout))
            .user_agent(format!("Transitus/{}", self.current))
            .tls_config(tls);
        let mut socks4_user_id = false;
        let builder = if self.source.direct() {
            // The loopback server of an e2e hooks build is never reached through a proxy.
            builder.proxy(None)
        } else {
            match self
                .settings
                .proxy
                .explicit_proxy(self.proxy_auth.as_deref())?
            {
                Some(proxy) => {
                    socks4_user_id = Socks4UserId::serves(&proxy);
                    builder.proxy(Some(proxy))
                }
                // Only test sources are plain http; they must not depend on the machine's proxy.
                None if self.source.allow_http() => builder.proxy(None),
                None => builder,
            }
        };
        let config = builder.build();
        Ok(if socks4_user_id {
            Socks4UserId::agent(config)
        } else {
            config.new_agent()
        })
    }

    /// GET with bounded retry on server pushback, reading at most `max_body` bytes.
    fn get(
        &self,
        agent: &ureq::Agent,
        url: &str,
        max_body: usize,
        headers: &[(&str, &str)],
    ) -> Result<Response, UpdateCheckError> {
        let response = self.send(agent, url, None, headers)?;
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .with_config()
            .limit(max_body as u64)
            .read_to_vec()
            .map_err(|err| match err {
                ureq::Error::BodyExceedsLimit(_) => UpdateCheckError::ResponseTooLarge,
                other => UpdateCheckError::Network(other.to_string()),
            })?;
        Ok(Response { status, body })
    }

    /// Sends a GET (from byte `range_from` on, when given) and follows redirects by hand, so
    /// every hop is checked by [`ReleaseSource::accept_redirect`] before it is requested.
    fn send(
        &self,
        agent: &ureq::Agent,
        url: &str,
        range_from: Option<u64>,
        headers: &[(&str, &str)],
    ) -> Result<ureq::http::Response<ureq::Body>, UpdateCheckError> {
        let mut current =
            Url::parse(url).map_err(|err| UpdateCheckError::Network(err.to_string()))?;
        for _ in 0..=MAX_REDIRECTS {
            let response = self.send_hop(agent, current.as_str(), range_from, headers)?;
            if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                return Ok(response);
            }
            let Some(location) = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
            else {
                return Ok(response);
            };
            let next = current
                .join(location)
                .map_err(|_| UpdateCheckError::UntrustedRedirect)?;
            if !self.source.accept_redirect(&current, &next) {
                return Err(UpdateCheckError::UntrustedRedirect);
            }
            current = next;
        }
        Err(UpdateCheckError::Network("too many redirects".into()))
    }

    /// One request, retried on server pushback; returns the first other response. Transport
    /// failures are not retried: they mean the server is unreachable, and the next scheduled
    /// check tries again.
    fn send_hop(
        &self,
        agent: &ureq::Agent,
        url: &str,
        range_from: Option<u64>,
        headers: &[(&str, &str)],
    ) -> Result<ureq::http::Response<ureq::Body>, UpdateCheckError> {
        let max_attempts = self.retry.max_attempts.max(1);
        let mut attempt = 1;
        loop {
            let mut request = agent.get(url);
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            if let Some(from) = range_from {
                request = request.header("Range", format!("bytes={from}-"));
            }
            let response = request
                .call()
                .map_err(|err| UpdateCheckError::Network(err.to_string()))?;
            let status = response.status().as_u16();

            if let Some(limit) = ApiRateLimit::of(&response) {
                return Err(UpdateCheckError::RateLimited {
                    retry_after: limit.wait(),
                });
            }
            if matches!(status, 429 | 502 | 503 | 504) {
                let retry_after = retry_after(&response);
                let delay = retry_after.unwrap_or_else(|| {
                    self.retry
                        .base_delay
                        .saturating_mul(1 << (attempt - 1).min(16))
                });
                let giving_up = attempt >= max_attempts || delay > self.retry.max_delay;
                if giving_up {
                    return Err(match status {
                        429 | 503 => UpdateCheckError::RateLimited { retry_after },
                        other => UpdateCheckError::HttpStatus(other),
                    });
                }
                tracing::debug!(
                    status,
                    ?delay,
                    attempt,
                    "update server pushed back, retrying"
                );
                std::thread::sleep(delay);
                attempt += 1;
                continue;
            }
            return Ok(response);
        }
    }
}

impl fmt::Debug for UpdateChecker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateChecker")
            .field("current", &self.current)
            .field("settings", &self.settings)
            .field("proxy_auth", &self.proxy_auth.is_some())
            .finish_non_exhaustive()
    }
}

/// `Retry-After` in its delay-seconds form; the HTTP-date form is ignored (backoff applies).
fn retry_after(response: &ureq::http::Response<ureq::Body>) -> Option<Duration> {
    let seconds = response
        .headers()
        .get("retry-after")?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some(Duration::from_secs(seconds))
}

/// The GitHub API's way of saying "later": `403` or `429` with `x-ratelimit-remaining: 0`, or a
/// `403` carrying `Retry-After` (secondary limit). Waiting is pointless within one check, so it
/// is reported as rate limited without a retry.
struct ApiRateLimit {
    wait: Option<Duration>,
}

impl ApiRateLimit {
    fn of(response: &ureq::http::Response<ureq::Body>) -> Option<Self> {
        let status = response.status().as_u16();
        let header = |name: &str| response.headers().get(name)?.to_str().ok().map(str::trim);
        let exhausted = header("x-ratelimit-remaining") == Some("0");
        let limited = match status {
            429 => exhausted,
            403 => exhausted || header("retry-after").is_some(),
            _ => false,
        };
        limited.then(|| Self {
            wait: retry_after(response).or_else(|| {
                let reset = header("x-ratelimit-reset")?.parse::<u64>().ok()?;
                (SystemTime::UNIX_EPOCH + Duration::from_secs(reset))
                    .duration_since(SystemTime::now())
                    .ok()
            }),
        })
    }

    fn wait(&self) -> Option<Duration> {
        self.wait
    }
}

#[cfg(test)]
mod tests;
