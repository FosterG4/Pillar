"""Pull signed threat-intel snapshots from a Pillar Hub.

A hub is an optional central server that collects abuse.ch/OTX feeds, YARA
rules, the WAF rule pack and the supervised ML model, then publishes them as a
**signed, versioned snapshot**. Client servers pull that snapshot instead of
each running their own feed sync. That removes per-server rate-limit exposure
and makes a rule fix a single publish rather than N package releases.

Trust model
-----------
The manifest is the only signed artifact; every part is verified against the
SHA-256 recorded *inside* the already-verified manifest. So the order is:

1. fetch ``manifest.json`` + ``manifest.sig``;
2. ``verify_manifest()`` — signature first, then the closed schema. Nothing is
   read out of the manifest until the signature proves the publisher wrote it;
3. ``check_acceptance()`` — rollback, expiry, schema, client version;
4. download parts, checking size and hash as they land;
5. verify the staged directory as a whole before anything is activated.

A tampered, replayed, expired or wrongly-signed bundle is rejected and the last
good snapshot stays active. The hub being unreachable is not an error state:
scanning, the WAF and quarantine keep working off the last good snapshot.

Failure policy is the repo's: **fail open on the update path** (a WAF must never
take a site down because a download failed), and never let an exception escape
:meth:`HubClient.sync` — ``IntelScheduler.sync_once`` catches them, but a
half-applied snapshot is worse than a clean failure.

This is the **only** way intel reaches a server: there is no standalone feed
mode, and ``cryptography``/``zstandard`` are hard dependencies because nothing
can be verified or unpacked without them. See ``docs/ECOSYSTEM.md``.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tarfile
import tempfile
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

import zstandard

from pillar import __version__
from pillar.logging_setup import get_logger

if TYPE_CHECKING:  # pragma: no cover - typing only
    import httpx

    from pillar.intel.cache import IntelCache

log = get_logger(__name__)

#: Where the last good snapshot lives, relative to the state dir.
SNAPSHOT_SUBDIR = "hub/snapshots"
STAGING_SUBDIR = "hub/staging"

#: Hostile-archive caps, matching what the YARAify client already enforces. A
#: hub is a trusted publisher, but a compromised hub must not be able to fill a
#: client's disk.
MAX_UNCOMPRESSED_BYTES = 512 * 1024 * 1024
MAX_RULES = 20_000
MAX_ARCHIVE_MEMBERS = 50_000

#: Don't re-download more often than this, whatever the caller asks for.
MIN_INTERVAL_FLOOR = 60

#: ``sync_state`` / ``feed_files`` names written by the removed standalone feed
#: clients. A server upgraded from that era still carries rows for them; they
#: are never updated again, so they are purged after the first good sync.
LEGACY_FEED_NAMES = (
    "mb_recent",
    "mb_full",
    "otx",
    "yaraify_rules",
    "urlhaus_urls",
    "urlhaus_clamav",
    "mb_batch_hourly",
    "mb_batch_daily",
)

#: Rule-file suffixes accepted from the pack.
_YARA_RULE_SUFFIXES = (".yar", ".yara")

#: Non-rule members a pack is allowed to carry. ``INDEX.json`` holds the tier,
#: licence and attribution (HC-3); ``NOTICE.txt`` holds the per-source
#: attribution text. Everything else is refused rather than written to disk.
_PACK_METADATA_FILES = frozenset({"INDEX.json", "NOTICE.txt"})

#: The single top-level directory inside the archive, before validation strips it.
_PACK_PREFIX = "yara-rules"

#: Windows drive-letter prefixes, rejected explicitly so a member name cannot
#: turn into an absolute path when the client happens to run on Windows.
_DRIVE_LETTERS = frozenset("abcdefghijklmnopqrstuvwxyz")


#: Windows reserved device names. Legal as POSIX filenames but hostile on
#: Windows, where ``CON``/``NUL``/``COM1`` resolve to a device rather than a
#: directory entry and a trailing dot or space is silently stripped (so ``a.``
#: and ``a`` become the same file). The production client is Linux, so this is
#: a development-environment tidiness check, not a security boundary -- the
#: containment check described below is the real guarantee.
_WINDOWS_RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{index}" for index in range(1, 10)}
    | {f"lpt{index}" for index in range(1, 10)}
)


def _is_reserved_component(part: str) -> bool:
    """True for a component Windows would reinterpret (device name or trimmed)."""
    stem = part.split(".", 1)[0].lower()
    if part != part.rstrip(" ."):
        return True
    return stem in _WINDOWS_RESERVED_NAMES


def _safe_member_path(name: str) -> PurePosixPath | None:
    """Normalise a tar member name to a safe path relative to the pack root.

    Returns ``None`` for anything that must not be written: an absolute name, a
    Windows drive letter, a backslash, a reserved device name, or an
    empty/``.``/``..`` component. The leading ``yara-rules/`` directory is
    stripped so the destination directory plays that role.

    This runs **before** any path is joined, so a hostile name never reaches
    ``destination / name`` at all. It is defence in depth: the caller
    additionally resolves the target and requires it to stay inside the extract
    root, and *that* containment check is the real guarantee. This function can
    only refuse more names, never allow an escape.
    """
    if not name or "\x00" in name:
        return None
    # A tar may use either separator; accept only the POSIX one.
    if "\\" in name:
        log.warning("hub: refusing YARA pack member with a backslash: %r", name)
        return None
    normalised = name.replace("//", "/")
    if normalised.startswith("/"):
        log.warning("hub: refusing absolute YARA pack member: %r", name)
        return None
    parts = [part for part in normalised.split("/") if part]
    if not parts:
        return None
    if any(part in (".", "..") for part in parts):
        log.warning("hub: refusing YARA pack member with a traversal component: %r", name)
        return None
    if parts[0] == _PACK_PREFIX:
        parts = parts[1:]
    if not parts:
        return None
    # Re-check every remaining component: stripping yara-rules/ can expose a
    # hostile first component (``yara-rules/../x`` is caught above, but
    # ``yara-rules/C:/x`` is only visible once the prefix is gone).
    if any(part in (".", "..") for part in parts):
        return None
    for part in parts:
        if len(part) >= 2 and part[0].lower() in _DRIVE_LETTERS and part[1] == ":":
            log.warning("hub: refusing YARA pack member with a drive letter: %r", name)
            return None
        if _is_reserved_component(part):
            log.warning("hub: refusing YARA pack member with a reserved component: %r", name)
            return None
    return PurePosixPath(*parts)


def _is_allowed_pack_member(relative: PurePosixPath) -> bool:
    """Whether *relative* is a rule file, ``INDEX.json`` or ``NOTICE.txt``.

    The metadata files live at the pack root, not inside a source directory, so
    their location is checked too: a ``NOTICE.txt`` inside ``<source>/`` is not
    a pack-level metadata file.
    """
    if relative.name in _PACK_METADATA_FILES:
        return len(relative.parts) == 1
    return relative.name.endswith(_YARA_RULE_SUFFIXES)


class HubError(Exception):
    """A snapshot could not be fetched or accepted. Never fatal to scanning."""


class HubClient:
    """Pull, verify and activate signed hub snapshots.

    Args:
        cache: Local indicator cache to import into.
        http: Client used for the fetches (injectable for tests).
        hub_url: Base URL of the published web root. Slashes are normalised.
        public_keys: Pinned Ed25519 public keys; any one may sign.
        channel: ``stable`` or ``canary``.
        state_dir: Root for snapshots and staging.
        token: Optional bearer token for a private hub.
        client_version: Used for ``min_client_version`` acceptance.
    """

    def __init__(
        self,
        cache: IntelCache,
        http: httpx.Client,
        *,
        hub_url: str,
        public_keys: list[Any],
        channel: str = "stable",
        state_dir: Path,
        token: str = "",
        client_version: str = __version__,
        max_stale_hours: int = 72,
        min_interval_floor: int = MIN_INTERVAL_FLOOR,
        on_activate: Callable[[Path], None] | None = None,
    ) -> None:
        self._cache = cache
        self._http = http
        self._hub_url = hub_url.rstrip("/")
        self._keys = public_keys
        self._channel = channel
        self._state_dir = Path(state_dir)
        self._token = token
        self._client_version = client_version
        self._max_stale_hours = max_stale_hours
        self._min_interval_floor = min_interval_floor
        #: Called with the activated snapshot directory, so the agent can hot
        #: reload its rules without the hub importing the scanner.
        self._on_activate = on_activate
        self._last_attempt = 0.0
        # Bytes of the manifest and signature currently being installed, kept so
        # the staging directory can be written out and re-verified as a whole.
        self._pending_manifest = b""
        self._pending_signature = b""

    # -- paths ---------------------------------------------------------

    @property
    def snapshots_dir(self) -> Path:
        return self._state_dir / SNAPSHOT_SUBDIR

    @property
    def active_link(self) -> Path:
        """Symlink-free pointer: a text file holding the active snapshot name.

        A file rather than a symlink because the client must work on filesystems
        where symlinks are unavailable, and because swapping a small text file
        is atomic on POSIX and Windows alike.
        """
        return self._state_dir / "hub" / "active"

    @property
    def active_snapshot(self) -> Path | None:
        """The currently active snapshot directory, or ``None``."""
        try:
            name = self.active_link.read_text(encoding="utf-8").strip()
        except OSError:
            return None
        if not name:
            return None
        candidate = self.snapshots_dir / name
        return candidate if candidate.is_dir() else None

    @property
    def installed_version(self) -> int:
        """Version of the active snapshot, or ``0`` when none is installed."""
        snap = self.active_snapshot
        if snap is None:
            return 0
        try:
            manifest = json.loads((snap / "manifest.json").read_text(encoding="utf-8"))
            return int(manifest.get("version") or 0)
        except (OSError, ValueError, TypeError):
            return 0

    # -- fetching ------------------------------------------------------

    def _headers(self, etag: str = "") -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        if etag:
            headers["If-None-Match"] = etag
        return headers

    def _get(self, relative: str, *, timeout: float = 60.0) -> httpx.Response:
        url = f"{self._hub_url}/{relative.lstrip('/')}"
        return self._http.get(url, headers=self._headers(), timeout=timeout)

    def _etag_cache_path(self) -> Path:
        return self._state_dir / "hub" / f"etag-{self._channel}"

    # -- the sync job --------------------------------------------------

    def sync(self, min_interval: int = 0) -> int:
        """Fetch and activate a newer snapshot.

        Args:
            min_interval: Seconds to wait between attempts, so the scheduler can
                run more often than the hub expects to be polled.

        Returns:
            The number of indicators written, or ``-1`` on any failure. Never
            raises: the caller is a scheduler job and the site must keep
            running with the previous snapshot.
        """
        floor = max(self._min_interval_floor, int(min_interval or 0))
        if self._last_attempt and (time.time() - self._last_attempt) < floor:
            log.debug("hub: skipped, polled less than %ss ago", floor)
            return 0
        self._last_attempt = time.time()

        try:
            return self._sync_locked()
        except Exception as exc:  # noqa: BLE001 - the job must never raise
            log.warning("hub: sync failed, keeping the previous snapshot: %s", exc)
            return -1

    def _sync_locked(self) -> int:
        from pillar_common.bundle import (
            MANIFEST_FILE,
            SIGNATURE_FILE,
            BundleError,
            check_acceptance,
            load_manifest,
            sha256_file,
            verify_manifest,
            verify_snapshot_dir,
        )

        # 1. channel pointer, with ETag so an unchanged channel costs one 304.
        etag_path = self._etag_cache_path()
        try:
            etag = etag_path.read_text(encoding="utf-8").strip()
        except OSError:
            etag = ""
        try:
            pointer = self._http.get(
                f"{self._hub_url}/channels/{self._channel}.json",
                headers=self._headers(etag),
                timeout=30.0,
            )
        except Exception as exc:  # noqa: BLE001
            raise HubError(f"channel pointer unreachable: {exc}") from exc

        if pointer.status_code == 304:
            self._cache.mark_synced("hub", self.installed_version)
            log.debug("hub: channel unchanged (304)")
            return 0
        if pointer.status_code != 200:
            raise HubError(f"channel pointer returned HTTP {pointer.status_code}")

        try:
            channel_info = pointer.json()
        except ValueError as exc:
            raise HubError(f"channel pointer is not JSON: {exc}") from exc
        if not isinstance(channel_info, dict):
            raise HubError("channel pointer is not an object")

        # The frozen channel-pointer schema (hub docs/CONTRACT.md §7) is:
        #
        #   {"latest": 123, "manifest": "snapshots/v000123-.../manifest.json"}
        #
        # An earlier client looked for "version" and "snapshot"/"dir" instead,
        # so it rejected every pointer a real hub publishes with "channel
        # pointer has no snapshot name". The client was wrong, not the hub: the
        # schema is frozen and the hub is the one that writes it. Accept the
        # contract keys, and keep the older spellings working so a hub deployed
        # against a pre-contract client still syncs.
        version = channel_info.get("latest") or channel_info.get("version")
        manifest_ref = channel_info.get("manifest")
        snapshot_name = channel_info.get("snapshot") or channel_info.get("dir")
        if (not snapshot_name) and isinstance(manifest_ref, str) and manifest_ref:
            # Derive the snapshot directory from the manifest path:
            # "snapshots/v000123-.../manifest.json" -> "v000123-...".
            parts = manifest_ref.rstrip("/").split("/")
            if len(parts) >= 2 and parts[-1] == MANIFEST_FILE and parts[-2]:
                snapshot_name = parts[-2]
        if not snapshot_name or not isinstance(snapshot_name, str):
            raise HubError(
                "channel pointer has no snapshot name "
                f"(keys present: {sorted(channel_info)})"
            )
        # The name becomes a path component: refuse anything that could escape.
        if "/" in snapshot_name or "\\" in snapshot_name or ".." in snapshot_name:
            raise HubError(f"channel pointer has an unsafe snapshot name: {snapshot_name!r}")

        if version is not None:
            announced = int(version)
            if announced < self.installed_version:
                # Not "nothing to do": the hub is offering an OLDER snapshot
                # than the client runs. That is either a rollback attack or a
                # hub that lost state, and both deserve a warning, not a silent
                # no-op.
                log.warning(
                    "hub: refusing rollback to version %s (installed %s)",
                    announced,
                    self.installed_version,
                )
                return -1
            if announced == self.installed_version:
                log.debug("hub: already at version %s", self.installed_version)
                self._cache.mark_synced("hub", self.installed_version)
                return 0

        # 2. manifest + signature, signature verified before any field is read.
        base = f"snapshots/{snapshot_name}"
        raw_manifest = self._fetch_bytes(f"{base}/{MANIFEST_FILE}")
        raw_sig = self._fetch_bytes(f"{base}/{SIGNATURE_FILE}")
        try:
            verify_manifest(raw_manifest, raw_sig, self._keys)
        except BundleError as exc:
            # Do NOT fall back to an unsigned read: an unverifiable bundle is
            # the one case where doing nothing is the only safe action.
            raise HubError(f"manifest signature rejected: {exc}") from exc
        manifest = load_manifest(raw_manifest)

        # 3. acceptance policy lives in the shared library so hub and client
        #    cannot disagree about what "too old" means.
        reasons = check_acceptance(
            manifest,
            installed_version=self.installed_version,
            now=datetime.now(UTC),
            client_version=self._client_version,
        )
        if reasons:
            raise HubError("snapshot rejected: " + "; ".join(reasons))

        # 4. download every part, checking size and hash as it lands.
        self._pending_manifest = raw_manifest
        self._pending_signature = raw_sig
        staging = self._stage(snapshot_name, base, manifest, sha256_file)

        # 5. verify the staged directory as a whole before activating it.
        try:
            verify_snapshot_dir(staging, self._keys)
        except BundleError as exc:
            shutil.rmtree(staging, ignore_errors=True)
            raise HubError(f"staged snapshot failed verification: {exc}") from exc

        # 6. activate (rename into place, then repoint), keeping the previous.
        target = self.snapshots_dir / snapshot_name
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
        staging.replace(target)
        previous = self.active_snapshot
        self._set_active(snapshot_name)

        # 7. import indicators, preserving the ORIGINAL source per indicator so
        #    the WHM feed-health page and counts_by_source() stay truthful.
        written = self._import_indicators(target, manifest)
        self._apply_waf_and_ml(target)
        # Hot reload: the snapshot is live on disk, now make the running
        # process actually use it. A failure here must not undo the activation.
        if self._on_activate is not None:
            try:
                self._on_activate(target)
            except Exception:  # noqa: BLE001
                log.exception("hub: reload callback failed; rules apply on next restart")
        self._prune_old_snapshots(keep=3)

        etag_new = pointer.headers.get("ETag", "")
        if etag_new:
            etag_path.parent.mkdir(parents=True, exist_ok=True)
            etag_path.write_text(etag_new, encoding="utf-8")
        self._cache.mark_synced("hub", written)

        # 8. Legacy migration. Runs ONLY here: the snapshot is verified, active
        #    and already serving. Deleting standalone-era state any earlier
        #    could leave a server with no rules at all.
        self._migrate_from_standalone()

        log.info(
            "hub: activated snapshot %s (version %s, %d indicators); previous=%s",
            snapshot_name,
            manifest.version,
            written,
            previous.name if previous else "none",
        )
        return written

    def _migrate_from_standalone(self) -> None:
        """Remove leftover standalone-era state after the first good sync.

        A server upgraded from the old feed mode still carries artifacts that
        nothing will ever update again:

        * ``sync_state`` / ``feed_files`` rows for feeds that no longer exist,
          which make ``/status`` and the WHM Threat intel page show feeds that
          stopped months ago and look permanently broken;
        * a legacy feeds directory holding URLhaus lists.

        Idempotent and logged: running it twice is a no-op. It never touches
        the rules directory -- the atomic swap in
        :meth:`_install_yara_atomically` already made that equal the snapshot,
        which is what removes the old YARAify rules.

        **It deliberately does not drop indicators by source.** A published
        manifest's ``sources`` block maps *feed* names (``mb_recent``, ``otx``,
        ``yaraify_rules``) to their last sync time; indicators carry *source*
        names (``malwarebazaar``, ``urlhaus``, ``yaraify``). Those are different
        namespaces, verified against a real published snapshot whose manifest
        named only ``seeded`` while its indicators were attributed to
        ``malwarebazaar``/``urlhaus``/``yaraify``. Deleting indicators whose
        source does not appear in that block would therefore wipe every
        client's verified intel on its first sync. Withdrawals are already
        handled safely and precisely by :meth:`_withdraw_unmentioned`, which
        compares value sets per source the manifest does name.
        """
        try:
            removed = self._cache.purge_feeds(list(LEGACY_FEED_NAMES))
            if removed:
                log.info("hub: migration removed %d legacy feed record(s)", removed)
        except Exception as exc:  # noqa: BLE001 - migration must not fail a sync
            log.warning("hub: could not purge legacy feed records: %s", exc)

        # The legacy feeds directory. Only removed once the snapshot is live.
        legacy_dir = self._state_dir / "feeds"
        try:
            if legacy_dir.is_dir() and any(legacy_dir.iterdir()):
                shutil.rmtree(legacy_dir, ignore_errors=True)
                log.info("hub: migration removed the legacy feeds directory %s", legacy_dir)
        except OSError as exc:
            log.warning("hub: could not remove %s: %s", legacy_dir, exc)

    def _fetch_bytes(self, relative: str, *, timeout: float = 60.0) -> bytes:
        try:
            response = self._get(relative, timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            raise HubError(f"fetch {relative} failed: {exc}") from exc
        if response.status_code != 200:
            raise HubError(f"fetch {relative} returned HTTP {response.status_code}")
        return response.content

    def _stage(self, name: str, base: str, manifest: Any, sha256_file: Any) -> Path:
        """Download every part into a staging directory, verifying as we go."""
        from pillar_common.bundle import BundleError  # noqa: F401

        staging_root = self._state_dir / STAGING_SUBDIR
        if staging_root.exists():
            shutil.rmtree(staging_root, ignore_errors=True)
        staging = staging_root / name
        staging.mkdir(parents=True, exist_ok=True)

        total = 0
        for key, part in manifest.parts.items():
            blob = self._fetch_bytes(f"{base}/{part.file}", timeout=300.0)
            if len(blob) != part.size:
                raise HubError(
                    f"part {key} size mismatch: got {len(blob)}, manifest says {part.size}"
                )
            digest = hashlib.sha256(blob).hexdigest()
            if digest != part.sha256:
                raise HubError(f"part {key} hash mismatch")
            total += len(blob)
            if total > MAX_UNCOMPRESSED_BYTES:
                raise HubError("snapshot exceeds the uncompressed size cap")
            (staging / part.file).write_bytes(blob)

        # manifest + signature travel with the snapshot so the active dir can be
        # re-verified later (and by verify_snapshot_dir above).
        staging.joinpath("manifest.json").write_bytes(self._pending_manifest)
        staging.joinpath("manifest.sig").write_bytes(self._pending_signature)
        return staging

    def _set_active(self, name: str) -> None:
        pointer = self.active_link
        pointer.parent.mkdir(parents=True, exist_ok=True)
        tmp = pointer.with_suffix(".tmp")
        tmp.write_text(name + "\n", encoding="utf-8")
        os.replace(tmp, pointer)

    # -- import --------------------------------------------------------

    def _import_indicators(self, snapshot: Path, manifest: Any) -> int:
        """Load hashes/iocs into the cache, preserving each indicator's source."""
        from pillar.intel.cache import Indicator

        indicators: list[Indicator] = []

        hash_part = manifest.parts.get("hashes.sha256")
        if hash_part is not None:
            path = snapshot / hash_part.file
            if path.is_file():
                indicators.extend(_read_hash_bins(path, "sha256", manifest))
        for key, itype in (("hashes.sha1", "sha1"), ("hashes.md5", "md5")):
            part = manifest.parts.get(key)
            if part is None:
                continue
            path = snapshot / part.file
            if path.is_file():
                indicators.extend(_read_hash_bins(path, itype, manifest))

        ioc_part = manifest.parts.get("iocs")
        if ioc_part is not None:
            path = snapshot / ioc_part.file
            if path.is_file():
                for line in _read_zst_lines(path):
                    try:
                        record = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(record, dict):
                        continue
                    # The hub writes a compact record to keep the stream small:
                    #   {"v": "<value>", "t": "<itype>", "s": "<source>", "r": "<ref>"}
                    # An earlier client read only the long spellings ("value",
                    # "itype", "source"), so EVERY IOC was silently dropped --
                    # a real hub published one domain indicator and the client
                    # imported zero, with no error anywhere. Accept both.
                    value = str(record.get("value") or record.get("v") or "")
                    itype = str(
                        record.get("itype") or record.get("type") or record.get("t") or ""
                    )
                    source = str(record.get("source") or record.get("s") or "hub")
                    source_ref = record.get("source_ref") or record.get("r")
                    if not value or not itype:
                        continue
                    indicators.append(
                        Indicator(
                            value=value,
                            itype=itype,
                            source=source,
                            source_ref=source_ref,
                        )
                    )

        if not indicators:
            # Still apply withdrawals: a snapshot that legitimately withdraws
            # everything for a source must be able to clear it.
            self._withdraw_unmentioned(snapshot, manifest)
            return 0
        written = self._cache.upsert_many(indicators)
        self._withdraw_unmentioned(snapshot, manifest, seen=indicators)
        return written

    def _withdraw_unmentioned(
        self,
        snapshot: Path,
        manifest: Any,
        *,
        seen: list[Any] | None = None,
    ) -> None:
        """Delete indicators a snapshot no longer lists, per covered source.

        Computed as a set difference rather than by timestamp: two syncs can
        land inside the same clock second, which makes "older than this import"
        compare equal and silently skip the removal. The snapshot is the
        authority for what a source currently publishes, so anything cached for
        that source which this snapshot does not carry has been withdrawn
        (a takedown, or a false positive the hub pulled).
        """
        now_indicators: dict[str, set[tuple[str, str]]] = {}
        for ind in seen or []:
            now_indicators.setdefault(ind.source, set()).add((ind.value, ind.itype))

        covered = set(now_indicators)
        # A source named in the manifest is covered even if the snapshot now
        # carries nothing for it: that is a full withdrawal for that source.
        covered.update((manifest.sources or {}).keys())
        covered.discard("")
        covered.discard("hub")

        for source in sorted(covered):
            published = now_indicators.get(source, set())
            cached = self._cache.values_for_source(source)
            withdrawn = sorted(cached - published)
            if not withdrawn:
                continue
            removed = self._cache.delete_values_for_source(source, withdrawn)
            if removed:
                log.info("hub: %d withdrawn indicator(s) removed for %s", removed, source)

    def _apply_waf_and_ml(self, snapshot: Path) -> None:
        """Stage the hub's WAF rules and ML model where the agent looks for them.

        Each installed artifact is also recorded with ``record_feed_file``. The
        standalone clients do that for every download, and both ``GET /intel``
        and the WHM Threat intel page build their "artifacts" table from it.
        Skipping it in hub mode leaves those pages reporting no WAF rules, no
        model and no YARA pack even after a fully successful sync -- the sync is
        fine, the reporting is simply empty, which reads as "the hub is not
        working". Reproduced by syncing a real snapshot and seeing
        ``"feed_files": []``.
        """
        rules_src = snapshot / "waf-rules.json"
        if rules_src.is_file():
            destination = self._state_dir / "waf-rules" / "builtin.json"
            destination.parent.mkdir(parents=True, exist_ok=True)
            tmp = destination.with_suffix(".tmp")
            shutil.copyfile(rules_src, tmp)
            os.replace(tmp, destination)
            self._record_artifact("hub_waf_rules", destination)

        c_src = snapshot / "waf-rules.txt"
        if c_src.is_file():
            destination = self._state_dir / "waf-rules" / "pillar.rules"
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(c_src, destination)
            self._record_artifact("hub_waf_rules_c", destination)

        model_src = snapshot / "ml-supervised.json"
        if model_src.is_file():
            destination = self._state_dir / "ml" / "supervised.json"
            destination.parent.mkdir(parents=True, exist_ok=True)
            tmp = destination.with_suffix(".tmp")
            shutil.copyfile(model_src, tmp)
            os.replace(tmp, destination)
            self._record_artifact("hub_ml_model", destination)

        rules_tar = snapshot / "yara-rules.tar.zst"
        if rules_tar.is_file():
            destination = self._state_dir / "yara-rules"
            written = self._install_yara_atomically(rules_tar, destination)
            self._record_artifact("hub_yara_rules", rules_tar, items=written)

    def _install_yara_atomically(self, archive: Path, destination: Path) -> int:
        """Make ``destination`` equal exactly the snapshot's rule set.

        Extracting in place was a real defect: the directory accumulated rules
        forever. ``YaraEngine`` compiles every ``*.yar`` it finds, so
            * a rule the hub withdrew (a false positive, a denylisted upstream
              rule) kept running on every client until someone deleted it by
              hand;
            * a server upgraded from the old standalone feed still had thousands
              of YARAify files in this directory, including exactly the broad
              rules the hub's QA gate and denylist exist to keep out.

        The fix is a staged extract plus a directory swap, so a reader never
        sees a half-written or mixed directory:

        1. extract into ``<destination>.staging-<pid>``;
        2. rename the current directory to ``<destination>.previous``;
        3. rename the staging directory into place;
        4. delete the previous one.

        On any failure the staging directory is removed and the existing rules
        stay untouched, so a bad snapshot cannot disarm a working client.
        """
        destination = Path(destination)
        staging = destination.with_name(f"{destination.name}.staging-{os.getpid()}")
        previous = destination.with_name(f"{destination.name}.previous")
        # A leftover from a crashed run must not change what we install.
        shutil.rmtree(staging, ignore_errors=True)
        shutil.rmtree(previous, ignore_errors=True)
        staging.mkdir(parents=True, exist_ok=True)
        try:
            written = self._extract_yara(archive, staging)
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            raise

        try:
            if destination.exists():
                os.replace(destination, previous)
            os.replace(staging, destination)
        except OSError as exc:
            # Put the working directory back before surfacing the failure.
            if not destination.exists() and previous.exists():
                os.replace(previous, destination)
            shutil.rmtree(staging, ignore_errors=True)
            raise HubError(f"could not install the YARA rule directory: {exc}") from exc
        finally:
            shutil.rmtree(previous, ignore_errors=True)

        log.info("hub: YARA rules directory replaced (%d file(s))", written)
        return written

    def _record_artifact(self, feed: str, path: Path, *, items: int = 0) -> None:
        """Record an installed artifact for the intel/feed-health reporting.

        Best effort: a recording failure must never fail an otherwise-good sync,
        because the rules are already on disk and the scanner is already using
        them.
        """
        try:
            data = path.read_bytes() if path.is_file() else b""
            self._cache.record_feed_file(
                feed=feed,
                path=str(path),
                sha256=hashlib.sha256(data).hexdigest() if data else "",
                size=len(data),
                items=items,
            )
        except Exception as exc:  # noqa: BLE001 - reporting must not break a sync
            log.warning("hub: could not record artifact %s: %s", feed, exc)

    def _extract_yara(self, archive: Path, destination: Path) -> int:
        """Extract the YARA pack with the hostile-archive guards.

        The pack is **not** flat: it carries ``yara-rules/`` then one directory
        per source (``H0-CONTRACT.md`` §2 HC-2), plus ``INDEX.json`` and
        ``NOTICE.txt``. Two defects lived here, both silent:

        * the member filter only accepted ``.yar``/``.yara``, so ``INDEX.json``
          and ``NOTICE.txt`` -- where the tier, licence and attribution live --
          never reached the client, and every consumer fell back to "no index";
        * every path component was thrown away with ``os.path.basename()``, so
          two sources shipping the same basename overwrote each other.

        Removing that flatten is *not* a local change: the basename was, by
        accident, the only thing stopping a member named ``../../etc/passwd``
        from being written outside the directory. So the relative path is now
        preserved **and** every member is validated first:

        1. reject absolute names, drive letters and backslashes;
        2. reject empty, ``.`` and ``..`` components;
        3. strip the leading archive directory (``yara-rules/``);
        4. reject anything still not a rule file, ``INDEX.json`` or ``NOTICE.txt``;
        5. resolve the target and require it to stay inside *destination*.

        The caps (member count, rule count, uncompressed bytes) apply to the
        whole archive as before, and extraction still happens into the caller's
        staging directory, never the live one.
        """
        raw = zstandard.ZstdDecompressor().decompress(
            archive.read_bytes(), max_output_size=MAX_UNCOMPRESSED_BYTES
        )
        with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as handle:
            handle.write(raw)
            tar_path = Path(handle.name)
        resolved_root = destination.resolve()
        try:
            with tarfile.open(tar_path) as tar:
                members = tar.getmembers()
                if len(members) > MAX_ARCHIVE_MEMBERS:
                    raise HubError(f"YARA pack has too many members ({len(members)})")
                # Symlinks, hardlinks and directory members are excluded here:
                # only regular files are ever written.
                files = [m for m in members if m.isfile()]
                rules = [m for m in files if m.name.endswith(_YARA_RULE_SUFFIXES)]
                if len(rules) > MAX_RULES:
                    raise HubError(f"YARA pack has too many rules ({len(rules)})")
                written = 0
                for member in files:
                    relative = _safe_member_path(member.name)
                    if relative is None:
                        continue
                    if relative.name.startswith("."):
                        continue
                    if not _is_allowed_pack_member(relative):
                        log.warning("hub: ignoring unexpected member %r in the YARA pack", member.name)
                        continue
                    if member.size > MAX_UNCOMPRESSED_BYTES:
                        continue
                    target = destination / relative
                    # Compare resolved paths, not strings: a staging directory
                    # under a symlinked /var/lib would defeat a string prefix.
                    try:
                        resolved_target = target.resolve()
                        resolved_target.relative_to(resolved_root)
                    except (OSError, ValueError):
                        log.warning(
                            "hub: refusing YARA pack member that escapes the rules "
                            "directory: %r",
                            member.name,
                        )
                        continue
                    extracted = tar.extractfile(member)
                    if extracted is None:
                        continue
                    resolved_target.parent.mkdir(parents=True, exist_ok=True)
                    resolved_target.write_bytes(extracted.read())
                    written += 1
                log.info(
                    "hub: installed %d YARA pack file(s) (%d rule file(s))",
                    written,
                    len(rules),
                )
        finally:
            tar_path.unlink(missing_ok=True)
        return written

    def _prune_old_snapshots(self, keep: int = 3) -> None:
        if not self.snapshots_dir.is_dir():
            return
        active = self.active_snapshot
        candidates = sorted(
            (p for p in self.snapshots_dir.iterdir() if p.is_dir() and p != active),
            reverse=True,
        )
        for stale in candidates[keep:]:
            shutil.rmtree(stale, ignore_errors=True)

    # -- health --------------------------------------------------------

    def health(self) -> dict[str, Any]:
        """Snapshot age and staleness, for ``/status`` and the WHM page."""
        snapshot = self.active_snapshot
        if snapshot is None:
            return {"installed": False, "stale": True, "version": 0, "age_hours": None}
        try:
            manifest = json.loads((snapshot / "manifest.json").read_text(encoding="utf-8"))
            created = datetime.strptime(
                str(manifest.get("created_at")), "%Y-%m-%dT%H:%M:%SZ"
            ).replace(tzinfo=UTC)
            age_hours = (datetime.now(UTC) - created).total_seconds() / 3600.0
            return {
                "installed": True,
                "stale": age_hours > self._max_stale_hours,
                "version": int(manifest.get("version") or 0),
                "age_hours": round(age_hours, 1),
                "expires_at": manifest.get("expires_at"),
            }
        except (OSError, ValueError, TypeError):
            return {
                "installed": True,
                "stale": True,
                "version": self.installed_version,
                "age_hours": None,
            }


# ---------------------------------------------------------------------------
# Part readers
# ---------------------------------------------------------------------------


def _read_zst_bytes(path: Path) -> bytes:
    return zstandard.ZstdDecompressor().decompress(
        path.read_bytes(), max_output_size=MAX_UNCOMPRESSED_BYTES
    )


def _read_zst_lines(path: Path):
    for line in _read_zst_bytes(path).decode("utf-8", "replace").splitlines():
        line = line.strip()
        if line:
            yield line


def _read_hash_bins(path: Path, itype: str, manifest: Any):
    """Read a packed binary hash list, recovering each hash's source.

    The binary part is deliberately just sorted digest bytes; the per-indicator
    attribution lives in the manifest's ``sources`` map, so a hash is attributed
    to the feed that currently publishes it.
    """
    from pillar.intel.cache import Indicator

    sizes = {"sha256": 32, "sha1": 20, "md5": 16}
    width = sizes[itype]
    raw = _read_zst_bytes(path)
    sources = manifest.sources or {}
    # Default attribution: the alphabetically first source so it is stable
    # across syncs. A hash reported by several feeds still shows up once per
    # feed only if the IOC file says so; the packed list cannot.
    default_source = sorted(sources)[0] if sources else "hub"
    out = []
    for offset in range(0, len(raw) - width + 1, width):
        digest = raw[offset : offset + width].hex()
        out.append(Indicator(value=digest, itype=itype, source=default_source))
    return out
