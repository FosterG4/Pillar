"""Upgrading a standalone-era server must end with hub data only.

A server that ran the old feed clients carries state nothing will ever update
again: ``sync_state`` rows for feeds that no longer exist, and a legacy feeds
directory. Left in place they make ``/status`` and the WHM Threat intel page
show feeds that stopped months ago, which reads as "Pillar is broken".

The migration must also be **safe**: it runs only after a snapshot is verified
and active, and it must never delete indicator data the hub did not explicitly
supersede. A first attempt at this deleted every indicator whose source was not
named in the manifest's ``sources`` block — and a real published manifest named
only ``seeded`` while its indicators carried ``malwarebazaar``/``urlhaus``/
``yaraify``. That would have wiped every client's intel on its first sync; the
test below is what caught it.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from pillar.intel.cache import Indicator, IntelCache
from pillar.intel.hub import LEGACY_FEED_NAMES, HubClient

# The snapshot fixtures live in test_hub.py. `tests/` is not a package, so add
# it to sys.path and import the module directly.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_hub import SHA_SEED, FakeHub, Snapshot  # noqa: E402


@pytest.fixture()
def key():
    """A signing keypair for this module (the fixture in test_hub is module-local)."""
    from pillar_common.bundle import generate_keypair

    return generate_keypair()


@pytest.fixture()
def pubkeys(key) -> list:  # noqa: ANN001
    from pillar_common.bundle import load_public_keys, public_key_b64

    return load_public_keys(public_key_b64(key))


@pytest.fixture()
def seeded_state(tmp_path: Path):
    """A state dir that looks like a server that ran the old feed clients."""
    state = tmp_path / "state"
    state.mkdir(parents=True)
    cache = IntelCache(state / "pillar.db")

    # Legacy sync-state and artifact rows for feeds that no longer exist.
    for feed in LEGACY_FEED_NAMES:
        cache.mark_synced(feed, 123)
        cache.record_feed_file(
            feed=feed, path="/old", sha256="0" * 64, size=1, items=1
        )
    # A live hub row too: migration must not remove that one.
    cache.mark_synced("hub", 1)

    # Legacy indicators: a hash from a source the hub still publishes, and one
    # from a source it no longer does. Neither may be deleted by the migration;
    # withdrawals are the hub client's job, driven by the signed manifest.
    cache.upsert_many(
        [
            Indicator(value=SHA_SEED, itype="sha256", source="malwarebazaar"),
            Indicator(value="feedface" * 8, itype="sha256", source="legacy_gone"),
        ]
    )

    legacy_feeds = state / "feeds"
    legacy_feeds.mkdir()
    (legacy_feeds / "urlhaus.txt").write_text("http://old.example/\n")
    return state, cache, legacy_feeds


def _client(state: Path, cache: IntelCache, pubkeys) -> tuple[HubClient, FakeHub]:  # noqa: ANN001
    """A HubClient wired to a FakeHub, plus the fake so a test can publish."""
    fake = FakeHub()
    hub = HubClient(
        cache,
        fake.client(),
        hub_url="https://hub.test/pillar",
        public_keys=pubkeys,
        state_dir=state,
        min_interval_floor=0,
    )
    return hub, fake


def test_migration_removes_legacy_feeds_and_keeps_hub_data(seeded_state, key, pubkeys) -> None:  # noqa: ANN001
    state, cache, legacy_feeds = seeded_state
    hub, fake = _client(state, cache, pubkeys)
    fake.publish(Snapshot(1, hashes=[SHA_SEED]).build(key))

    assert hub.sync(min_interval=0) >= 0

    # Legacy feed rows are gone; the live hub row survives.
    remaining = cache.sync_state()
    assert "hub" in remaining
    for feed in LEGACY_FEED_NAMES:
        assert feed not in remaining, f"legacy feed {feed} still in sync_state"

    # The legacy feeds directory is gone.
    assert not legacy_feeds.exists()

    # Indicator data is untouched by the migration: the hub still publishes
    # SHA_SEED, and the migration must not delete sources behind its back.
    assert cache.lookup_hash(SHA_SEED) is not None
    assert "legacy_gone" in cache.counts_by_source()


def test_migration_does_not_run_before_a_verified_snapshot(seeded_state, pubkeys) -> None:  # noqa: ANN001
    """A rejected snapshot must leave the legacy state alone.

    Deleting legacy data before a verified replacement exists could leave a
    server with no rules and no intel at all.
    """
    state, cache, legacy_feeds = seeded_state
    hub, fake = _client(state, cache, pubkeys)
    # Serve a snapshot signed by a key the client does not pin.
    from pillar_common.bundle import generate_keypair

    fake.publish(Snapshot(1, hashes=[SHA_SEED]).build(generate_keypair()))

    assert hub.sync(min_interval=0) == -1

    assert legacy_feeds.exists(), "legacy state was removed without a good snapshot"
    assert "mb_recent" in cache.sync_state()


def test_migration_is_idempotent(seeded_state, key, pubkeys) -> None:  # noqa: ANN001
    state, cache, legacy_feeds = seeded_state
    hub, fake = _client(state, cache, pubkeys)
    fake.publish(Snapshot(1, hashes=[SHA_SEED]).build(key))
    assert hub.sync(min_interval=0) >= 0
    after_first = cache.sync_state()

    # A second sync of the same snapshot must not change anything or raise.
    hub2, fake2 = _client(state, cache, pubkeys)
    fake2.publish(Snapshot(2, hashes=[SHA_SEED]).build(key))
    assert hub2.sync(min_interval=0) >= 0
    assert set(cache.sync_state()) <= (set(after_first) | {"hub"})
    for feed in LEGACY_FEED_NAMES:
        assert feed not in cache.sync_state()
