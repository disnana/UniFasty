"""P3 acceptance client for an isolated three-node ScyllaDB cluster."""

import logging
import sys
from contextlib import contextmanager
from pathlib import Path
from threading import Event
from time import monotonic, sleep

import cassandra
from cassandra import ConsistencyLevel, Unavailable
from cassandra.cluster import Cluster
from cassandra.connection import ConnectionShutdown
from cassandra.protocol import ExecuteMessage, ResultMessage
from cassandra.query import SimpleStatement

from unifasty.db.scylla import ScyllaDB

KEYSPACE = "p3_synthetic"
DC = "datacenter1"
QUORUM = ConsistencyLevel.LOCAL_QUORUM


def wait_for(check, description, timeout=120):
    end = monotonic() + timeout
    while monotonic() < end:
        if check():
            return
        sleep(0.2)
    raise AssertionError(description)


def step(label):
    Path(f"/tmp/p3-scylla-{label}").touch()
    print(label, flush=True)


def wait_step(label):
    wait_for(Path(f"/tmp/p3-scylla-{label}").exists, label)


def bound(prepared, values, consistency=QUORUM):
    statement = prepared.bind(values)
    statement.consistency_level = consistency
    return statement


def setup(points):
    with Cluster(points, connect_timeout=5, control_connection_timeout=2) as cluster:
        session = cluster.connect()
        wait_for(
            lambda: sum(host.is_up is True for host in cluster.metadata.all_hosts()) == 3,
            "three nodes visible",
        )
        session.execute(
            f"CREATE KEYSPACE IF NOT EXISTS {KEYSPACE} WITH replication = "
            f"{{'class': 'NetworkTopologyStrategy', '{DC}': 3}} AND tablets = {{'enabled': false}}"
        )
        session.execute(f"CREATE TABLE IF NOT EXISTS {KEYSPACE}.item (id int PRIMARY KEY, value int)")
        assert session.wait_for_schema_agreement()
        replication = session.execute(
            "SELECT replication FROM system_schema.keyspaces WHERE keyspace_name = %s",
            (KEYSPACE,),
        ).one().replication
        assert replication[DC] == "3" and replication["class"].endswith("NetworkTopologyStrategy")


def connection_map(session):
    return {
        pool.host: list(pool.get_connections()) for pool in session.get_pools()
        if pool.host.is_up and not pool.is_shutdown
    }


def test_shards(session, insert, read):
    wait_for(
        lambda: sorted(len(connections) for connections in connection_map(session).values()) == [2, 2, 2],
        "two shard sockets per node",
    )
    for connections in connection_map(session).values():
        assert {connection.features.shard_id for connection in connections} == {0, 1}

    seen = set()
    token_class = session.cluster.metadata.token_map.token_class
    for key in range(1, 33):
        session.execute(bound(insert, (key, key)))
        query = bound(read, (key,))
        future = session.execute_async(query)
        assert future.result().one().value == key
        host = future.coordinator_host
        assert host in session.cluster.metadata.get_replicas(KEYSPACE, query.routing_key)
        shard = future._connection.features.shard_id
        assert shard == host.sharding_info.shard_id_from_token(token_class.from_key(query.routing_key).value)
        seen.add(shard)
    assert seen == {0, 1}
    print("nodes=3 rf=3 connections_per_node=2 prepared_routes=32 shards=0,1", flush=True)


@contextmanager
def observe_execute(session, prepared, response_filter):
    """Observe one prepared query on real sockets, with an optional client response fault."""
    counts = {"sends": 0, "responses": 0}
    originals = []
    for connections in connection_map(session).values():
        for connection in connections:
            send = connection.send_msg
            originals.append((connection, send))

            def watched(message, request_id, cb, *args, send=send, **kwargs):
                if isinstance(message, ExecuteMessage) and message.query_id == prepared.query_id:
                    counts["sends"] += 1

                    def handle(response, cb=cb):
                        counts["responses"] += 1
                        response_filter(response, cb)

                    cb = handle
                return send(message, request_id, cb, *args, **kwargs)

            connection.send_msg = watched
    try:
        yield counts
    finally:
        for connection, send in originals:
            connection.send_msg = send


def test_admission(db, read):
    received = Event()
    delayed = []

    def hold(response, callback):
        delayed.append((response, callback))
        received.set()

    with observe_execute(db.session, read, hold) as counts:
        future = db.session.execute_async(bound(read, (1,)))
        assert received.wait(2)
        try:
            assert db.status()["active"] == 1 and not db.status()["retirable"]
            try:
                db.session.execute_async(bound(read, (2,)))
            except TimeoutError:
                pass
            else:
                raise AssertionError("request was accepted beyond the budget")
            assert counts["sends"] == 1
        finally:
            response, callback = delayed.pop()
            callback(response)
        assert future.result().one().value == 1
    wait_for(lambda: db.status()["retirable"], "request budget released")
    assert db.status()["refused"] == 1
    step("pending-budget-refused")


def test_paging(session):
    query = SimpleStatement("SELECT id FROM item", consistency_level=QUORUM, fetch_size=8)
    rows = session.execute(query)
    assert rows.has_more_pages and len(rows.current_rows) == 8
    assert {row.id for row in rows} == set(range(1, 33))
    step("paging-passed")


def test_lwt(session, read):
    lwt = session.prepare("UPDATE item SET value = ? WHERE id = ? IF value = ?")
    query = bound(lwt, (42, 1, 1))
    query.serial_consistency_level = ConsistencyLevel.LOCAL_SERIAL
    # Exercise the disabled speculation policy even if a caller sets this flag.
    query.is_idempotent = True

    def lose_ack(response, callback):
        assert isinstance(response, ResultMessage) and response.parsed_rows[0][0]
        callback(ConnectionShutdown("P3 fixture suppresses the successful LWT response"))

    with observe_execute(session, lwt, lose_ack) as counts:
        try:
            session.execute(query)
        except ConnectionShutdown:
            pass
        else:
            raise AssertionError("lost LWT response did not surface as an unknown result")
        assert counts == {"sends": 1, "responses": 1}
    assert session.execute(bound(read, (1,))).one().value == 42
    print("lwt=applied separate_read=42 client=ConnectionShutdown sends=1 replays=0", flush=True)


def test_outage(db, insert, read):
    session = db.session
    step("ready-for-first-stop")
    wait_step("first-stopped")
    wait_for(lambda: db.status()["local_nodes"] == 2, "one departed node")
    session.execute(bound(insert, (99, 99)))
    assert session.execute(bound(read, (99,))).one().value == 99
    step("one-down-quorum-passed")

    wait_step("second-stopped")
    wait_for(lambda: db.status()["local_nodes"] == 1, "two departed nodes")
    try:
        session.execute(bound(read, (99,)))
    except Unavailable as error:
        assert error.consistency == QUORUM and error.required_replicas == 2
        assert error.alive_replicas == 1
    else:
        raise AssertionError("LOCAL_QUORUM read succeeded with one live replica")
    step("two-down-quorum-unavailable")

    wait_step("nodes-restarted")
    wait_for(lambda: db.status()["local_nodes"] == 3, "three recovered nodes")
    assert session.execute(bound(read, (99,))).one().value == 99
    step("three-recovered-quorum-passed")


def main(points):
    logging.disable(logging.CRITICAL)
    print(f"scylla-driver={cassandra.__version__}", flush=True)
    setup(points)
    db = ScyllaDB(
        name="p3-fixture", contact_points=points, keyspace=KEYSPACE,
        local_dc=DC, credentials_ref="p3-fixture", max_pending=1,
        request_timeout_ms=5000,
    )
    db.start()
    try:
        session = db.session
        assert session.execute("SELECT key FROM system.local").one().key == "local"
        insert = session.prepare("INSERT INTO item (id, value) VALUES (?, ?)")
        read = session.prepare("SELECT value FROM item WHERE id = ?")
        test_shards(session, insert, read)
        test_admission(db, read)
        test_paging(session)
        test_lwt(session, read)
        test_outage(db, insert, read)
    finally:
        db.close()
    assert db.status()["state"] == "closed" and db.status()["retirable"]
    step("passed")


if __name__ == "__main__":
    main(sys.argv[1:])
