use super::*;
use crate::fib::route_ledger::{
    encode, now_unix, LedgerAdvert, LedgerMeta, LedgerRoute, OwnedExpectations,
};
use packetframe_common::config::{ForwardingMode, RouteLedgerSpec};
use packetframe_common::fib::{IpPrefix, PeerId};
use std::net::{Ipv4Addr, Ipv6Addr};

const IDENTITY: &str = "bgp listen 192.0.2.1 port 179 local-as 64512 peer-as 64512 peer-ip any";
const SCOPE: &str = "frr 192.0.2.1=ipv4";
const PEER: PeerId = PeerId(0x5eed_0000_0000_0001);
const KEY: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn key() -> Key {
    Key::from_bytes(KEY).unwrap()
}

fn tmpdir(tag: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let d = std::env::temp_dir().join(format!("pf-fp-replica-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    d
}

fn key_file(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let p = dir.join("replica.key");
    std::fs::write(&p, [KEY, b"\n"].concat()).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p
}

fn meta(confirmed_ago: u64) -> LedgerMeta {
    let now = now_unix();
    LedgerMeta {
        writer_version: "0.6.8".into(),
        written_at_unix: now,
        confirmed_at_unix: now - confirmed_ago,
        attested_for: SCOPE.into(),
        identity: IDENTITY.into(),
    }
}

fn routes() -> Vec<LedgerRoute> {
    let advert = |nh: IpAddr| LedgerAdvert {
        peer: PEER,
        path_id: None,
        local_pref: Some(100),
        nexthops: vec![nh],
    };
    vec![
        LedgerRoute {
            prefix: IpPrefix::V4 {
                addr: [203, 0, 113, 0],
                prefix_len: 24,
            },
            adverts: vec![advert(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))],
        },
        LedgerRoute {
            prefix: IpPrefix::V6 {
                addr: Ipv6Addr::new(0x2001, 0xdb8, 0x10, 0, 0, 0, 0, 0).octets(),
                prefix_len: 48,
            },
            adverts: vec![advert(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
            )))],
        },
    ]
}

fn record(confirmed_ago: u64) -> Vec<u8> {
    encode(&meta(confirmed_ago), &routes()).unwrap()
}

fn exp() -> OwnedExpectations {
    OwnedExpectations {
        spec: RouteLedgerSpec::default(),
        forwarding_mode: ForwardingMode::PacketframeFib,
        identity: Some(IDENTITY.into()),
        single_peer: None,
        attestation_scope: Some(SCOPE.into()),
    }
}

/// A connected loopback pair: (client, server).
fn pair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (s, _) = l.accept().unwrap();
    for t in [&c, &s] {
        t.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        t.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    }
    (c, s)
}

fn far() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

/// Push `rec` with `push_key` to a receiver using `recv_key`; the
/// receiver's result, and what the pusher heard back.
fn exchange(
    push_key: Key,
    recv_key: Key,
    rec: Vec<u8>,
    max: u64,
) -> (Result<Received, WireError>, Result<PushOutcome, WireError>) {
    let (mut c, mut s) = pair();
    let pusher = std::thread::spawn(move || push_over(&mut c, &push_key, &rec, now_unix(), far()));
    let nonce = random_nonce().unwrap();
    let got = receive_over(&mut s, &recv_key, &nonce, max, far());
    let verdict = match &got {
        Ok(_) => Ok(()),
        Err(_) => Err("rejected"),
    };
    let _ = send_verdict(&mut s, verdict);
    drop(s);
    (got, pusher.join().unwrap())
}

#[test]
fn a_push_round_trips_byte_for_byte() {
    let rec = record(0);
    let (got, heard) = exchange(key(), key(), rec.clone(), REPLICA_MAX_BYTES);
    let got = got.unwrap();
    assert_eq!(got.record, rec);
    assert!(got.sender_now_unix.abs_diff(now_unix()) <= 1);
    assert_eq!(heard.unwrap(), PushOutcome::Kept);
}

#[test]
fn a_push_larger_than_a_chunk_round_trips() {
    // Several CHUNKs, and not a multiple of one.
    let rec: Vec<u8> = (0..(CHUNK * 3 + 17)).map(|i| (i % 251) as u8).collect();
    let (got, _) = exchange(key(), key(), rec.clone(), REPLICA_MAX_BYTES);
    assert_eq!(got.unwrap().record, rec);
}

#[test]
fn another_key_fails_authentication() {
    let other = Key::from_bytes(&[b'z'; 40]).unwrap();
    let (got, heard) = exchange(other, key(), record(0), REPLICA_MAX_BYTES);
    assert_eq!(got.unwrap_err(), WireError::Auth);
    assert_eq!(heard.unwrap(), PushOutcome::Rejected("rejected".into()));
}

#[test]
fn a_length_past_the_bound_is_refused_before_the_record_is_read() {
    let rec = record(0);
    let (got, _) = exchange(key(), key(), rec.clone(), rec.len() as u64 - 1);
    assert_eq!(
        got.unwrap_err(),
        WireError::TooLarge {
            len: rec.len() as u64,
            max: rec.len() as u64 - 1
        }
    );
}

/// What a pusher sends after the greeting, for a given nonce.
fn push_bytes(k: &Key, nonce: &[u8; NONCE_LEN], rec: &[u8], now: u64) -> Vec<u8> {
    // A fake standby: greets with `nonce`, records what comes back, then
    // answers "kept" so the pusher returns.
    struct Fake {
        greeting: std::io::Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }
    impl Read for Fake {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.greeting.read(buf)
        }
    }
    impl Write for Fake {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.sent.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut greeting = HELLO.to_vec();
    greeting.extend_from_slice(nonce);
    greeting.extend_from_slice(&[0, 0, 0]);
    let mut f = Fake {
        greeting: std::io::Cursor::new(greeting),
        sent: Vec::new(),
    };
    assert_eq!(
        push_over(&mut f, k, rec, now, far()).unwrap(),
        PushOutcome::Kept
    );
    f.sent
}

/// The standby's half fed `bytes` after its greeting.
fn receive_bytes(nonce: &[u8; NONCE_LEN], bytes: Vec<u8>) -> Result<Received, WireError> {
    struct Fake {
        input: std::io::Cursor<Vec<u8>>,
    }
    impl Read for Fake {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for Fake {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut f = Fake {
        input: std::io::Cursor::new(bytes),
    };
    receive_over(&mut f, &key(), nonce, REPLICA_MAX_BYTES, far())
}

#[test]
fn a_captured_push_is_useless_on_another_connection() {
    let rec = record(0);
    let a = [1u8; NONCE_LEN];
    let b = [2u8; NONCE_LEN];
    let captured = push_bytes(&key(), &a, &rec, now_unix());
    // On its own connection it verifies...
    assert_eq!(receive_bytes(&a, captured.clone()).unwrap().record, rec);
    // ...and replayed to a standby that greeted with another nonce, not.
    assert_eq!(receive_bytes(&b, captured).unwrap_err(), WireError::Auth);
}

#[test]
fn every_byte_of_a_push_is_covered_by_the_mac() {
    let rec = record(0);
    let n = [7u8; NONCE_LEN];
    let good = push_bytes(&key(), &n, &rec, now_unix());
    // The clock, the length's low byte, a byte of the record, the tag.
    for at in [8, 16, rec.len() / 2 + 24, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 0x01;
        let r = receive_bytes(&n, bad);
        assert!(
            matches!(r, Err(WireError::Auth) | Err(WireError::Io(_))),
            "flipping byte {at}: {r:?}"
        );
    }
    // A wrong magic is a protocol error, not a MAC failure.
    let mut bad = good;
    bad[0] ^= 0xff;
    assert!(matches!(
        receive_bytes(&n, bad),
        Err(WireError::Protocol(_))
    ));
}

#[test]
fn a_standby_without_a_key_refuses_and_says_why() {
    let (mut c, mut s) = pair();
    let pusher =
        std::thread::spawn(move || push_over(&mut c, &key(), &record(0), now_unix(), far()));
    refuse_over(&mut s, "the replica key cannot be read: gone").unwrap();
    assert_eq!(
        pusher.join().unwrap().unwrap(),
        PushOutcome::Rejected("the replica key cannot be read: gone".into())
    );
}

#[test]
fn something_else_on_the_port_is_a_protocol_error() {
    let (mut c, mut s) = pair();
    let pusher =
        std::thread::spawn(move || push_over(&mut c, &key(), &record(0), now_unix(), far()));
    s.write_all(b"SSH-2.0-OpenSSH_9.2p1 Debian\r\n").unwrap();
    assert!(matches!(
        pusher.join().unwrap(),
        Err(WireError::Protocol(_))
    ));
}

#[test]
fn a_short_key_is_refused_and_whitespace_does_not_count() {
    assert!(Key::from_bytes(&[b'a'; 31]).is_err());
    assert!(Key::from_bytes(format!("  {}\n\n", "a".repeat(31)).as_bytes()).is_err());
    let k = Key::from_bytes(format!("{}\n", "a".repeat(32)).as_bytes()).unwrap();
    assert_eq!(k.0.len(), 32);
}

fn received(rec: Vec<u8>, sender_now: u64) -> Received {
    Received {
        sender_now_unix: sender_now,
        record: rec,
    }
}

#[test]
fn keep_writes_the_whole_record_and_reads_back_as_a_seed() {
    let d = tmpdir("keep");
    let path = d.join(REPLICA_FILE_NAME);
    let rec = record(30);
    let now = now_unix();
    let held = keep(&path, received(rec.clone(), now), &exp(), now).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), rec);
    assert_eq!(held.counts.v4.prefixes, 1);
    assert_eq!(held.counts.v6.prefixes, 1);
    assert!(held.attested);
    // No temp file left beside it.
    let names: Vec<_> = std::fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from(REPLICA_FILE_NAME)]);
    let ledger = read_and_judge(&path, &exp().at(now)).unwrap();
    assert_eq!(ledger.counts, held.counts);
}

#[test]
fn a_rejected_push_leaves_the_previous_replica_in_place() {
    let d = tmpdir("reject");
    let path = d.join(REPLICA_FILE_NAME);
    let now = now_unix();
    let good = record(0);
    keep(&path, received(good.clone(), now), &exp(), now).unwrap();
    let cases: Vec<(Vec<u8>, u64, &str)> = vec![
        // Its oldest routes past max-age.
        (
            record(RouteLedgerSpec::default().max_age_secs + 1),
            now,
            "too-old",
        ),
        // The sender's clock two minutes ahead.
        (record(0), now + 120, "clock-skew"),
        // ...or behind.
        (record(0), now - 120, "clock-skew"),
        // Another route source.
        (
            encode(
                &LedgerMeta {
                    identity: "bgp listen 192.0.2.9 port 179 local-as 1 peer-as 1 peer-ip any"
                        .into(),
                    ..meta(0)
                },
                &routes(),
            )
            .unwrap(),
            now,
            "identity",
        ),
        // Not a record.
        (vec![0u8; 64], now, "corrupt"),
    ];
    for (rec, sender_now, code) in cases {
        let r = keep(&path, received(rec, sender_now), &exp(), now).unwrap_err();
        assert_eq!(r.code(), code, "{r:?}");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            good,
            "{code} replaced the replica"
        );
    }
}

#[test]
fn an_unattested_or_differently_attested_replica_is_kept_unattested() {
    let d = tmpdir("unattested");
    let path = d.join(REPLICA_FILE_NAME);
    let now = now_unix();
    for attested_for in ["", "frr 192.0.2.1=ipv4 192.0.2.2=ipv4"] {
        let rec = encode(
            &LedgerMeta {
                attested_for: attested_for.into(),
                ..meta(0)
            },
            &routes(),
        )
        .unwrap();
        let held = keep(&path, received(rec, now), &exp(), now).unwrap();
        assert!(!held.attested, "{attested_for:?}");
    }
}

fn adopter(dir: &Path) -> (Adopter, SharedReplicaStatus) {
    let status = shared_status();
    (
        Adopter {
            path: dir.join(REPLICA_FILE_NAME),
            exp: shared_expectations(exp()),
            status: status.clone(),
        },
        status,
    )
}

#[test]
fn adoption_reads_the_kept_replica_and_records_it() {
    let d = tmpdir("adopt");
    let now = now_unix();
    keep(
        &d.join(REPLICA_FILE_NAME),
        received(record(10), now),
        &exp(),
        now,
    )
    .unwrap();
    let (a, status) = adopter(&d);
    let ledger = a.adopt().unwrap();
    assert!(ledger.attested);
    assert_eq!(ledger.counts.prefixes(), 2);
    assert!(matches!(
        status.lock().unwrap().adoption,
        Some(Adoption::Adopted { attested: true, .. })
    ));
    // Not consumed: it stays until the next push replaces it.
    assert!(d.join(REPLICA_FILE_NAME).exists());
}

#[test]
fn adoption_without_a_replica_is_refused_by_name() {
    let d = tmpdir("adopt-none");
    let (a, status) = adopter(&d);
    assert_eq!(a.adopt().unwrap_err(), Refusal::Missing);
    let st = status.lock().unwrap();
    match &st.adoption {
        Some(Adoption::NotAdopted { code, detail, .. }) => {
            assert_eq!(*code, "missing");
            assert_eq!(detail, "no replica received yet");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn adoption_judges_the_replica_as_of_now() {
    // Kept when young enough; refused at the connect once it has aged
    // past max-age (written here already old, which is the same reading).
    let d = tmpdir("adopt-old");
    let path = d.join(REPLICA_FILE_NAME);
    crate::fib::route_ledger::write_file(
        &path,
        &record(RouteLedgerSpec::default().max_age_secs + 5),
    )
    .unwrap();
    let (a, _) = adopter(&d);
    assert!(matches!(a.adopt().unwrap_err(), Refusal::TooOld { .. }));
}

#[test]
fn a_tampered_replica_on_disk_is_refused_at_adoption() {
    let d = tmpdir("adopt-tamper");
    let path = d.join(REPLICA_FILE_NAME);
    let mut rec = record(0);
    let mid = rec.len() / 2;
    rec[mid] ^= 0xff;
    crate::fib::route_ledger::write_file(&path, &rec).unwrap();
    let (a, _) = adopter(&d);
    assert!(matches!(a.adopt().unwrap_err(), Refusal::Corrupt(_)));
}

fn free_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn snapshot(rec: Vec<u8>) -> Snapshot {
    Snapshot {
        counts: crate::fib::route_ledger::RouteLedger::decode(rec.clone())
            .unwrap()
            .counts,
        bytes: rec,
        written_at_unix: now_unix(),
        confirmed_at_unix: now_unix(),
        attested: true,
        took: Duration::from_millis(1),
    }
}

#[test]
fn a_listener_keeps_a_push_from_its_peer_and_says_so() {
    let d = tmpdir("listen");
    let on = free_port();
    let status = shared_status();
    let _w = spawn_listener(
        ListenConfig {
            on,
            from: "127.0.0.1".parse().unwrap(),
            key: key_file(&d),
            dir: d.clone(),
            exp: shared_expectations(exp()),
        },
        status.clone(),
    )
    .unwrap();
    wait_for("the listener to bind", || {
        status
            .lock()
            .unwrap()
            .listen
            .as_ref()
            .unwrap()
            .bound
            .is_ok()
    });
    let cfg = PushConfig {
        to: on,
        key: key_file(&d),
        every: Duration::from_secs(60),
    };
    let rec = record(0);
    push_snapshot(&cfg, &snapshot(rec.clone()), Duration::from_secs(10)).unwrap();
    assert_eq!(std::fs::read(d.join(REPLICA_FILE_NAME)).unwrap(), rec);
    {
        let st = status.lock().unwrap();
        let l = st.listen.as_ref().unwrap();
        assert_eq!(l.kept_total, 1);
        assert!(l.rejecting.is_none());
        assert_eq!(l.held.as_ref().unwrap().counts.v4.prefixes, 1);
    }
    // A stale one is rejected, the pusher hears why, and the kept one stays.
    let stale = record(RouteLedgerSpec::default().max_age_secs + 60);
    let e = push_snapshot(&cfg, &snapshot(stale), Duration::from_secs(10)).unwrap_err();
    assert!(e.contains("the standby rejected it"), "{e}");
    assert!(e.contains("past max-age"), "{e}");
    assert_eq!(std::fs::read(d.join(REPLICA_FILE_NAME)).unwrap(), rec);
    let st = status.lock().unwrap();
    let l = st.listen.as_ref().unwrap();
    assert_eq!(l.rejected_total, 1);
    assert_eq!(l.rejecting.as_ref().unwrap().1, "too-old");
    let row = st.subsystem_health(now_unix());
    assert_eq!(row.state, HealthState::Degraded);
    assert!(row.message.unwrap().contains("last push rejected"));
}

#[test]
fn a_listener_ignores_every_other_address() {
    let d = tmpdir("listen-from");
    let on = free_port();
    let status = shared_status();
    let _w = spawn_listener(
        ListenConfig {
            on,
            from: "192.0.2.200".parse().unwrap(),
            key: key_file(&d),
            dir: d.clone(),
            exp: shared_expectations(exp()),
        },
        status.clone(),
    )
    .unwrap();
    wait_for("the listener to bind", || {
        status
            .lock()
            .unwrap()
            .listen
            .as_ref()
            .unwrap()
            .bound
            .is_ok()
    });
    let cfg = PushConfig {
        to: on,
        key: key_file(&d),
        every: Duration::from_secs(60),
    };
    let e = push_snapshot(&cfg, &snapshot(record(0)), Duration::from_secs(10)).unwrap_err();
    assert!(e.starts_with("connection:"), "{e}");
    assert!(!d.join(REPLICA_FILE_NAME).exists());
    let st = status.lock().unwrap();
    let l = st.listen.as_ref().unwrap();
    // Closed unread: neither kept nor counted as a rejected push.
    assert_eq!((l.kept_total, l.rejected_total), (0, 0));
}

#[test]
fn same_peer_reads_a_mapped_address_as_its_ipv4() {
    let v4: IpAddr = "192.0.2.2".parse().unwrap();
    assert!(same_peer("::ffff:192.0.2.2".parse().unwrap(), v4));
    assert!(same_peer(v4, v4));
    assert!(!same_peer("192.0.2.3".parse().unwrap(), v4));
    let v6: IpAddr = "2001:db8::2".parse().unwrap();
    assert!(same_peer(v6, v6));
    assert!(!same_peer(v4, v6));
}

#[test]
fn the_pusher_pushes_on_its_interval_and_reports_failures_once() {
    // No listener: every push fails to connect.
    let d = tmpdir("pusher");
    let status = shared_status();
    record_push(&status, Err("connection: refused".into()));
    assert!(
        status.lock().unwrap().push.is_none(),
        "no pusher, nothing recorded"
    );
    status.lock().unwrap().push = Some(PushStatus {
        to: free_port(),
        every_secs: 60,
        last_kept: None,
        failing: None,
        idle: None,
        kept_total: 0,
        failed_total: 0,
    });
    record_push(&status, Err("connection: refused".into()));
    record_push(&status, Err("connection: refused".into()));
    {
        let st = status.lock().unwrap();
        let p = st.push.as_ref().unwrap();
        assert_eq!(p.failed_total, 2);
        assert!(p.failing.is_some());
        assert_eq!(st.subsystem_health(now_unix()).state, HealthState::Degraded);
    }
    record_push(
        &status,
        Ok(Ok((snapshot(record(0)), Duration::from_millis(3)))),
    );
    let st = status.lock().unwrap();
    let p = st.push.as_ref().unwrap();
    assert!(p.failing.is_none());
    assert_eq!(p.kept_total, 1);
    let row = st.subsystem_health(now_unix());
    assert_eq!(row.state, HealthState::Healthy);
    let msg = row.message.unwrap();
    assert!(
        msg.contains("kept 0s ago, 1 IPv4 + 1 IPv6, attested"),
        "{msg}"
    );
    let _ = d;
}

#[test]
fn a_stopped_pusher_exits_without_pushing() {
    let status = shared_status();
    let pushed = Arc::new(AtomicBool::new(false));
    let mut w = {
        let pushed = pushed.clone();
        spawn_pusher(
            PushConfig {
                to: free_port(),
                key: "/nonexistent".into(),
                every: Duration::from_secs(3600),
            },
            status,
            PushGate::new(),
            move || {
                pushed.store(true, Ordering::Release);
                Err("unused".into())
            },
        )
        .unwrap()
    };
    let started = Instant::now();
    w.stop();
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!pushed.load(Ordering::Acquire));
}

#[test]
fn the_row_says_what_a_failover_would_seed_from() {
    let now = now_unix();
    let held = |age: u64| HeldReplica {
        received_at_unix: now,
        written_at_unix: now - age,
        confirmed_at_unix: now - age,
        counts: LedgerCounts {
            v4: crate::fib::route_ledger::FamilyCounts {
                prefixes: 1_100_000,
                advertisements: 1_100_000,
            },
            v6: crate::fib::route_ledger::FamilyCounts {
                prefixes: 260_000,
                advertisements: 260_000,
            },
        },
        attested: true,
        writer_version: "0.6.8".into(),
        skew_secs: 0,
    };
    let listen = |h: Option<HeldReplica>| ListenStatus {
        on: "198.51.100.1:7179".parse().unwrap(),
        from: "198.51.100.2".parse().unwrap(),
        bound: Ok(()),
        held: h,
        rejecting: None,
        refused_at_start: None,
        kept_total: 1,
        rejected_total: 0,
        max_age_secs: 1800,
    };
    let st = ReplicaStatus {
        listen: Some(listen(Some(held(120)))),
        ..Default::default()
    };
    let row = st.subsystem_health(now);
    assert_eq!(row.state, HealthState::Healthy);
    assert_eq!(
        row.message.unwrap(),
        "listen on 198.51.100.1:7179 from 198.51.100.2: holding 1100000 IPv4 + 260000 IPv6, 2m \
         old, attested"
    );
    let st = ReplicaStatus {
        listen: Some(listen(Some(held(1900)))),
        ..Default::default()
    };
    let row = st.subsystem_health(now);
    assert_eq!(row.state, HealthState::Degraded);
    assert!(row
        .message
        .unwrap()
        .ends_with("past max-age: would load cold"));
    let st = ReplicaStatus {
        listen: Some(listen(None)),
        adoption: Some(Adoption::NotAdopted {
            at_unix: now,
            code: "missing",
            detail: "no replica received yet".into(),
        }),
        ..Default::default()
    };
    assert_eq!(
        st.subsystem_health(now).message.unwrap(),
        "listen on 198.51.100.1:7179 from 198.51.100.2: no replica yet; not adopted: no replica \
         received yet"
    );
    let mut out = String::new();
    ReplicaStatus {
        listen: Some(listen(Some(held(120)))),
        adoption: Some(Adoption::Adopted {
            at_unix: now,
            written_at_unix: now,
            confirmed_at_unix: now,
            counts: LedgerCounts::default(),
            attested: true,
        }),
        ..Default::default()
    }
    .render_metrics(now, &mut out);
    assert!(
        out.contains("packetframe_fib_route_ledger_replica_age_seconds{module=\"fast-path\"} 120")
    );
    assert!(out.contains("packetframe_fib_route_ledger_replica_adopted{module=\"fast-path\"} 1"));
    assert!(out.contains(
        "packetframe_fib_route_ledger_replica_received_total{module=\"fast-path\",outcome=\"kept\"} 1"
    ));
}

#[test]
fn a_passive_box_has_nothing_to_push_and_that_is_healthy() {
    let status = shared_status();
    status.lock().unwrap().push = Some(PushStatus {
        to: "198.51.100.2:7179".parse().unwrap(),
        every_secs: 300,
        last_kept: None,
        failing: None,
        idle: None,
        kept_total: 0,
        failed_total: 0,
    });
    record_push(&status, Ok(Err(NOTHING_NO_ROUTES)));
    let row = status.lock().unwrap().subsystem_health(now_unix());
    assert_eq!(row.state, HealthState::Healthy);
    assert_eq!(
        row.message.unwrap(),
        "push to 198.51.100.2:7179: nothing to push (no route-source routes here)"
    );
}

#[test]
fn an_old_replica_alarms_only_where_it_could_still_be_adopted() {
    let now = now_unix();
    let old = HeldReplica {
        received_at_unix: now,
        written_at_unix: now - 4000,
        confirmed_at_unix: now - 4000,
        counts: LedgerCounts::default(),
        attested: true,
        writer_version: "0.6.8".into(),
        skew_secs: 0,
    };
    let listen = ListenStatus {
        on: "198.51.100.1:7179".parse().unwrap(),
        from: "198.51.100.2".parse().unwrap(),
        bound: Ok(()),
        held: Some(old),
        rejecting: None,
        refused_at_start: None,
        kept_total: 1,
        rejected_total: 0,
        max_age_secs: 1800,
    };
    let push = |idle: bool| PushStatus {
        to: "198.51.100.2:7179".parse().unwrap(),
        every_secs: 300,
        last_kept: None,
        failing: None,
        idle: idle.then_some(NOTHING_UNCONFIRMED),
        kept_total: u64::from(!idle),
        failed_total: 0,
    };
    // The standby, waiting: an old replica means a cold load.
    let standby = ReplicaStatus {
        push: Some(push(true)),
        listen: Some(listen.clone()),
        adoption: None,
    };
    assert_eq!(standby.subsystem_health(now).state, HealthState::Degraded);
    // The primary, pushing its own table: the replica is no use to it.
    let primary = ReplicaStatus {
        push: Some(push(false)),
        listen: Some(listen.clone()),
        adoption: None,
    };
    let row = primary.subsystem_health(now);
    assert_eq!(row.state, HealthState::Healthy, "{row:?}");
    assert!(row.message.unwrap().contains("past max-age"));
    // Past the one adoption, likewise.
    let decided = ReplicaStatus {
        push: None,
        listen: Some(listen),
        adoption: Some(Adoption::NotAdopted {
            at_unix: now,
            code: "too-old",
            detail: "routes last confirmed 1h ago, past max-age 30m".into(),
        }),
    };
    assert_eq!(decided.subsystem_health(now).state, HealthState::Healthy);
}

#[test]
fn a_reload_reaches_the_listener_and_the_adoption() {
    let d = tmpdir("reload");
    let on = free_port();
    let status = shared_status();
    let shared = shared_expectations(exp());
    let _w = spawn_listener(
        ListenConfig {
            on,
            from: "127.0.0.1".parse().unwrap(),
            key: key_file(&d),
            dir: d.clone(),
            exp: shared.clone(),
        },
        status.clone(),
    )
    .unwrap();
    wait_for("the listener to bind", || {
        status
            .lock()
            .unwrap()
            .listen
            .as_ref()
            .unwrap()
            .bound
            .is_ok()
    });
    let cfg = PushConfig {
        to: on,
        key: key_file(&d),
        every: Duration::from_secs(60),
    };
    // Ten minutes old: inside the default max-age.
    let rec = record(600);
    push_snapshot(&cfg, &snapshot(rec.clone()), Duration::from_secs(10)).unwrap();
    let adopter = Adopter {
        path: d.join(REPLICA_FILE_NAME),
        exp: shared.clone(),
        status: status.clone(),
    };
    assert!(adopter.adopt().is_ok());
    // A reload lowers max-age under its age: the same push is now
    // rejected, the adoption refuses what is kept, and the row says so.
    let mut lower = exp();
    lower.spec.max_age_secs = 300;
    set_expectations(&shared, &status, lower);
    let e = push_snapshot(&cfg, &snapshot(rec), Duration::from_secs(10)).unwrap_err();
    assert!(e.contains("past max-age"), "{e}");
    assert_eq!(adopter.adopt().unwrap_err().code(), "too-old");
    let st = status.lock().unwrap();
    assert_eq!(st.listen.as_ref().unwrap().max_age_secs, 300);
}

#[test]
fn a_kept_replica_refused_at_start_is_reported() {
    let d = tmpdir("refused-at-start");
    let now = now_unix();
    keep(
        &d.join(REPLICA_FILE_NAME),
        received(record(600), now),
        &exp(),
        now,
    )
    .unwrap();
    // The next start has a max-age under the replica's age.
    let mut lower = exp();
    lower.spec.max_age_secs = 300;
    let status = shared_status();
    let _w = spawn_listener(
        ListenConfig {
            on: free_port(),
            from: "127.0.0.1".parse().unwrap(),
            key: key_file(&d),
            dir: d.clone(),
            exp: shared_expectations(lower),
        },
        status.clone(),
    )
    .unwrap();
    wait_for("the listener to look at what was kept", || {
        status
            .lock()
            .unwrap()
            .listen
            .as_ref()
            .unwrap()
            .refused_at_start
            .is_some()
    });
    let st = status.lock().unwrap();
    let l = st.listen.as_ref().unwrap();
    assert!(l.held.is_none());
    assert_eq!(l.refused_at_start.as_ref().unwrap().0, "too-old");
    let row = st.subsystem_health(now_unix());
    assert_eq!(row.state, HealthState::Degraded);
    let msg = row.message.unwrap();
    assert!(
        msg.contains("the replica kept before this start: "),
        "{msg}"
    );
}

#[test]
fn no_periodic_push_lands_after_the_gate_closes() {
    // Nothing listens: a push would be recorded as a failure.
    let status = shared_status();
    let gate = PushGate::new();
    let took = Arc::new(AtomicBool::new(false));
    let mut w = {
        let (gate, took) = (gate.clone(), took.clone());
        spawn_pusher(
            PushConfig {
                to: free_port(),
                key: "/nonexistent".into(),
                every: Duration::from_millis(50),
            },
            status.clone(),
            gate.clone(),
            move || {
                // The stop's final push begins while this snapshot is
                // being taken.
                gate.close();
                took.store(true, Ordering::Release);
                Ok(Ok(snapshot(record(0))))
            },
        )
        .unwrap()
    };
    wait_for("the snapshot", || took.load(Ordering::Acquire));
    std::thread::sleep(Duration::from_millis(300));
    w.stop();
    let st = status.lock().unwrap();
    let p = st.push.as_ref().unwrap();
    assert_eq!((p.kept_total, p.failed_total), (0, 0));
}

#[test]
fn the_final_push_waits_for_a_periodic_push_under_way() {
    let d = tmpdir("final-waits");
    let on = free_port();
    let status = shared_status();
    let _w = spawn_listener(
        ListenConfig {
            on,
            from: "127.0.0.1".parse().unwrap(),
            key: key_file(&d),
            dir: d.clone(),
            exp: shared_expectations(exp()),
        },
        status.clone(),
    )
    .unwrap();
    wait_for("the listener to bind", || {
        status
            .lock()
            .unwrap()
            .listen
            .as_ref()
            .unwrap()
            .bound
            .is_ok()
    });
    let cfg = PushConfig {
        to: on,
        key: key_file(&d),
        every: Duration::from_secs(60),
    };
    let gate = PushGate::new();
    // A periodic push holds the turn.
    let turn = gate.turn();
    let fin = {
        let (cfg, gate) = (cfg.clone(), gate.clone());
        std::thread::spawn(move || push_final(&cfg, &gate, &snapshot(record(0))))
    };
    std::thread::sleep(Duration::from_millis(300));
    assert!(gate.is_closed());
    assert!(!d.join(REPLICA_FILE_NAME).exists(), "it went ahead");
    drop(turn);
    fin.join().unwrap().unwrap();
    assert!(d.join(REPLICA_FILE_NAME).exists());
}

/// The tag is plain HMAC-SHA256 over the domain and the bytes, so a
/// primary and a standby on different releases (or different hmac/sha2
/// crate versions) agree on it. Expected value from Python's `hmac`.
#[test]
fn the_tag_is_hmac_sha256_over_the_domain_and_the_bytes() {
    let mut m = key().mac();
    m.update(b"nonce");
    m.update(b"header");
    m.update(b"record");
    let want = "ceaa46742746bce79edff2f7b103eb6c0b5e4387b85dc3df74f314e228ed7291";
    let got: String = m
        .clone()
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(got, want);
    let mut bytes = [0u8; TAG_LEN];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&want[2 * i..2 * i + 2], 16).unwrap();
    }
    assert!(m.clone().verify_slice(&bytes).is_ok());
    bytes[0] ^= 1;
    assert!(m.verify_slice(&bytes).is_err());
}
