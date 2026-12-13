//! CPU pressure while applying a route ledger. A Tokio task can change
//! threads at every yield. Read /proc/thread-self/schedstat around
//! each synchronous chunk, never across a yield or a neighbour drain.
//! Keep nanoseconds until the end so sub-millisecond waits add up.
//!
//! Use the VPP sender's observation window and wait floor. A seed has
//! no exclusive core. Try a single migration per window, and only to
//! a mostly idle CPU within the worker's existing placement.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use packetframe_common::{events::Event, placement};

const WINDOW: Duration = Duration::from_secs(2);
const WAIT_FLOOR: Duration = Duration::from_millis(200);

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct Time {
    cpu: Duration,
    wait: Duration,
}

impl Time {
    fn parse(raw: &str) -> Option<Self> {
        let mut it = raw.split_whitespace();
        let time = Self {
            cpu: Duration::from_nanos(it.next()?.parse().ok()?),
            wait: Duration::from_nanos(it.next()?.parse().ok()?),
        };
        (time != Self::default()).then_some(time)
    }

    fn read() -> Option<Self> {
        Self::parse(&std::fs::read_to_string("/proc/thread-self/schedstat").ok()?)
    }

    fn since(self, before: Self) -> Option<Self> {
        Some(Self {
            cpu: self.cpu.checked_sub(before.cpu)?,
            wait: self.wait.checked_sub(before.wait)?,
        })
    }
}

/// Per-CPU ticks from /proc/stat. The first eight fields include IRQ,
/// softirq, iowait and steal as busy. Guest times are already in user/nice.
type Ticks = BTreeMap<u16, (u64, u64)>;

fn ticks(raw: &str) -> Option<Ticks> {
    let mut out = Ticks::new();
    for line in raw.lines().filter(|l| l.starts_with("cpu")) {
        let mut it = line.split_whitespace();
        let id = it.next()?.strip_prefix("cpu")?;
        if id.is_empty() {
            continue; // aggregate
        }
        let mut total = 0u64;
        let mut idle = 0;
        for i in 0..8 {
            let n = it.next()?.parse::<u64>().ok()?;
            total = total.checked_add(n)?;
            if i == 3 {
                idle = n;
            }
        }
        out.insert(id.parse().ok()?, (idle, total));
    }
    Some(out)
}

fn snapshot() -> Option<Ticks> {
    if placement::published()?.len() < 2 {
        return None;
    }
    ticks(&std::fs::read_to_string("/proc/stat").ok()?)
}

/// At least three quarters idle over the same interval, quietest first.
/// Missing CPUs, resets and zero-length intervals are not evidence.
fn spare(before: &Ticks, after: &Ticks) -> Vec<u16> {
    let mut ranked: Vec<_> = after
        .iter()
        .filter_map(|(&cpu, &(idle, total))| {
            let &(old_idle, old_total) = before.get(&cpu)?;
            let idle = idle.checked_sub(old_idle)?;
            let total = total.checked_sub(old_total)?;
            if total == 0 || idle > total {
                return None;
            }
            let pct = u128::from(idle) * 100 / u128::from(total);
            (pct >= 75).then_some((100 - pct, cpu))
        })
        .collect();
    ranked.sort_unstable();
    ranked.into_iter().map(|(_, cpu)| cpu).collect()
}

pub(super) struct SeedCpu {
    total: Option<Time>,
    chunks: Duration,
    since: Instant,
    baseline: Time,
    ticks: Option<Ticks>,
    moves: u64,
    disabled: bool,
}

impl SeedCpu {
    pub(super) fn new() -> Self {
        Self {
            total: Some(Time::default()),
            chunks: Duration::ZERO,
            since: Instant::now(),
            baseline: Time::default(),
            ticks: snapshot(),
            moves: 0,
            disabled: false,
        }
    }

    fn candidates(&mut self, now: Instant, sample: impl FnOnce() -> Option<Ticks>) -> Vec<u16> {
        let Some(total) = self.total else {
            return vec![];
        };
        if self.disabled || now.duration_since(self.since) < WINDOW {
            return vec![];
        }
        self.since = now;
        let elapsed = total.since(self.baseline);
        self.baseline = total;
        let prev = std::mem::replace(&mut self.ticks, sample());
        match (elapsed, prev, &self.ticks) {
            (Some(t), Some(before), Some(after)) if t.wait >= WAIT_FLOOR && t.wait > t.cpu => {
                spare(&before, after)
            }
            _ => vec![],
        }
    }

    pub(super) fn begin(&mut self) -> Chunk {
        let chunk = Chunk {
            started: Instant::now(),
            before: self.total.and_then(|_| Time::read()),
        };
        if chunk.before.is_none() {
            return chunk;
        }
        let idle = self.candidates(chunk.started, snapshot);
        if !idle.is_empty() {
            match placement::prefer_idle(&idle) {
                Ok(Some(cpu)) => {
                    self.moves += 1;
                    tracing::info!(cpu, "route ledger seed waited longer for CPU than it ran; moved to a quieter control-plane CPU");
                }
                Ok(None) => {}
                Err(e) => {
                    self.disabled = true;
                    tracing::warn!(error = %e, "seed CPU migration or affinity restore failed; no more moves this seed");
                }
            }
        }
        chunk
    }

    pub(super) fn end(&mut self, chunk: Chunk) {
        let delta = chunk.before.and_then(|before| Time::read()?.since(before));
        self.account(chunk.started.elapsed(), delta);
    }

    fn account(&mut self, wall: Duration, delta: Option<Time>) {
        self.chunks += wall;
        // Never report a partial sum as a whole seed, or act on one.
        self.total = self.total.zip(delta).map(|(t, d)| Time {
            cpu: t.cpu + d.cpu,
            wait: t.wait + d.wait,
        });
    }

    pub(super) fn report(&self, mut ev: Event) -> Event {
        if let Some(t) = self.total {
            ev = ev
                .field("seed_cpu_ms", t.cpu.as_millis() as u64)
                .field("seed_wait_ms", t.wait.as_millis() as u64);
        }
        ev.field("seed_chunk_ms", self.chunks.as_millis() as u64)
            .field("seed_cpu_moves", self.moves)
    }
}

pub(super) struct Chunk {
    started: Instant,
    before: Option<Time>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration as D;

    fn event() -> Event {
        Event::info(
            "fast-path",
            packetframe_common::events::kind::ROUTE_LEDGER_SEEDED,
        )
    }

    #[test]
    fn chunk_pairs_follow_the_task_across_workers_and_keep_fractional_waits() {
        let mut seed = SeedCpu::new();
        // The second worker has a much smaller lifetime CPU counter.
        for (before, after) in [
            ("9100000000 12000000 40", "9103000000 12600000 41"),
            ("10000000 2000000 3", "12000000 2600000 4"),
        ] {
            seed.account(
                D::from_millis(4),
                Time::parse(after)
                    .unwrap()
                    .since(Time::parse(before).unwrap()),
            );
        }
        let fields = seed.report(event()).into_record().fields;
        assert_eq!(fields["seed_cpu_ms"], 5);
        assert_eq!(fields["seed_wait_ms"], 1);
        assert_eq!(fields["seed_chunk_ms"], 8);
        assert_eq!(fields["seed_cpu_moves"], 0);
    }

    #[test]
    fn unreadable_or_regressing_clock_disables_moves_and_partial_totals() {
        for bad in ["", "0 0 0", "1", "1 x 1"] {
            assert_eq!(Time::parse(bad), None);
        }
        let mut seed = SeedCpu::new();
        let chunk = seed.begin();
        seed.end(chunk);
        let backwards = Time::parse("5 6 7")
            .unwrap()
            .since(Time::parse("6 4 5").unwrap());
        assert_eq!(backwards, None);
        seed.account(WINDOW, backwards);
        seed.account(
            WINDOW,
            Some(Time {
                cpu: D::ZERO,
                wait: WINDOW,
            }),
        );
        assert!(seed
            .candidates(seed.since + WINDOW, || panic!("disabled"))
            .is_empty());
        let fields = seed.report(event()).into_record().fields;
        assert!(fields.contains_key("seed_chunk_ms"));
        assert!(!fields.contains_key("seed_cpu_ms"));
        assert!(!fields.contains_key("seed_wait_ms"));
    }

    #[test]
    fn idle_ticks_exclude_softirq_steal_and_guest_double_counting() {
        let before =
            ticks("cpu 0\ncpu5 0 0 0 0 0 0 0 0\ncpu8 0 0 0 0 0 0 0 0\ncpu9 0 0 0 0 0 0 0 0")
                .unwrap();
        let after = ticks("cpu5 10 0 0 75 0 0 15 0 10 0\ncpu8 0 0 0 74 0 0 0 26\ncpu9 0 0 0 80 20 0 0 0\ncpu12 0 0 0 100 0 0 0 0\nintr 1").unwrap();
        assert_eq!(spare(&before, &after), [9, 5]);
        assert!(spare(&after, &after).is_empty());
        assert!(spare(&after, &before).is_empty());
        assert!(ticks("cpu5 10 0 0 75").is_none());
    }

    #[test]
    fn only_a_contended_window_with_spare_capacity_can_move() {
        for (cpu_ms, wait_ms, expected) in [
            (100, 199, false), // below the floor
            (200, 200, false), // as much execution as wait
            (199, 200, true),
            (350, 1500, true),
        ] {
            let mut seed = SeedCpu::new();
            let start = seed.since;
            seed.ticks = Some(Ticks::from([(7, (0, 0))]));
            seed.account(
                WINDOW,
                Some(Time {
                    cpu: D::from_millis(cpu_ms),
                    wait: D::from_millis(wait_ms),
                }),
            );
            assert!(seed
                .candidates(start + WINDOW / 2, || panic!("too soon"))
                .is_empty());
            let idle = seed.candidates(start + WINDOW, || Some(Ticks::from([(7, (160, 200))])));
            assert_eq!(!idle.is_empty(), expected);
            assert!(seed
                .candidates(start + WINDOW, || panic!("twice"))
                .is_empty());
            // No pressure now, even though CPU 7 is still free.
            assert!(seed
                .candidates(start + WINDOW * 2, || Some(Ticks::from([(7, (320, 400))])))
                .is_empty());
            // Pressure returns but CPU 7 is busy, then the sample disappears.
            for i in 3..=4 {
                seed.account(
                    WINDOW,
                    Some(Time {
                        cpu: D::ZERO,
                        wait: WINDOW,
                    }),
                );
                assert!(seed
                    .candidates(start + WINDOW * i, || (i == 3)
                        .then(|| Ticks::from([(7, (330, 600))])))
                    .is_empty());
            }
        }
    }
}
