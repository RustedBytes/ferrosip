//! `ferrosip.v1.Stats`: the statistics registry (`sip_core::stats`), once
//! or as a stream of snapshots with the change of each value.

use crate::pb;
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::mpsc;
use tonic::{Request, Response, Status};

pub struct StatsSvc;

/// What `sip_core::stats::get_kinds` takes: empty means every statistic.
fn spec(s: &str) -> String {
    let s = s.trim();
    if s.is_empty() { "all".into() } else { s.to_string() }
}

/// A snapshot of `spec`, with each value's change since `prev` (updated).
pub fn snapshot(spec: &str, prev: Option<&mut HashMap<(String, String), i64>>) -> pb::StatsSnapshot {
    let now = sip_core::stats::get_kinds(spec);
    let stats = match prev {
        Some(prev) => now
            .into_iter()
            .map(|(group, name, value, counter)| {
                let key = (group, name);
                let delta = prev.get(&key).map_or(0, |p| value.saturating_sub(*p));
                prev.insert(key.clone(), value);
                pb::Stat { group: key.0, name: key.1, value, counter, delta }
            })
            .collect(),
        None => now.into_iter().map(|(group, name, value, counter)| pb::Stat { group, name, value, counter, delta: 0 }).collect(),
    };
    pb::StatsSnapshot { time_unix_ms: sip_core::time::unix_ms(), stats }
}

#[tonic::async_trait]
impl pb::stats_server::Stats for StatsSvc {
    async fn get(&self, req: Request<pb::GetStatsRequest>) -> Result<Response<pb::StatsSnapshot>, Status> {
        let spec = spec(&req.into_inner().spec);
        // Gauges may walk a table (usrloc): off the async threads.
        let snap = tokio::task::spawn_blocking(move || snapshot(&spec, None)).await.map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(snap))
    }

    type WatchStream = tokio_stream::wrappers::ReceiverStream<Result<pb::StatsSnapshot, Status>>;

    async fn watch(&self, req: Request<pb::WatchStatsRequest>) -> Result<Response<Self::WatchStream>, Status> {
        let r = req.into_inner();
        let ms = if r.interval_ms == 0 { 1000 } else { r.interval_ms };
        if ms < 100 {
            return Err(Status::invalid_argument("interval_ms: at least 100"));
        }
        let spec = spec(&r.spec);
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(u64::from(ms)));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut prev = HashMap::new();
            loop {
                tick.tick().await;
                let (s, p) = (spec.clone(), std::mem::take(&mut prev));
                let Ok((snap, p)) = tokio::task::spawn_blocking(move || {
                    let mut p = p;
                    (snapshot(&s, Some(&mut p)), p)
                })
                .await
                else {
                    return;
                };
                prev = p;
                // The client went away: stop.
                if tx.send(Ok(snap)).await.is_err() {
                    return;
                }
            }
        });
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb::stats_server::Stats;
    use tokio_stream::StreamExt;

    #[tokio::test]
    async fn snapshots_and_deltas() {
        let c = sip_core::stats::counter("grpctest", "hits");
        sip_core::stats::gauge("grpctest", "level", || 42);
        sip_core::stats::inc(c);
        let one = StatsSvc.get(Request::new(pb::GetStatsRequest { spec: "grpctest:".into() })).await.unwrap().into_inner();
        let names: Vec<_> = one.stats.iter().map(|s| (s.name.as_str(), s.value, s.counter, s.delta)).collect();
        assert_eq!(names, vec![("hits", 1, true, 0), ("level", 42, false, 0)]);
        assert!(one.time_unix_ms > 0);

        let bad = StatsSvc.watch(Request::new(pb::WatchStatsRequest { spec: "grpctest:".into(), interval_ms: 10 })).await;
        assert_eq!(bad.map(|_| ()).unwrap_err().code(), tonic::Code::InvalidArgument);
        let mut w = StatsSvc.watch(Request::new(pb::WatchStatsRequest { spec: "grpctest:hits".into(), interval_ms: 100 })).await.unwrap().into_inner();
        let first = w.next().await.unwrap().unwrap();
        assert_eq!((first.stats.len(), first.stats[0].delta), (1, 0));
        for _ in 0..3 {
            sip_core::stats::inc(c);
        }
        let second = w.next().await.unwrap().unwrap();
        assert_eq!((second.stats[0].value, second.stats[0].delta), (4, 3));
        assert!(StatsSvc.get(Request::new(pb::GetStatsRequest { spec: String::new() })).await.unwrap().into_inner().stats.len() >= 2, "empty: all");
    }
}
