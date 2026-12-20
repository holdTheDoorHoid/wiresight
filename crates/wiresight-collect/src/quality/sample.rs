//! A made-up but realistic history, for checking the interface without
//! running real tests. Written by an ignored test:
//!
//! ```text
//! set WIRESIGHT_SAMPLE_DIR=C:\scratch\appdata
//! cargo test -p wiresight-collect write_sample_history -- --ignored
//! ```
//!
//! Then run the app with `LOCALAPPDATA` set to the same folder.

use std::path::PathBuf;

use super::history::{
    DnsRecord, Hop, HopRole, LatencyRecord, PathRecord, Record, ResolverResult, Role, SpeedRecord,
    Store, TargetResult, Test, WebResult,
};
use super::stats::Latency;
use super::time;

/// Small deterministic random numbers.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> f64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Samples around `base` with some spread and an occasional spike.
    fn rtts(&mut self, n: usize, base: f64, spread: f64, loss: f64) -> (usize, Vec<f64>) {
        let mut out = Vec::new();
        for _ in 0..n {
            if self.next() < loss {
                continue;
            }
            let spike = if self.next() < 0.05 { base * 0.8 } else { 0.0 };
            out.push(
                (base + (self.next() - 0.3) * spread + spike)
                    .max(0.5)
                    .round(),
            );
        }
        (n, out)
    }
}

fn latency(rng: &mut Rng, n: usize, base: f64, spread: f64, loss: f64) -> Latency {
    let (sent, samples) = rng.rtts(n, base, spread, loss);
    Latency::from_samples(sent, &samples)
}

fn evening(at: u64, tz: i32) -> bool {
    let l = time::local(at, tz);
    !l.is_weekend() && (19..23).contains(&l.hour)
}

pub fn generate(now: u64) -> Vec<Record> {
    let mut rng = Rng(42);
    let mut out = Vec::new();
    let start = now - 35 * 86_400;
    // Outages: (start, runs, kind) with kind 0 provider, 1 local, 2 DNS.
    let outages = [
        (now - 3 * 86_400 + 3 * 3600, 4u64, 0u8),
        (now - 10 * 86_400 + 7 * 3600, 2, 1),
        (now - 5 * 86_400 + 13 * 3600, 2, 2),
        (now - 20 * 86_400, 3, 0),
    ];
    let mut at = start;
    while at < now - 300 {
        let tz = time::offset_at(at);
        let busy = evening(at, tz);
        let down = outages
            .iter()
            .find(|(s, runs, _)| at >= *s && at < s + runs * 600)
            .map(|o| o.2);
        let factor = if busy { 1.6 } else { 1.0 };
        let loss = if busy { 0.012 } else { 0.002 };
        let internet_ok = !matches!(down, Some(0) | Some(1));
        let gateway_ok = down != Some(1);
        let mut targets = vec![TargetResult {
            name: "Your router".into(),
            role: Role::Gateway,
            address: Some("192.168.1.1".into()),
            latency: if gateway_ok {
                latency(&mut rng, 10, 2.5, 2.0, 0.0)
            } else {
                Latency::from_samples(10, &[])
            },
        }];
        targets.push(TargetResult {
            name: "Provider's first router".into(),
            role: Role::Provider,
            address: Some("100.72.0.1".into()),
            latency: if internet_ok {
                latency(&mut rng, 10, 8.0 * factor, 3.0, loss)
            } else {
                Latency::from_samples(10, &[])
            },
        });
        for (name, ip, base) in [
            ("Cloudflare", "1.1.1.1", 14.0),
            ("Google", "8.8.8.8", 18.0),
            ("Quad9", "9.9.9.9", 16.0),
        ] {
            targets.push(TargetResult {
                name: name.into(),
                role: Role::Internet,
                address: Some(ip.into()),
                latency: if internet_ok {
                    latency(&mut rng, 10, base * factor, 4.0 * factor, loss)
                } else {
                    Latency::from_samples(10, &[])
                },
            });
        }
        let dns_ok = internet_ok && down != Some(2);
        // Web response times every third run.
        let mut web = Vec::new();
        if (at - start).is_multiple_of(1800) {
            for (name, url, wait, transfer, tls) in [
                (
                    "Google",
                    "https://www.google.com/generate_204",
                    28.0,
                    0.5,
                    22.0,
                ),
                (
                    "Cloudflare",
                    "https://www.cloudflare.com/cdn-cgi/trace",
                    21.0,
                    1.0,
                    18.0,
                ),
                ("Example", "https://example.com/", 95.0, 12.0, 40.0),
            ] {
                let mut r = |base: f64| (base * factor * (0.8 + rng.next() * 0.5)) as f32;
                let result = if !dns_ok {
                    WebResult {
                        name: name.into(),
                        url: url.into(),
                        dns_ms: Some(r(2000.0)),
                        total_ms: Some(r(2000.0)),
                        error: Some("name not found".into()),
                        ..Default::default()
                    }
                } else {
                    let (dns, connect, tls, wait, transfer) =
                        (r(4.0), r(14.0), r(tls), r(wait), r(transfer));
                    WebResult {
                        name: name.into(),
                        url: url.into(),
                        status: Some(if name == "Google" { 204 } else { 200 }),
                        dns_ms: Some(dns),
                        connect_ms: Some(connect),
                        tls_ms: Some(tls),
                        wait_ms: Some(wait),
                        total_ms: Some(dns + connect + tls + wait + transfer),
                        bytes: 1300,
                        error: None,
                    }
                };
                web.push(result);
            }
        }
        out.push(Record {
            at,
            tz,
            manual: false,
            test: Test::Latency(LatencyRecord {
                targets,
                dns_ok: Some(dns_ok),
                dns_ms: dns_ok.then(|| 3.0 + rng.next() as f32 * 20.0),
                web,
            }),
        });
        at += 600;
    }

    // Speed tests every 4 hours, at varied minutes.
    let mut at = start + 1500;
    while at < now - 600 {
        let tz = time::offset_at(at);
        let busy = evening(at, tz);
        let down = if busy { 135.0 } else { 232.0 } * (0.9 + rng.next() * 0.2);
        let up = 18.5 * (0.92 + rng.next() * 0.12);
        let idle = latency(&mut rng, 10, 15.0, 3.0, 0.0);
        let base_down = 85.0 + rng.next() * 60.0;
        let base_up = 40.0 + rng.next() * 30.0;
        let loaded_down = latency(&mut rng, 25, base_down, 30.0, 0.0);
        let loaded_up = latency(&mut rng, 25, base_up, 15.0, 0.0);
        out.push(Record {
            at,
            tz,
            manual: rng.next() < 0.1,
            test: Test::Speed(SpeedRecord {
                server: "speed.cloudflare.com".into(),
                down_mbps: Some(down as f32),
                up_mbps: Some(up as f32),
                idle: Some(idle),
                loaded_down: Some(loaded_down),
                loaded_up: Some(loaded_up),
                bytes: ((down + up) / 8.0 * 8.0 * 1e6) as u64,
                streams: 4,
                error: None,
            }),
        });
        at += 4 * 3600 + (rng.next() * 1800.0) as u64;
    }

    // DNS benchmarks twice a day.
    let servers = [
        (
            "This PC's DNS (router)",
            "192.168.1.1",
            true,
            1.0,
            31.0,
            1.0,
        ),
        ("Cloudflare", "1.1.1.1", false, 9.0, 12.0, 1.0),
        ("Cloudflare", "1.0.0.1", false, 10.0, 13.0, 1.0),
        ("Google", "8.8.8.8", false, 12.0, 22.0, 1.0),
        ("Google", "8.8.4.4", false, 13.0, 24.0, 0.99),
        ("Quad9", "9.9.9.9", false, 15.0, 28.0, 1.0),
        ("OpenDNS", "208.67.222.222", false, 13.0, 25.0, 1.0),
        ("AdGuard", "94.140.14.14", false, 20.0, 41.0, 0.97),
        ("Control D", "76.76.2.0", false, 11.0, 18.0, 1.0),
        ("Cloudflare", "2606:4700:4700::1111", false, 0.0, 0.0, 0.0),
    ];
    let mut at = start + 3000;
    while at < now - 900 {
        let tz = time::offset_at(at);
        let resolvers = servers
            .iter()
            .map(|&(name, address, system, cached, uncached, reliability)| {
                if reliability == 0.0 {
                    return ResolverResult {
                        name: name.into(),
                        address: address.into(),
                        unreachable: true,
                        sent: 1,
                        ..Default::default()
                    };
                }
                let c = latency(&mut rng, 6, cached, cached * 0.3, 0.0);
                let u = latency(&mut rng, 5, uncached, uncached * 0.5, 1.0 - reliability);
                // 12 popular-name queries and one made-up .com name
                // always answered, plus the uncached ones that came back.
                ResolverResult {
                    name: name.into(),
                    address: address.into(),
                    system,
                    cached: c,
                    uncached: u,
                    sent: 18,
                    answered: 13 + u.received,
                    errors: 0,
                    timeouts: 5 - u.received,
                    hijack: false,
                    unreachable: false,
                }
            })
            .collect();
        out.push(Record {
            at,
            tz,
            manual: false,
            test: Test::Dns(DnsRecord { resolvers }),
        });
        at += 12 * 3600;
    }

    // Route traces every 6 hours.
    let hops = [
        ("192.168.1.1", HopRole::Local, 2.0, 0.0),
        ("100.72.0.1", HopRole::Provider, 8.0, 0.0),
        ("10.40.2.1", HopRole::Provider, 9.0, 0.4),
        ("", HopRole::Unknown, 0.0, 1.0),
        ("84.116.130.1", HopRole::Internet, 12.0, 0.0),
        ("141.101.72.1", HopRole::Internet, 13.0, 0.0),
        ("1.1.1.1", HopRole::Internet, 14.0, 0.0),
    ];
    let mut at = start + 4000;
    while at < now - 1200 {
        let tz = time::offset_at(at);
        let factor = if evening(at, tz) { 1.5 } else { 1.0 };
        let path = PathRecord {
            target: "1.1.1.1".into(),
            address: Some("1.1.1.1".into()),
            reached: true,
            hops: hops
                .iter()
                .enumerate()
                .map(|(i, &(address, role, base, loss))| Hop {
                    ttl: (i + 1) as u8,
                    address: (!address.is_empty()).then(|| address.to_owned()),
                    role,
                    latency: latency(&mut rng, 5, base * factor, 3.0, loss),
                })
                .collect(),
        };
        out.push(Record {
            at,
            tz,
            manual: false,
            test: Test::Path(path),
        });
        at += 6 * 3600;
    }
    out.sort_by_key(|r| r.at);
    out
}

#[test]
#[ignore]
fn write_sample_history() {
    let Some(base) = std::env::var_os("WIRESIGHT_SAMPLE_DIR") else {
        panic!("set WIRESIGHT_SAMPLE_DIR to a scratch folder");
    };
    let dir = PathBuf::from(base).join(wiresight_core::APP_NAME);
    let mut store = Store::open(Some(dir.clone()), 64 << 20);
    store.clear();
    let now = time::now();
    for record in generate(now) {
        store.push(record, now, 365, 64 << 20);
    }
    let month = time::local(now, time::offset_at(now)).month_key();
    store.add_month_bytes(month, 1_430 * 1024 * 1024);
    // Preferences with a plan set and scheduled tests left off, so the app
    // sends nothing.
    let settings = serde_json::json!({
        "quality": {
            "enabled": false,
            "plan": { "down_mbps": 250.0, "up_mbps": 20.0 },
            "web": { "enabled": true }
        }
    });
    std::fs::write(
        dir.join("settings.json"),
        serde_json::to_vec_pretty(&settings).expect("json"),
    )
    .expect("write settings");
}

#[test]
fn sample_history_reads_sensibly() {
    let now = 1_797_715_800;
    let records = generate(now);
    let report = super::analysis::build_report(&records, now, &super::Config::default());
    assert!(report.speed_30d.tests > 100);
    assert!(!report.speed_dips.is_empty(), "{:?}", report.summary);
    assert!(report.outages.len() >= 3, "{:?}", report.outages);
    assert_eq!(
        report.dns_advice.as_ref().map(|a| a.best.name.as_str()),
        Some("Cloudflare")
    );
    let day = &report.dashboards[super::dashboard::Range::Day.index()];
    assert_eq!(day.web.len(), 3);
    assert!(day.targets.len() >= 5);
    assert!(day.jitter.is_some() && day.loss.is_some());
}
