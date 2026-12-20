//! Internet page, DNS tools: the DNS check (what your DNS servers really
//! do, with dnscheck.tools' test server and checks of our own) and the
//! authoritative DNS provider speed test. Both run only when asked, on a
//! background thread, and keep their last result on disk.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{self, Color32, CornerRadius, RichText, Sense, Stroke, Ui, Vec2};
use wiresight_collect::quality::authoritative::{self, ProviderRun, Ranking};
use wiresight_collect::quality::catalog::AUTH_PROVIDERS;
use wiresight_collect::quality::dnscheck::{
    self, ALGORITHMS, CheckParams, CheckResult, Dnssec, ServerCheck, ServerKind, SigCase, Verdict,
};
use wiresight_collect::quality::encrypted::Encrypted;
use wiresight_collect::quality::time as qtime;
use wiresight_collect::quality::tools::Job;

use super::internet::{card_title, dash, heading, ms, pct, quality_color, sends, when};
use crate::app::App;
use crate::theme;
use crate::widgets::{self, card};

/// State of the DNS tools kept between frames.
#[derive(Debug, Default)]
pub(crate) struct Tools {
    check: Job<CheckResult>,
    providers: Job<ProviderRun>,
    /// Another DNS server to check, typed by the user.
    extra: String,
    ranking: Ranking,
    /// Result whose egress addresses were handed to address information.
    fed: Option<u64>,
}

impl Tools {
    /// With the last results saved on disk, if any.
    pub(crate) fn load() -> Self {
        let dir = wiresight_collect::data_dir();
        Tools {
            check: Job::new(dir.as_deref().and_then(CheckResult::load)),
            providers: Job::new(dir.as_deref().and_then(ProviderRun::load)),
            ..Default::default()
        }
    }
}

/// How a finding looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tone {
    Good,
    Warn,
    Bad,
    Info,
    Unknown,
}

impl Tone {
    fn color(self) -> Color32 {
        match self {
            Tone::Good => theme::ok(),
            Tone::Warn => theme::warning(),
            Tone::Bad => theme::alert(),
            Tone::Info => theme::notice(),
            Tone::Unknown => theme::faint(),
        }
    }
}

/// One status card.
struct Finding {
    title: &'static str,
    tone: Tone,
    headline: String,
    explain: String,
}

fn finding(
    title: &'static str,
    tone: Tone,
    headline: impl Into<String>,
    explain: impl Into<String>,
) -> Finding {
    Finding {
        title,
        tone,
        headline: headline.into(),
        explain: explain.into(),
    }
}

fn status_card(ui: &mut Ui, f: &Finding) {
    let color = f.tone.color();
    egui::Frame::new()
        .fill(color.gamma_multiply(0.07))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.45)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                widgets::dot(ui, color);
                ui.label(widgets::strong(f.title));
            });
            ui.label(
                RichText::new(f.headline.as_str())
                    .color(color)
                    .family(theme::semibold())
                    .size(15.0),
            );
            ui.add(egui::Label::new(widgets::small(f.explain.as_str())).wrap());
        });
}

/// Cards three to a row.
fn status_grid(ui: &mut Ui, findings: &[Finding]) {
    for row in findings.chunks(3) {
        ui.columns(3, |columns| {
            for (column, f) in columns.iter_mut().zip(row) {
                status_card(column, f);
            }
        });
        ui.add_space(6.0);
    }
}

fn yes_no(value: Option<bool>, yes: &str, no: &str) -> RichText {
    match value {
        Some(true) => RichText::new(yes).color(theme::ok()),
        Some(false) => RichText::new(no).color(theme::warning()),
        None => dash(),
    }
}

fn encrypted_text(e: &Encrypted) -> RichText {
    match e {
        Encrypted::NotChecked => RichText::new("not offered").color(theme::faint()),
        Encrypted::Works { ms: t } => {
            RichText::new(format!("works ({})", ms(*t))).color(theme::ok())
        }
        Encrypted::PortOpen => RichText::new("port 853 open").color(theme::notice()),
        Encrypted::PortClosed => RichText::new("not offered").color(theme::faint()),
        Encrypted::Failed(e) => RichText::new(format!("failed: {e}")).color(theme::warning()),
    }
}

/// The overall findings of a check, worst first within each topic.
fn findings(result: &CheckResult) -> Vec<Finding> {
    let system: Vec<&ServerCheck> = result
        .servers
        .iter()
        .filter(|s| s.system && s.answered > 0)
        .collect();
    let mut out = Vec::new();
    if system.is_empty() {
        out.push(finding(
            "Your DNS",
            Tone::Bad,
            "No answers",
            "None of the DNS servers this PC uses answered. Web sites will not open until \
             that is fixed: check the network connection and the router.",
        ));
        return out;
    }

    // DNSSEC.
    let summaries: Vec<Dnssec> = system.iter().map(|s| s.dnssec_summary()).collect();
    let mldsa_fails = system.iter().any(|s| {
        s.dnssec
            .iter()
            .any(|c| c.alg == 18 && c.case != SigCase::Valid && c.verdict() == Verdict::Fail)
    });
    let note = if mldsa_fails {
        " It does not check the new ML-DSA-44 signatures yet, which few resolvers do."
    } else {
        ""
    };
    let all_validate = summaries.iter().all(|s| *s == Dnssec::Validates);
    out.push(if all_validate {
        finding(
            "DNSSEC",
            Tone::Good,
            "Answers are authenticated",
            format!(
                "Your DNS checks the signatures on signed names and refuses forged or expired \
                 answers.{note}"
            ),
        )
    } else if summaries.contains(&Dnssec::No) {
        finding(
            "DNSSEC",
            Tone::Bad,
            "Answers are not authenticated",
            "Your DNS passed on answers with broken, expired or missing signatures. Signed \
             names get no protection from forgery. Public resolvers such as Cloudflare, Google \
             and Quad9 do check.",
        )
    } else if summaries
        .iter()
        .all(|s| matches!(s, Dnssec::Validates | Dnssec::Unmarked))
    {
        finding(
            "DNSSEC",
            Tone::Good,
            "Forged answers are refused",
            format!(
                "Badly signed answers never reach you, but good answers arrive without the \
                 \"checked\" (AD) mark: your router most likely forwards to a server that \
                 checks, and drops the mark on the way. Programs that rely on the mark cannot \
                 tell.{note}"
            ),
        )
    } else if summaries.contains(&Dnssec::Partial) {
        finding(
            "DNSSEC",
            Tone::Warn,
            "Partly authenticated",
            format!("Some forged answers were refused and some were not.{note}"),
        )
    } else {
        finding(
            "DNSSEC",
            Tone::Unknown,
            "Could not tell",
            "The test names did not answer.",
        )
    });

    // Speed.
    if let Some(rtt) = result.rtt_ms() {
        let tone = if rtt < 60.0 {
            Tone::Good
        } else if rtt < 150.0 {
            Tone::Warn
        } else {
            Tone::Bad
        };
        out.push(finding(
            "Lookup time",
            tone,
            ms(rtt),
            "Average time for names your DNS had never seen, so it had to ask the test \
             server. Cached names are much faster.",
        ));
    }

    // Who answers.
    let owners: Vec<&str> = {
        let mut list: Vec<&str> = result
            .egress
            .iter()
            .map(|e| e.org.as_str())
            .filter(|o| !o.is_empty())
            .collect();
        list.sort_unstable();
        list.dedup();
        list
    };
    out.push(finding(
        "Who looks names up",
        Tone::Info,
        if owners.is_empty() {
            format!("{} addresses", result.egress.len())
        } else {
            owners
                .iter()
                .take(2)
                .copied()
                .collect::<Vec<_>>()
                .join(", ")
        },
        format!(
            "Your lookups reached the internet from {} address{}. Whoever runs them sees every \
             name you look up.",
            result.egress.len(),
            if result.egress.len() == 1 { "" } else { "es" }
        ),
    ));

    // Encryption between this PC and its DNS.
    let encrypted = system.iter().any(|s| s.dot.works() || s.doh.works());
    let local_only = system.iter().all(|s| {
        s.address
            .parse::<IpAddr>()
            .map(|ip| dnscheck::classify(ip, &[]) != ServerKind::Public)
            .unwrap_or(false)
    });
    out.push(if encrypted {
        finding(
            "Encrypted DNS",
            Tone::Good,
            "Available",
            "Your DNS server accepts lookups over TLS or HTTPS. Turn it on in Windows Settings \
             (DNS over HTTPS) so nobody on the way can read or change them.",
        )
    } else if local_only {
        finding(
            "Encrypted DNS",
            Tone::Info,
            "Not between this PC and the router",
            "Lookups go to your router in plain text and on from there. That is normal at home; \
             to encrypt them, pick a public server that offers DNS over HTTPS.",
        )
    } else {
        finding(
            "Encrypted DNS",
            Tone::Warn,
            "Not offered",
            "Your DNS server takes lookups in plain text only, so anyone on the way can read \
             them.",
        )
    });

    // Client subnet.
    let ecs: Vec<&str> = result
        .egress
        .iter()
        .filter_map(|e| e.ecs.as_deref())
        .collect();
    out.push(if ecs.is_empty() {
        finding(
            "Your address stays private",
            Tone::Good,
            "No client subnet sent",
            "Your DNS does not pass part of your IP address on to the servers of the sites you \
             look up.",
        )
    } else {
        finding(
            "Your address stays private",
            Tone::Warn,
            format!("Sends your subnet ({})", ecs[0]),
            "Your DNS tells the servers of sites you look up which network you are on (EDNS \
             client subnet). It can speed up video sites a little but costs privacy.",
        )
    });

    // EDNS reply size.
    let smallest = result.egress.iter().filter_map(|e| e.edns_udp).min();
    out.push(match smallest {
        Some(size) if size < 1200 => finding(
            "Reply size",
            Tone::Warn,
            format!("{size} bytes"),
            "Your DNS offers small replies (under 1200 bytes), so signed answers often need \
             a second try over TCP.",
        ),
        Some(size) => finding(
            "Reply size",
            Tone::Good,
            format!("{size} bytes"),
            "The EDNS buffer size your DNS offers. 1232 is the recommended value; larger can \
             break on some networks.",
        ),
        None => finding(
            "Reply size",
            Tone::Unknown,
            "No EDNS",
            "Your DNS did not use EDNS, which modern DNS needs for signed answers.",
        ),
    });

    // IPv6.
    let v6: Vec<Option<bool>> = system.iter().map(|s| s.ipv6).collect();
    out.push(if v6.contains(&Some(true)) {
        finding(
            "IPv6",
            Tone::Good,
            "Reaches IPv6 nameservers",
            "Your DNS can look up names whose servers have only IPv6 addresses.",
        )
    } else if v6.contains(&Some(false)) {
        finding(
            "IPv6",
            Tone::Warn,
            "Cannot reach IPv6 nameservers",
            "Names hosted only on IPv6 servers will fail to look up. Few are, so this rarely \
             matters yet.",
        )
    } else {
        finding("IPv6", Tone::Unknown, "Could not tell", "")
    });

    // TCP fallback.
    let tcp: Vec<Option<bool>> = system.iter().map(|s| s.tcp_fallback).collect();
    out.push(if tcp.contains(&Some(false)) {
        finding(
            "Long answers",
            Tone::Bad,
            "Does not retry over TCP",
            "When an answer is too big for one packet, your DNS gives up instead of asking \
             again over TCP. Some sites and signed names will fail.",
        )
    } else if tcp.contains(&Some(true)) {
        finding(
            "Long answers",
            Tone::Good,
            "Retries over TCP",
            "Answers too big for one packet are fetched again over TCP, as they should be.",
        )
    } else {
        finding("Long answers", Tone::Unknown, "Could not tell", "")
    });

    // Made-up names.
    out.push(if system.iter().any(|s| s.hijack == Some(true)) {
        finding(
            "Mistyped names",
            Tone::Bad,
            "Redirected",
            "Your DNS returns an address for names that do not exist, usually to show \
             advertising. It also breaks some programs' checks.",
        )
    } else {
        finding(
            "Mistyped names",
            Tone::Good,
            "Answered honestly",
            "Names that do not exist come back as \"no such name\".",
        )
    });

    // Rebinding.
    let rebinding: Vec<Option<bool>> = system.iter().map(|s| s.rebinding_protected).collect();
    out.push(if rebinding.contains(&Some(false)) {
        finding(
            "Rebinding protection",
            Tone::Warn,
            "Off",
            "Your DNS returns private addresses (such as 192.168.0.1) for public names. A \
             malicious web page could use that to reach devices on your network. Many routers \
             can block this (often called DNS rebind protection).",
        )
    } else if rebinding.contains(&Some(true)) {
        finding(
            "Rebinding protection",
            Tone::Good,
            "On",
            "Public names that point at private addresses are blocked, which protects devices \
             on your network from malicious web pages.",
        )
    } else {
        finding("Rebinding protection", Tone::Unknown, "Could not tell", "")
    });

    // Randomness.
    let fixed = system
        .iter()
        .any(|s| s.ports_random == Some(false) || s.ids_random == Some(false));
    let known = system
        .iter()
        .any(|s| s.ports_random.is_some() || s.ids_random.is_some());
    out.push(if fixed {
        finding(
            "Forgery resistance",
            Tone::Bad,
            "Predictable queries",
            "Your DNS reuses source ports or query IDs, which makes forged answers (cache \
             poisoning) much easier.",
        )
    } else if known {
        finding(
            "Forgery resistance",
            Tone::Good,
            "Random ports and IDs",
            "Each lookup uses a random source port and ID, as it should.",
        )
    } else {
        finding("Forgery resistance", Tone::Unknown, "Could not tell", "")
    });

    // Encryption onwards.
    let adox = result.egress.iter().any(|e| e.encrypted.is_some());
    out.push(if adox {
        finding(
            "Encrypted onwards",
            Tone::Good,
            "Talks TLS to nameservers",
            "Your DNS encrypted its lookup to the test server too, which few resolvers do yet.",
        )
    } else {
        finding(
            "Encrypted onwards",
            Tone::Info,
            "Plain text onwards",
            "Your DNS asks domains' own servers in plain text, as nearly all resolvers do today.",
        )
    });
    out
}

impl App {
    fn start_check(&mut self, ctx: &egui::Context) {
        let extra = self.internet_page.tools.extra.trim().parse::<IpAddr>().ok();
        let wake_ctx = ctx.clone();
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || wake_ctx.request_repaint());
        let at = App::wall_clock();
        self.internet_page
            .tools
            .check
            .start(wake, move |cancel, progress| {
                let result = dnscheck::run(&CheckParams { extra }, at, cancel, progress);
                if let Some(dir) = wiresight_collect::data_dir() {
                    result.save(&dir);
                }
                result
            });
    }

    fn start_providers(&mut self, ctx: &egui::Context) {
        let wake_ctx = ctx.clone();
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || wake_ctx.request_repaint());
        let at = App::wall_clock();
        self.internet_page
            .tools
            .providers
            .start(wake, move |cancel, progress| {
                let run = authoritative::run(at, cancel, progress);
                if let Some(dir) = wiresight_collect::data_dir() {
                    run.save(&dir);
                }
                run
            });
    }

    /// The DNS check part of the DNS tab.
    pub(crate) fn internet_dns_check(&mut self, ui: &mut Ui) {
        let state = self.internet_page.tools.check.state();
        if state.running {
            ui.ctx().request_repaint_after(Duration::from_millis(250));
        }
        let mut start = false;
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(ui, "DNS check", "what your DNS servers really do");
            ui.add(
                egui::Label::new(widgets::muted(
                    "Checks the DNS servers this PC uses: who looks names up for you and where, \
                     whether forged answers are refused (DNSSEC), encryption, privacy, IPv6, \
                     long answers, redirected typos, rebinding protection and speed.",
                ))
                .wrap(),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(widgets::muted("Also check this server (optional)"));
                let text = &mut self.internet_page.tools.extra;
                let valid = text.trim().is_empty() || text.trim().parse::<IpAddr>().is_ok();
                ui.add(
                    egui::TextEdit::singleline(text)
                        .hint_text("such as 9.9.9.9")
                        .desired_width(200.0)
                        .text_color_opt((!valid).then_some(theme::warning())),
                );
                if !valid {
                    ui.label(widgets::small("not an IP address").color(theme::warning()));
                }
            });
            ui.add_space(4.0);
            sends(
                ui,
                "About 50 DNS lookups per server for random test names under dnscheck.tools, \
                 through the DNS servers this PC uses (and the one above). dnscheck.tools is a \
                 free public test service by addr.tools (its code is AGPL; Wiresight uses only \
                 the service). Its server sees your resolvers' addresses, and your own public \
                 address when Wiresight asks it directly to find it. Also a few lookups of \
                 whoami.akamai.net, o-o.myaddr.l.google.com, nip.io and sslip.io names and a \
                 made-up .com name; one encrypted lookup of example.com to each well-known \
                 public server over TLS and HTTPS; reverse lookups of the resolver addresses. \
                 Owners and places come from Wiresight's offline databases (and registration \
                 lookups, only if you turned those on). Nothing runs until you press the button.",
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if state.running {
                    if ui.button("Stop").clicked() {
                        self.internet_page.tools.check.cancel();
                    }
                    ui.label(widgets::muted(state.step.as_str()));
                } else if ui.button(RichText::new("Run DNS check").strong()).clicked() {
                    start = true;
                }
            });
            if state.running {
                widgets::bar(ui, state.fraction, theme::accent());
            }
        });
        if start {
            self.start_check(ui.ctx());
        }
        let Some(result) = state.result else {
            return;
        };
        if self.internet_page.tools.fed != Some(result.at) {
            self.internet_page.tools.fed = Some(result.at);
            let ips: Vec<IpAddr> = result
                .egress
                .iter()
                .filter_map(|e| e.ip.parse().ok())
                .collect();
            self.remote_page.intel.want(ips);
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label(widgets::small(format!(
                "Checked {}{}",
                when(result.at, qtime::offset_at(result.at)),
                if result.complete {
                    ""
                } else {
                    " (stopped part way)"
                }
            )));
        });
        ui.add_space(4.0);
        status_grid(ui, &findings(&result));
        ui.add_space(4.0);
        self.check_addresses(ui, &result);
        ui.add_space(8.0);
        self.check_egress(ui, &result);
        ui.add_space(8.0);
        check_dnssec(ui, &result);
        ui.add_space(8.0);
        check_details(ui, &result);
    }

    fn check_addresses(&mut self, ui: &mut Ui, result: &CheckResult) {
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(ui, "Your DNS settings", "per network adapter");
            ui.horizontal(|ui| {
                widgets::caption(ui, "Public IPv4");
                ui.label(RichText::new(result.public_v4.as_deref().unwrap_or("–")).monospace());
                ui.add_space(16.0);
                widgets::caption(ui, "Public IPv6");
                match &result.public_v6 {
                    Some(v6) => {
                        ui.label(RichText::new(v6.as_str()).monospace());
                    }
                    None => {
                        ui.label(widgets::small("none (this network has no IPv6)"));
                    }
                }
            });
            ui.add_space(4.0);
            if result.adapters.is_empty() {
                ui.label(widgets::muted("No connected adapter has a DNS server."));
                return;
            }
            egui::Grid::new("dns-check-adapters")
                .num_columns(4)
                .spacing([18.0, 6.0])
                .show(ui, |ui| {
                    for h in ["Adapter", "DNS server", "Kind", "Service"] {
                        ui.label(heading(h));
                    }
                    ui.end_row();
                    for adapter in &result.adapters {
                        for (i, server) in adapter.servers.iter().enumerate() {
                            if i == 0 {
                                ui.label(widgets::strong(adapter.name.as_str()))
                                    .on_hover_text(adapter.description.as_str());
                            } else {
                                ui.label("");
                            }
                            ui.label(RichText::new(server.address.as_str()).monospace());
                            let color = match server.kind {
                                ServerKind::Router | ServerKind::ThisPc => theme::accent(),
                                ServerKind::Local => theme::notice(),
                                ServerKind::Placeholder => theme::faint(),
                                ServerKind::Public => theme::outgoing(),
                            };
                            ui.scope(|ui| widgets::badge(ui, server.kind.label(), color))
                                .response
                                .on_hover_text(match server.kind {
                                    ServerKind::Router => {
                                        "Your router answers lookups and passes them on to \
                                         its own DNS server, usually your provider's."
                                    }
                                    ServerKind::Placeholder => {
                                        "Windows lists these when IPv6 has no DNS server of \
                                         its own. They never answer; IPv4 DNS is used."
                                    }
                                    ServerKind::ThisPc => {
                                        "A DNS program on this PC (a VPN, ad blocker or \
                                         security suite) answers lookups."
                                    }
                                    ServerKind::Local => "A server on your own network.",
                                    ServerKind::Public => "A server on the internet.",
                                });
                            ui.label(server.provider.as_deref().map_or_else(dash, RichText::new));
                            ui.end_row();
                        }
                    }
                });
        });
    }

    fn check_egress(&mut self, ui: &mut Ui, result: &CheckResult) {
        let mut open = None;
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(
                ui,
                "Where your lookups come from",
                "the addresses that asked dnscheck.tools on your behalf",
            );
            if result.egress.is_empty() {
                ui.label(widgets::muted("No lookups reached the test server."));
                return;
            }
            egui::Grid::new("dns-check-egress")
                .num_columns(7)
                .spacing([16.0, 6.0])
                .striped(false)
                .show(ui, |ui| {
                    for (h, tip) in [
                        ("Address", "Click for everything known about it"),
                        ("Owner", "From Wiresight's address information"),
                        ("Place", "From Wiresight's address information"),
                        (
                            "Reverse name",
                            "Ticked when the name points back at the address",
                        ),
                        (
                            "dnscheck.tools says",
                            "Owner and place as the test server sees them",
                        ),
                        ("Via", "Which of your DNS servers sent lookups from here"),
                        ("Details", "Transport, EDNS reply size and lookups seen"),
                    ] {
                        ui.label(heading(h)).on_hover_text(tip);
                    }
                    ui.end_row();
                    for e in &result.egress {
                        let ip = e.ip.parse::<IpAddr>().ok();
                        if ui.link(RichText::new(e.ip.as_str()).monospace()).clicked() {
                            open = ip;
                        }
                        let info = ip.and_then(|ip| self.remote_page.intel.get(ip));
                        let owner = ip
                            .and_then(|ip| self.remote_page.intel.organisation(ip))
                            .map(|o| match info.as_ref().and_then(|i| i.asn()) {
                                Some(asn) => format!("{o} (AS{asn})"),
                                None => o,
                            });
                        ui.label(owner.map_or_else(dash, RichText::new));
                        let place = info.as_ref().and_then(|i| i.location.as_ref()).map(|l| {
                            [l.city.as_str(), l.region.as_str(), l.country.as_str()]
                                .iter()
                                .filter(|s| !s.is_empty())
                                .copied()
                                .collect::<Vec<_>>()
                                .join(", ")
                        });
                        ui.label(
                            place
                                .filter(|p| !p.is_empty())
                                .map_or_else(dash, RichText::new),
                        );
                        ui.horizontal(|ui| match &e.ptr {
                            Some(name) => {
                                ui.label(RichText::new(name.as_str()).monospace().size(12.0));
                                if e.ptr_confirmed {
                                    ui.label(RichText::new("✔").color(theme::ok()))
                                        .on_hover_text("The name points back at this address.");
                                }
                            }
                            None => {
                                ui.label(dash());
                            }
                        });
                        ui.label(widgets::small(
                            [e.org.as_str(), e.geo.as_str()]
                                .iter()
                                .filter(|s| !s.is_empty())
                                .copied()
                                .collect::<Vec<_>>()
                                .join(" · "),
                        ));
                        ui.label(widgets::small(e.via.join(", ")));
                        let mut details = e.protos.join("+");
                        if let Some(size) = e.edns_udp {
                            details.push_str(&format!(" · EDNS {size}"));
                        }
                        if e.ecs.is_some() {
                            details.push_str(" · subnet");
                        }
                        if e.encrypted.is_some() {
                            details.push_str(" · TLS");
                        }
                        details.push_str(&format!(" · {}×", e.seen));
                        ui.label(widgets::small(details));
                        ui.end_row();
                    }
                });
            ui.add_space(4.0);
            ui.label(widgets::small(
                "Big public resolvers use many addresses, so the list changes from run to run. \
                 With your router as DNS, these are the servers it forwards to, usually your \
                 provider's.",
            ));
        });
        if let Some(ip) = open {
            self.show_address(ip);
        }
    }

    /// The provider comparison part of the DNS tab.
    pub(crate) fn internet_providers(&mut self, ui: &mut Ui) {
        let state = self.internet_page.tools.providers.state();
        if state.running {
            ui.ctx().request_repaint_after(Duration::from_millis(250));
        }
        let mut start = false;
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(
                ui,
                "Authoritative DNS providers",
                "how fast each provider's own nameservers answer you",
            );
            ui.add(
                egui::Label::new(widgets::muted(format!(
                    "Like DNSPerf's provider ranking, but measured from this PC: when a site's \
                     name is looked up, its DNS provider's servers have to answer. This asks two \
                     nameservers of each of {} providers directly, {} times each.",
                    AUTH_PROVIDERS.len(),
                    authoritative::QUERIES
                )))
                .wrap(),
            );
            ui.add_space(4.0);
            sends(
                ui,
                &format!(
                    "Looks up the providers' nameserver addresses through your DNS, then sends \
                     about {} small DNS queries (under 100 bytes each) straight to those \
                     nameservers, asking for a domain each one hosts. Each provider sees your IP \
                     address. Nothing runs until you press the button.",
                    AUTH_PROVIDERS.len() * 2 * (authoritative::QUERIES + 1)
                ),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if state.running {
                    if ui.button("Stop").clicked() {
                        self.internet_page.tools.providers.cancel();
                    }
                    ui.label(widgets::muted(state.step.as_str()));
                } else if ui
                    .button(RichText::new("Run speed test").strong())
                    .clicked()
                {
                    start = true;
                }
            });
            if state.running {
                widgets::bar(ui, state.fraction, theme::accent());
            }
        });
        if start {
            self.start_providers(ui.ctx());
        }
        let Some(run) = state.result else {
            return;
        };
        ui.add_space(8.0);
        let ranking = &mut self.internet_page.tools.ranking;
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(
                ui,
                "Query speed",
                &format!(
                    "measured {}{}",
                    when(run.at, qtime::offset_at(run.at)),
                    if run.complete {
                        ""
                    } else {
                        " (stopped part way)"
                    }
                ),
            );
            ui.horizontal(|ui| {
                ui.label(widgets::muted("Rank by"));
                for r in Ranking::ALL {
                    ui.selectable_value(ranking, r, r.label())
                        .on_hover_text(r.explain());
                }
            });
            ui.label(widgets::small(ranking.explain()));
            ui.add_space(6.0);
            provider_table(ui, &run, *ranking);
        });
    }
}

fn verdict_text(case: Option<&dnscheck::DnssecCase>) -> RichText {
    let Some(case) = case else { return dash() };
    match case.verdict() {
        Verdict::Pass => RichText::new("PASS").color(theme::ok()).strong(),
        Verdict::Fail => RichText::new("FAIL").color(theme::alert()).strong(),
        Verdict::Unknown => RichText::new("no answer").color(theme::faint()),
    }
}

fn check_dnssec(ui: &mut Ui, result: &CheckResult) {
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        card_title(
            ui,
            "DNSSEC",
            "PASS: a forged answer was refused, or a good one marked as checked",
        );
        for (n, server) in result.servers.iter().filter(|s| s.answered > 0).enumerate() {
            let title = format!(
                "{}{} — {}",
                server.address,
                server
                    .provider
                    .as_deref()
                    .map(|p| format!(" ({p})"))
                    .unwrap_or_default(),
                match server.dnssec_summary() {
                    Dnssec::Validates => "authenticated",
                    Dnssec::Unmarked => "forged answers refused, AD flag lost",
                    Dnssec::Partial => "partly authenticated",
                    Dnssec::No => "not authenticated",
                    Dnssec::Unknown => "unknown",
                }
            );
            egui::CollapsingHeader::new(widgets::strong(title))
                .id_salt(("dnssec", n))
                .default_open(n == 0)
                .show(ui, |ui| {
                    egui::Grid::new(("dnssec-grid", n))
                        .num_columns(5)
                        .spacing([22.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("");
                            for (_, name) in ALGORITHMS {
                                ui.label(heading(name));
                            }
                            ui.end_row();
                            for case in SigCase::ALL {
                                ui.label(widgets::strong(case.label()))
                                    .on_hover_text(match case {
                                        SigCase::Valid => {
                                            "A correctly signed name: should come back marked \
                                             as checked (AD)."
                                        }
                                        SigCase::BadSig => {
                                            "Signature does not match: should be refused."
                                        }
                                        SigCase::Expired => "Signature expired: should be refused.",
                                        SigCase::NoSig => "Signature missing: should be refused.",
                                    });
                                for (alg, _) in ALGORITHMS {
                                    ui.label(verdict_text(server.case(alg, case)));
                                }
                                ui.end_row();
                            }
                        });
                });
        }
        ui.add_space(4.0);
        ui.label(widgets::small(
            "ML-DSA-44 is a new post-quantum algorithm that almost no resolver checks yet, so a \
             FAIL there is only a note and does not count towards the result.",
        ));
    });
}

fn check_details(ui: &mut Ui, result: &CheckResult) {
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        card_title(ui, "Each server in detail", "");
        egui::ScrollArea::horizontal()
            .id_salt("dns-check-details")
            .show(ui, |ui| {
                egui::Grid::new("dns-check-details-grid")
                    .num_columns(result.servers.len() + 1)
                    .spacing([22.0, 5.0])
                    .show(ui, |ui| {
                        ui.label("");
                        for s in &result.servers {
                            ui.vertical(|ui| {
                                ui.label(RichText::new(s.address.as_str()).monospace().strong());
                                ui.label(widgets::small(match (&s.provider, s.system) {
                                    (Some(p), true) => format!("{p}, yours"),
                                    (Some(p), false) => p.clone(),
                                    (None, true) => "yours".into(),
                                    (None, false) => "picked by you".into(),
                                }));
                            });
                        }
                        ui.end_row();
                        let row =
                            |ui: &mut Ui,
                             label: &str,
                             tip: &str,
                             cell: &dyn Fn(&ServerCheck) -> RichText| {
                                ui.label(widgets::muted(label)).on_hover_text(tip);
                                for s in &result.servers {
                                    ui.label(cell(s));
                                }
                                ui.end_row();
                            };
                        row(
                            ui,
                            "Answered",
                            "Test lookups answered",
                            &|s| match &s.error {
                                Some(e) if s.answered == 0 => {
                                    RichText::new(e.as_str()).color(theme::alert())
                                }
                                _ => RichText::new(format!("{} of {}", s.answered, s.sent)),
                            },
                        );
                        row(
                            ui,
                            "New names",
                            "Average time for names it had to look up",
                            &|s| s.rtt_ms.map_or_else(dash, |v| RichText::new(ms(v))),
                        );
                        row(ui, "DNSSEC", "", &|s| match s.dnssec_summary() {
                            Dnssec::Validates => RichText::new("checks").color(theme::ok()),
                            Dnssec::Unmarked => {
                                RichText::new("refuses forgeries").color(theme::ok())
                            }
                            Dnssec::Partial => RichText::new("partly").color(theme::warning()),
                            Dnssec::No => RichText::new("does not check").color(theme::alert()),
                            Dnssec::Unknown => dash(),
                        });
                        row(
                            ui,
                            "IPv4 / IPv6 nameservers",
                            "Can it reach nameservers with only IPv4, or only IPv6, addresses",
                            &|s| {
                                let one = |v: Option<bool>| match v {
                                    Some(true) => "yes",
                                    Some(false) => "no",
                                    None => "–",
                                };
                                let text = format!("{} / {}", one(s.ipv4), one(s.ipv6));
                                if s.ipv6 == Some(false) || s.ipv4 == Some(false) {
                                    RichText::new(text).color(theme::warning())
                                } else {
                                    RichText::new(text)
                                }
                            },
                        );
                        row(
                            ui,
                            "Retries long answers over TCP",
                            "dnscheck.tools cut its answer short; did the server ask again \
                             over TCP?",
                            &|s| yes_no(s.tcp_fallback, "yes", "no"),
                        );
                        row(
                            ui,
                            "Answers over TCP",
                            "Queries sent to the server over TCP port 53",
                            &|s| yes_no(s.tcp, "yes", "no"),
                        );
                        row(
                            ui,
                            "Made-up names",
                            "Names that do not exist should come back \"no such name\"",
                            &|s| match s.hijack {
                                Some(true) => RichText::new("redirected").color(theme::alert()),
                                Some(false) => RichText::new("honest").color(theme::ok()),
                                None => dash(),
                            },
                        );
                        row(
                            ui,
                            "Rebinding protection",
                            "Does it refuse private addresses for public names",
                            &|s| yes_no(s.rebinding_protected, "on", "off"),
                        );
                        row(
                            ui,
                            "Random ports / IDs",
                            "Unpredictable source ports and query IDs resist forged answers",
                            &|s| {
                                let one = |v: Option<bool>| match v {
                                    Some(true) => "yes",
                                    Some(false) => "NO",
                                    None => "–",
                                };
                                let text =
                                    format!("{} / {}", one(s.ports_random), one(s.ids_random));
                                if s.ports_random == Some(false) || s.ids_random == Some(false) {
                                    RichText::new(text).color(theme::alert())
                                } else {
                                    RichText::new(text)
                                }
                            },
                        );
                        row(
                            ui,
                            "DNS over TLS",
                            "A lookup over TLS on port 853, certificate checked",
                            &|s| encrypted_text(&s.dot),
                        );
                        row(
                            ui,
                            "DNS over HTTPS",
                            "A lookup over HTTPS at the provider's published address",
                            &|s| encrypted_text(&s.doh),
                        );
                        row(
                            ui,
                            "Who am I",
                            "The resolver address reported by Akamai's and Google's test names: \
                             a second opinion",
                            &|s| {
                                if s.whoami.is_empty() {
                                    dash()
                                } else {
                                    widgets::small(s.whoami.join("\n"))
                                }
                            },
                        );
                        row(ui, "Rebinding test", "What the rebinding test saw", &|s| {
                            if s.rebinding_detail.is_empty() {
                                dash()
                            } else {
                                widgets::small(s.rebinding_detail.as_str())
                            }
                        });
                    });
            });
    });
}

fn provider_table(ui: &mut Ui, run: &ProviderRun, ranking: Ranking) {
    let ranked = run.ranked(ranking);
    let value = |r: &authoritative::ProviderResult| -> Option<f32> {
        match ranking {
            Ranking::Balanced => r.weighted_ms(),
            _ => r.median_ms,
        }
    };
    let max = ranked
        .iter()
        .filter_map(|r| value(r))
        .fold(1.0f32, f32::max);
    let measured = ranked
        .iter()
        .filter(|r| r.median_ms.is_some())
        .count()
        .max(1);
    egui::Grid::new("dns-providers")
        .num_columns(7)
        .spacing([14.0, 5.0])
        .show(ui, |ui| {
            for (h, tip) in [
                ("#", ""),
                ("Provider", "Hover for the nameservers asked"),
                ("", ""),
                ("Median", "Middle answer time"),
                ("Answered", "Share of queries answered"),
                (
                    "Authoritative",
                    "Answers that carried the zone's record with authority",
                ),
                (
                    "Weighted",
                    "Time per lookup if each failure cost a full timeout",
                ),
            ] {
                let r = ui.label(heading(h));
                if !tip.is_empty() {
                    r.on_hover_text(tip);
                }
            }
            ui.end_row();
            for (i, r) in ranked.iter().enumerate() {
                ui.label(widgets::small((i + 1).to_string()));
                let note = AUTH_PROVIDERS
                    .iter()
                    .find(|p| p.name == r.name)
                    .map(|p| p.note)
                    .unwrap_or("");
                let mut tip = format!("Zone {}\n{}", r.zone, r.servers.join("\n"));
                if !note.is_empty() {
                    tip.push('\n');
                    tip.push_str(note);
                }
                if let (Some(lo), Some(hi)) = (r.min_ms, r.max_ms) {
                    tip.push_str(&format!("\nFastest {} · slowest {}", ms(lo), ms(hi)));
                }
                ui.label(widgets::strong(r.name.as_str()))
                    .on_hover_text(tip);
                // Bar: length by value, colour by place in the ranking.
                let (rect, _) = ui.allocate_exact_size(Vec2::new(220.0, 10.0), Sense::hover());
                ui.painter().rect_filled(
                    rect,
                    CornerRadius::same(3),
                    theme::border().gamma_multiply(0.6),
                );
                if let Some(v) = value(r) {
                    let mut filled = rect;
                    filled.set_width((rect.width() * (v / max)).max(2.0));
                    let t = 1.0 - i as f32 / measured as f32;
                    ui.painter()
                        .rect_filled(filled, CornerRadius::same(3), quality_color(t));
                }
                match &r.error {
                    Some(e) if r.median_ms.is_none() => {
                        ui.label(RichText::new(e.as_str()).color(theme::alert()));
                        ui.label("");
                        ui.label("");
                        ui.label("");
                    }
                    _ => {
                        ui.label(r.median_ms.map_or_else(dash, |v| RichText::new(ms(v))));
                        let rel = r.reliability();
                        ui.label(RichText::new(pct(rel)).color(if rel < 0.99 {
                            theme::warning()
                        } else {
                            theme::text()
                        }));
                        ui.label(widgets::small(format!(
                            "{} of {}",
                            r.authoritative, r.answered
                        )));
                        ui.label(r.weighted_ms().map_or_else(dash, |v| RichText::new(ms(v))));
                    }
                }
                ui.end_row();
            }
        });
    ui.add_space(4.0);
    ui.label(widgets::small(
        "Times are from this PC, so nearby providers win; DNSPerf measures from hundreds of \
         places. A provider that answers fast from here helps sites you visit only if they \
         use it.",
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dead_dns_is_one_bad_finding() {
        let result = CheckResult::default();
        let f = findings(&result);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].tone, Tone::Bad);
    }
}
