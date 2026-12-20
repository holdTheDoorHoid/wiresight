//! Threat lists: choosing lists, their status, exceptions, and alerts for
//! connections to listed addresses.

use super::*;
use wiresight_collect::firewall::feeds::custom::{self, CUSTOM};
use wiresight_collect::firewall::feeds::{FEEDS, Feed, FeedChoice, Format, MAX_BLOCK_RANGES};

/// The same address raises its alert again only after this long.
const REPEAT_AFTER: u64 = 30 * 60;
/// Most addresses remembered as alerted; the memory is cleared beyond it.
const MAX_REMEMBERED: usize = 4096;
/// Most alerts raised from one snapshot.
const MAX_PER_SNAPSHOT: usize = 10;

/// How many lists are turned on.
pub(super) fn lists_on(settings: &wiresight_collect::firewall::feeds::Settings) -> usize {
    std::iter::once(&CUSTOM)
        .chain([&wiresight_collect::crowdsec::BLOCKLIST])
        .chain(FEEDS.iter())
        .filter(|f| settings.choice(f).on)
        .count()
}

impl App {
    /// Raise an alert for each program connected to an address (or host
    /// name) on a threat list the user wants alerts for.
    pub(super) fn threat_alerts(&mut self) {
        let index = self.firewall_page.threat_index.clone();
        if index.is_empty() {
            return;
        }
        let snapshot = self.snapshot.clone();
        let now = snapshot.taken_at;
        let alerted = &mut self.firewall_page.threat_alerted;
        alerted.retain(|_, at| now.saturating_sub(*at) < REPEAT_AFTER);
        if alerted.len() > MAX_REMEMBERED {
            alerted.clear();
        }
        let mut found: Vec<External> = Vec::new();
        for (i, socket) in snapshot.sockets.iter().enumerate() {
            let Some(remote) = socket.remote else {
                continue;
            };
            let ip = remote.ip();
            if AddrScope::of(ip) != AddrScope::Public || alerted.contains_key(&ip) {
                continue;
            }
            let host = snapshot.socket_info(i).and_then(|s| s.host.as_deref());
            let hits: Vec<_> = index
                .lookup(Some(ip), host)
                .into_iter()
                .filter(|h| h.alert)
                .collect();
            if hits.is_empty() {
                continue;
            }
            alerted.insert(ip, now);
            let process = snapshot.process(socket.pid);
            let program = process.map_or_else(
                || format!("A program (process {})", socket.pid),
                |p| p.info.name.clone(),
            );
            let lists = hits
                .iter()
                .map(|h| h.feed.name)
                .collect::<Vec<_>>()
                .join(", ");
            let place = match host {
                Some(h) => format!("{ip} ({h})"),
                None => ip.to_string(),
            };
            let how = if hits.iter().all(|h| h.by_name) {
                "Its name is"
            } else {
                "It is"
            };
            found.push(External {
                kind: ExternalKind::ThreatListMatch,
                subject: ip.to_string(),
                message: format!(
                    "{program} connected to {place}. {how} on the threat list {lists}. Lists \
                     can be wrong; check the program before acting."
                ),
                pid: Some(socket.pid),
                exe: process.and_then(|p| p.info.exe.clone()),
            });
            if found.len() >= MAX_PER_SNAPSHOT {
                break;
            }
        }
        for alert in found {
            self.raise_alert(alert);
        }
    }

    /// Lists, on the Threat lists tab.
    pub(super) fn firewall_threats(&mut self, ui: &mut Ui) {
        let now = App::wall_clock();
        let mut update = None;
        let mut delete = None;
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section(
                ui,
                "Threat lists",
                "Lists of addresses that security groups have seen attacking computers, \
                 spreading spam or controlling malware. Turn on the lists you want: Wiresight \
                 marks connections to listed addresses under Usage › All connections, can alert you, \
                 and can block them.",
            );
            wrap(
                ui,
                widgets::small(
                    "Every list is off until you turn it on. Wiresight then downloads it \
                     directly from its publisher over HTTPS and nothing else: the publisher \
                     sees your IP address and that the request comes from \"Wiresight\", as for \
                     any download. Lists are saved on this PC and checked against your \
                     connections here; your connections are never sent anywhere.",
                ),
            );
            if let Some(dir) = self
                .firewall_page
                .feeds
                .as_ref()
                .and_then(FeedService::folder)
            {
                wrap(
                    ui,
                    widgets::small(format!("Saved in {}.", dir.display())).color(theme::faint()),
                );
            }
            if self.firewall_page.feeds.is_none() {
                ui.add_space(4.0);
                ui.label(
                    widgets::small("The list service could not start.").color(theme::warning()),
                );
            }
        });
        ui.add_space(8.0);

        self.custom_list_card(ui, now, &mut update);
        ui.add_space(8.0);
        self.crowdsec_threat_cards(ui, now, &mut update);
        ui.add_space(8.0);

        let settings = &mut self.prefs.firewall.threat_lists;
        let status = &self.firewall_page.feed_status;
        for feed in &FEEDS {
            let mut choice = settings.choice(feed);
            let before = choice;
            let state = status.get(feed.id).cloned().unwrap_or_default();
            card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                feed_card(ui, feed, &mut choice, &state, now, &mut update, &mut delete);
            });
            if choice != before {
                settings.set_choice(feed, choice);
            }
            ui.add_space(8.0);
        }

        self.threat_blocking(ui);
        ui.add_space(8.0);
        self.threat_exceptions(ui);

        if let Some(feeds) = &self.firewall_page.feeds {
            if let Some(id) = update {
                feeds.update_now(id);
            }
            if let Some(id) = delete {
                feeds.delete(id);
            }
        }
        if let Some(id) = delete
            && let Some(feed) = wiresight_collect::firewall::feeds::feed(id)
        {
            // A deleted list is also turned off, or it would come straight back.
            let settings = &mut self.prefs.firewall.threat_lists;
            let mut choice = settings.choice(feed);
            choice.on = false;
            settings.set_choice(feed, choice);
        }
    }

    /// Your own list: a file on this PC, used like a threat list.
    fn custom_list_card(&mut self, ui: &mut Ui, now: u64, update: &mut Option<&'static str>) {
        let settings = &mut self.prefs.firewall.threat_lists;
        let mut choice = settings.choice(&CUSTOM);
        let before = choice;
        let state = self
            .firewall_page
            .feed_status
            .get(CUSTOM.id)
            .cloned()
            .unwrap_or_default();
        let path = settings.custom_file();
        let mut create = false;
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.checkbox(&mut choice.on, widgets::strong(CUSTOM.name).size(15.0));
                ui.label(widgets::muted("a file on this PC"));
                if choice.on {
                    widgets::badge(ui, "On", allow());
                }
            });
            wrap(
                ui,
                "List addresses, networks, host names, countries or network owners you want \
                 marked, alerted on or blocked, one per line. Lines starting with # are \
                 comments. Nothing is downloaded: Wiresight reads the file, and reads it again \
                 within a minute when it changes.",
            );
            wrap(
                ui,
                widgets::small(
                    "Forms: 1.2.3.4, 1.2.3.0/24, 1.2.3.4-1.2.3.9, example.com, .example.com \
                     (with everything under it), RU or country RU, continent EU, AS13335. \
                     Countries and network owners need the address-lookup databases \
                     (Settings › Address lookup). Host names are matched when Wiresight knows \
                     the name a connection used.",
                )
                .color(theme::faint()),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(widgets::muted("File"));
                ui.add(
                    egui::TextEdit::singleline(&mut settings.custom_path)
                        .hint_text(custom::default_path().display().to_string())
                        .desired_width(420.0),
                );
                if !path.exists() {
                    if ui
                        .button("Create it")
                        .on_hover_text("Make the file with examples to start from")
                        .clicked()
                    {
                        create = true;
                    }
                } else if ui
                    .add_enabled(choice.on, egui::Button::new("Read again"))
                    .clicked()
                {
                    *update = Some(CUSTOM.id);
                }
            });
            ui.add_enabled_ui(choice.on, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut choice.alert, "Alert me").on_hover_text(
                        "Raise an alert when a program connects to something on your list.",
                    );
                    ui.checkbox(&mut choice.block, "Block").on_hover_text(
                        "Block every listed address with the firewall, in and out. Host names \
                         are only marked and alerted on.",
                    );
                });
            });
            if choice.on {
                let read = state.last_ok.map_or_else(String::new, |at| {
                    format!(", read {} ago", format::age(now.saturating_sub(at)))
                });
                if state.loaded {
                    ui.label(widgets::small(format!(
                        "{} entries, {} addresses{read}",
                        state.entries, state.addresses
                    )));
                }
                if let Some(e) = &state.error {
                    wrap(ui, widgets::small(e.as_str()).color(theme::warning()));
                }
            }
        });
        if choice != before {
            settings.set_choice(&CUSTOM, choice);
        }
        if create {
            let made = path
                .parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| {
                    use std::io::Write;
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                        .and_then(|mut f| f.write_all(custom::EXAMPLE.as_bytes()))
                });
            match made {
                Ok(()) => {
                    self.notify(format!("Created {}", path.display()));
                    *update = Some(CUSTOM.id);
                }
                Err(e) => self.notify(format!("Could not create the file: {e}")),
            }
        }
    }

    fn threat_blocking(&mut self, ui: &mut Ui) {
        let blocks = self.firewall_page.sent_blocks.clone();
        let lapi_on = self.prefs.firewall.crowdsec.lapi.on;
        let wants_block = std::iter::once(&CUSTOM)
            .chain([
                &wiresight_collect::crowdsec::BLOCKLIST,
                &wiresight_collect::crowdsec::LAPI,
            ])
            .chain(FEEDS.iter())
            .any(|f| {
                let c = self.prefs.firewall.threat_lists.choice(f);
                let on = c.on || (lapi_on && f.id == wiresight_collect::crowdsec::LAPI.id);
                on && c.block && f.can_block()
            });
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section(
                ui,
                "Blocking listed addresses",
                "Blocking stops every program from reaching a listed address, in or out. It \
                 ranks above your own rules, so an Allow rule does not undo it; use the \
                 exceptions below instead.",
            );
            wrap(
                ui,
                widgets::small(format!(
                    "Trade-offs: lists are sometimes wrong, and an address shared by many \
                     websites can end up blocked, so a site or game may stop working. The \
                     filters stay in Windows while Wiresight is closed, like your \"Always\" \
                     rules, and are refreshed when a list updates. Neighbouring addresses are \
                     merged into ranges, and at most {MAX_BLOCK_RANGES} ranges are blocked in \
                     all; beyond that, lists lower on this page are only marked. Private and \
                     local addresses are never blocked, whatever a list says."
                )),
            );
            ui.add_space(4.0);
            match (&blocks, wants_block) {
                (_, false) => {
                    ui.label(widgets::muted("No list is set to block."));
                }
                (None, true) => {
                    ui.label(widgets::muted("Reading the saved lists…"));
                }
                (Some(b), true) => {
                    let text = format!(
                        "{} address ranges blocked, from {}.",
                        b.ranges.len(),
                        if b.feeds.is_empty() {
                            "no list yet".to_owned()
                        } else {
                            b.feeds
                                .iter()
                                .filter_map(|id| wiresight_collect::firewall::feeds::feed(id))
                                .map(|f| f.name)
                                .collect::<Vec<_>>()
                                .join(", ")
                        }
                    );
                    ui.label(text);
                    if b.dropped > 0 {
                        ui.label(
                            widgets::small(format!(
                                "{} more ranges were over the limit and are not blocked.",
                                b.dropped
                            ))
                            .color(theme::warning()),
                        );
                    }
                    if !self.snapshot.elevated {
                        ui.label(
                            widgets::small(
                                "Blocking takes effect once Wiresight runs as administrator.",
                            )
                            .color(theme::warning()),
                        );
                    }
                }
            }
        });
    }

    fn threat_exceptions(&mut self, ui: &mut Ui) {
        let page = &mut self.firewall_page;
        let settings = &mut self.prefs.firewall.threat_lists;
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section(
                ui,
                "Exceptions",
                "Addresses or networks that are never blocked or alerted on, whatever the \
                 lists say. Use this when a list names something you trust.",
            );
            let mut remove = None;
            for (i, text) in settings.exceptions.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(text).monospace());
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                });
            }
            if let Some(i) = remove {
                settings.exceptions.remove(i);
            }
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut page.exception_text)
                        .hint_text("1.2.3.4, 1.2.3.0/24 or 1.2.3.4-1.2.3.9")
                        .desired_width(260.0),
                );
                let text = page.exception_text.trim().to_owned();
                let valid = matches!(
                    Remote::parse(&text),
                    Ok(Remote::Address(_) | Remote::Network { .. } | Remote::Range { .. })
                );
                if ui
                    .add_enabled(valid, egui::Button::new("Add exception"))
                    .clicked()
                {
                    if !settings.exceptions.contains(&text) && settings.exceptions.len() < 1000 {
                        settings.exceptions.push(text.clone());
                    }
                    page.exception_text.clear();
                }
                if !text.is_empty() && !valid {
                    ui.label(widgets::small("Not an address or network").color(theme::warning()));
                }
            });
        });
    }
}

/// One list: what it is, who publishes it, its terms, the user's choices
/// and how it is doing.
fn feed_card(
    ui: &mut Ui,
    feed: &'static Feed,
    choice: &mut FeedChoice,
    state: &FeedStatus,
    now: u64,
    update: &mut Option<&'static str>,
    delete: &mut Option<&'static str>,
) {
    ui.horizontal(|ui| {
        ui.checkbox(&mut choice.on, widgets::strong(feed.name).size(15.0));
        ui.label(widgets::muted(format!("by {}", feed.provider)));
        if choice.on {
            widgets::badge(ui, "On", allow());
        }
    });
    wrap(ui, feed.contents);
    if !feed.caveat.is_empty() {
        wrap(ui, widgets::small(feed.caveat).color(theme::warning()));
    }
    ui.horizontal_wrapped(|ui| {
        ui.label(widgets::small(format!("Terms: {}.", feed.licence)));
        ui.hyperlink_to(widgets::small("Read the terms"), feed.terms_url);
        ui.hyperlink_to(widgets::small("Publisher's page"), feed.home);
    });
    wrap(
        ui,
        widgets::small(format!(
            "{}{} Downloaded from {}.",
            feed.attribution,
            if feed.attribution.ends_with('.') {
                ""
            } else {
                "."
            },
            feed.hosts().join(" and ")
        ))
        .color(theme::faint()),
    );
    ui.add_space(4.0);
    ui.add_enabled_ui(choice.on, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut choice.alert, "Alert me")
                .on_hover_text("Raise an alert when a program connects to something on this list.");
            if feed.can_block() {
                ui.checkbox(&mut choice.block, "Block")
                    .on_hover_text("Block every listed address with the firewall. See below.");
            } else {
                let mut off = false;
                ui.add_enabled(false, egui::Checkbox::new(&mut off, "Block"))
                    .on_disabled_hover_text(
                        "Lists of host names only mark and alert. Blocking them would mean \
                         changing the Windows hosts file, which Wiresight never does.",
                    );
            }
            ui.add_space(12.0);
            ui.label(widgets::muted("Update every"));
            let mut hours = if choice.every_hours == 0 {
                feed.default_hours
            } else {
                choice.every_hours
            };
            if ui
                .add(
                    egui::DragValue::new(&mut hours)
                        .range(feed.min_hours.max(1)..=24 * 30)
                        .suffix(" hours"),
                )
                .on_hover_text(format!(
                    "The publisher asks for at most one download every {} hour{}.",
                    feed.min_hours.max(1),
                    if feed.min_hours.max(1) == 1 { "" } else { "s" }
                ))
                .changed()
            {
                choice.every_hours = hours;
            }
        });
    });
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        status_line(ui, feed, state, choice.on, now);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if (state.loaded || state.last_ok.is_some())
                && ui
                    .small_button("Delete")
                    .on_hover_text("Delete the saved copy and turn the list off")
                    .clicked()
            {
                *delete = Some(feed.id);
            }
            if ui
                .add_enabled(
                    choice.on && !state.downloading,
                    egui::Button::new("Update now").small(),
                )
                .clicked()
            {
                *update = Some(feed.id);
            }
        });
    });
}

fn status_line(ui: &mut Ui, feed: &Feed, state: &FeedStatus, on: bool, now: u64) {
    if state.downloading {
        ui.label(widgets::small("Downloading…").color(theme::accent()));
        return;
    }
    let what = match feed.format {
        Format::Addresses => format!(
            "{} entries, {} addresses",
            state.entries,
            if state.addresses > 1_000_000 {
                format!("{:.1} million", state.addresses as f64 / 1e6)
            } else {
                state.addresses.to_string()
            }
        ),
        Format::HostNames => format!("{} host names", state.entries),
    };
    match (state.last_ok, &state.error) {
        (_, Some(e)) => {
            ui.label(widgets::small(e.as_str()).color(theme::warning()));
            if state.paused {
                ui.label(
                    widgets::small("Updates are paused; use Update now to try again.")
                        .color(theme::warning()),
                );
            }
        }
        (Some(at), None) => {
            ui.label(widgets::small(format!(
                "{what}, updated {} ago ({})",
                format::age(now.saturating_sub(at)),
                format::bytes(state.bytes)
            )));
        }
        (None, None) if on => {
            ui.label(
                widgets::small("Not downloaded yet; it will be shortly.").color(theme::muted()),
            );
        }
        (None, None) => {
            ui.label(widgets::small("Not downloaded.").color(theme::faint()));
        }
    }
    if state.private > 0 {
        ui.label(
            widgets::small(format!("{} private entries ignored", state.private))
                .color(theme::faint()),
        );
    }
}
