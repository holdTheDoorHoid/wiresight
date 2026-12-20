//! Settings: VirusTotal (key and automatic checks), traffic measurement,
//! host names, history, the overview, tables, refresh, and privacy.

use eframe::egui::{self, RichText, Ui};
use wiresight_collect::{HostNames, SkipSigned, VtScope, virustotal};
use wiresight_core::APP_NAME;

use crate::app::App;
use crate::format;
use crate::prefs::{ChartStyle, LiveStyle, UsageWindow};
use crate::theme;
use crate::views::overview::card_toggles;
use crate::widgets::{self, card};

pub(crate) fn section(ui: &mut Ui, title: &str, explain: &str) {
    ui.label(widgets::strong(title).size(16.0));
    if !explain.is_empty() {
        ui.add(egui::Label::new(widgets::muted(explain)).wrap());
    }
    ui.add_space(4.0);
}

pub(crate) fn sub(ui: &mut Ui, title: &str) {
    ui.add_space(8.0);
    ui.label(widgets::strong(title));
}

/// A labelled row: a fixed-width label, then the control.
pub(crate) fn field(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            egui::Vec2::new(230.0, 22.0),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_min_width(230.0);
                ui.label(widgets::muted(label));
            },
        );
        add(ui);
    });
}

/// A small preview of a theme in its own colours, with its name below.
fn theme_button(ui: &mut Ui, choice: theme::Theme, selected: bool) -> egui::Response {
    use egui::{Align2, CornerRadius, FontId, Rect, Sense, Stroke, StrokeKind, Vec2, pos2};
    let p = choice.palette();
    let size = Vec2::new(116.0, 92.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let painter = ui.painter();
    let preview = Rect::from_min_size(rect.min, Vec2::new(size.x, 66.0));
    painter.rect_filled(preview, CornerRadius::same(8), p.bg);
    let card = Rect::from_min_max(
        preview.min + Vec2::new(10.0, 10.0),
        preview.max - Vec2::new(10.0, 10.0),
    );
    painter.rect(
        card,
        CornerRadius::same(5),
        p.card,
        Stroke::new(1.0, p.border),
        StrokeKind::Inside,
    );
    let line = |y: f32, w: f32, color| {
        painter.rect_filled(
            Rect::from_min_size(pos2(card.min.x + 8.0, card.min.y + y), Vec2::new(w, 4.0)),
            CornerRadius::same(2),
            color,
        );
    };
    line(8.0, 54.0, p.text);
    line(18.0, 38.0, p.muted);
    line(28.0, 22.0, p.ok);
    painter.rect_filled(
        Rect::from_min_size(
            pos2(card.max.x - 30.0, card.min.y + 24.0),
            Vec2::new(22.0, 12.0),
        ),
        CornerRadius::same(4),
        p.accent,
    );
    let outline = if selected {
        Stroke::new(2.0, theme::accent())
    } else if response.hovered() {
        Stroke::new(1.0, theme::faint())
    } else {
        Stroke::new(1.0, theme::border())
    };
    painter.rect_stroke(preview, CornerRadius::same(8), outline, StrokeKind::Outside);
    painter.text(
        pos2(rect.center().x, preview.max.y + 13.0),
        Align2::CENTER_CENTER,
        choice.label(),
        FontId::proportional(13.0),
        if selected {
            theme::text()
        } else {
            theme::muted()
        },
    );
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(format!("Use the {} theme", choice.label()))
}

/// A part of Settings, picked from the bar at the top.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Section {
    #[default]
    General,
    Display,
    DataPlan,
    VirusTotal,
    Traffic,
    Firewall,
    Alerts,
    Network,
    Internet,
    RemoteInfo,
    Privacy,
}

impl Section {
    const ALL: [Section; 11] = [
        Section::General,
        Section::Display,
        Section::DataPlan,
        Section::VirusTotal,
        Section::Traffic,
        Section::Firewall,
        Section::Alerts,
        Section::Network,
        Section::Internet,
        Section::RemoteInfo,
        Section::Privacy,
    ];

    fn label(self) -> &'static str {
        match self {
            Section::General => "General",
            Section::Display => "Display",
            Section::DataPlan => "Data plan",
            Section::VirusTotal => "VirusTotal",
            Section::Traffic => "Traffic & history",
            Section::Firewall => "Firewall",
            Section::Alerts => "Alerts",
            Section::Network => "Network scan",
            Section::Internet => "Internet tests",
            Section::RemoteInfo => "Address lookup",
            Section::Privacy => "Privacy & about",
        }
    }
}

impl App {
    pub(crate) fn settings(&mut self, ui: &mut Ui) {
        self.header(
            ui,
            "Settings",
            "Preferences are kept on this computer and saved as you change them",
            false,
        );
        ui.horizontal_wrapped(|ui| {
            for section in Section::ALL {
                ui.selectable_value(&mut self.settings_section, section, section.label());
            }
        });
        ui.add_space(10.0);
        if let Some(e) = &self.prefs_error {
            ui.label(
                RichText::new(format!("Settings could not be saved: {e}")).color(theme::warning()),
            );
        }

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(820.0);
                let section = self.settings_section;
                card(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    match section {
                        Section::General => self.general_settings(ui),
                        Section::Display => self.display_settings(ui),
                        Section::DataPlan => self.data_plan_settings(ui),
                        Section::VirusTotal => {
                            self.virustotal_key(ui);
                            ui.add_space(12.0);
                            ui.separator();
                            ui.add_space(8.0);
                            self.virustotal_auto(ui);
                        }
                        Section::Traffic => self.traffic_settings(ui),
                        Section::Firewall => self.firewall_settings(ui),
                        Section::Alerts => self.alert_settings(ui),
                        Section::Network => self.network_settings(ui),
                        Section::Internet => self.internet_settings(ui),
                        Section::RemoteInfo => self.remote_settings(ui),
                        Section::Privacy => self.privacy(ui),
                    }
                });
            });
    }

    fn virustotal_key(&mut self, ui: &mut Ui) {
        section(
            ui,
            "VirusTotal key",
            "VirusTotal checks a file against about 70 antivirus engines. With your own free \
             API key you can check programs from their detail panel, from a right-click, or \
             automatically. Only the file's fingerprint (SHA-256) is sent, never the file.",
        );
        if self.key_form.stored {
            ui.horizontal(|ui| {
                widgets::dot(ui, theme::ok());
                ui.label("An API key is saved in the Windows Credential Manager.");
            });
            ui.horizontal(|ui| {
                if !self.key_form.replacing && ui.button("Replace key").clicked() {
                    self.key_form.replacing = true;
                    self.key_form.message = None;
                }
                if ui.button("Remove key").clicked() {
                    self.key_form.message = Some(match virustotal::clear_api_key() {
                        Ok(()) => (true, "Key removed.".to_owned()),
                        Err(e) => (false, e),
                    });
                    self.key_form.stored = virustotal::has_api_key();
                    self.key_form.replacing = false;
                    self.key_form.input.clear();
                    self.collector.vt_key_changed();
                }
            });
        }
        if !self.key_form.stored || self.key_form.replacing {
            self.key_entry(ui);
        }
        if !self.key_form.stored {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.label(widgets::small("Create a free account at"));
                ui.hyperlink_to(
                    RichText::new("virustotal.com")
                        .size(12.0)
                        .color(theme::accent()),
                    "https://www.virustotal.com/gui/my-apikey",
                );
                ui.label(widgets::small(
                    "to get one. Free keys allow 4 lookups a minute and 500 a day.",
                ));
            });
        }
        if let Some((ok, text)) = &self.key_form.message {
            ui.label(RichText::new(text.as_str()).color(if *ok {
                theme::ok()
            } else {
                theme::warning()
            }));
        }
    }

    fn virustotal_auto(&mut self, ui: &mut Ui) {
        section(
            ui,
            "Automatic VirusTotal checks",
            "Look up programs on VirusTotal by themselves, as they start or connect, without \
             pressing a button. Each program file is looked up once and the answer reused.",
        );
        let status = self.vt_status();
        let vt = &mut self.prefs.collector.virustotal;
        ui.add_enabled_ui(self.key_form.stored, |ui| {
            ui.checkbox(
                &mut vt.enabled,
                RichText::new("Check programs automatically").strong(),
            );
        });
        if !self.key_form.stored {
            ui.label(widgets::small("Save an API key above to turn this on."));
        }

        ui.add_enabled_ui(vt.enabled && self.key_form.stored, |ui| {
            sub(ui, "Which programs");
            for scope in VtScope::ALL {
                ui.radio_value(&mut vt.scope, scope, scope.label());
            }
            ui.add_space(4.0);
            egui::ComboBox::from_id_salt("vt-skip")
                .selected_text(vt.skip.label())
                .width(320.0)
                .show_ui(ui, |ui| {
                    for skip in SkipSigned::ALL {
                        ui.selectable_value(&mut vt.skip, skip, skip.label());
                    }
                });
            ui.label(widgets::small(
                "Skipping signed programs saves lookups for files that are less likely to be \
                 a problem. A valid signature is no guarantee, so check signed files too if \
                 your daily limit allows.",
            ));

            sub(ui, "Limits");
            field(ui, "Lookups per minute", |ui| {
                ui.add(egui::Slider::new(&mut vt.per_minute, 1..=60));
                ui.label(widgets::small("free keys: 4"));
            });
            field(ui, "Automatic lookups per day", |ui| {
                ui.add(
                    egui::DragValue::new(&mut vt.daily_cap)
                        .range(1..=100_000)
                        .speed(10),
                );
                ui.label(widgets::small("free keys: 500"));
            });
            field(ui, "Look a file up again after", |ui| {
                ui.add(
                    egui::DragValue::new(&mut vt.recheck_days)
                        .range(0..=365)
                        .suffix(" days"),
                );
                ui.label(widgets::small(if vt.recheck_days == 0 {
                    "never: one answer per file"
                } else {
                    "new engine results appear over time"
                }));
            });

            sub(ui, "When to warn");
            field(ui, "Warn when engines flagging ≥", |ui| {
                ui.add(egui::DragValue::new(&mut vt.warn_at).range(1..=50));
            });
            field(ui, "Alert when engines say malicious ≥", |ui| {
                ui.add(egui::DragValue::new(&mut vt.alert_at).range(1..=50));
            });
            ui.label(widgets::small(
                "One or two engines flagging a file is often a false alarm; several calling \
                 it malicious rarely is. These levels also apply to checks you start yourself.",
            ));

            sub(ui, "Saved answers");
            ui.checkbox(
                &mut vt.save_results,
                "Remember answers between runs (in this PC's app data folder)",
            );
        });

        sub(ui, "Status");
        let line = |ui: &mut Ui, label: &str, value: String| {
            field(ui, label, |ui| {
                ui.label(value);
            });
        };
        line(ui, "Waiting to be checked", status.queued.to_string());
        line(
            ui,
            "Lookups today",
            format!(
                "{} of {} automatic",
                status.used_today, self.prefs.collector.virustotal.daily_cap
            ),
        );
        line(ui, "Sent since start", status.sent_this_run.to_string());
        line(ui, "Answers remembered", status.saved_answers.to_string());
        if let Some(until) = status.waiting_until {
            let wait = until.saturating_sub(App::wall_clock());
            if wait > 0 {
                line(
                    ui,
                    "Paused by VirusTotal",
                    format!("rate limit, resuming in {}", format::age(wait)),
                );
            }
        }
        if status.daily_cap_reached {
            ui.label(
                RichText::new("Today's automatic limit is used up; checks resume tomorrow.")
                    .color(theme::warning()),
            );
        }
        if status.key_refused {
            ui.label(
                RichText::new(
                    "VirusTotal refused the key. Automatic checks are stopped until it is replaced.",
                )
                .color(theme::alert()),
            );
        }
        if let Some(e) = &status.last_error {
            ui.add(
                egui::Label::new(
                    RichText::new(format!("Last problem: {e}"))
                        .color(theme::warning())
                        .size(12.5),
                )
                .wrap(),
            );
        }
        ui.add_space(4.0);
        if ui
            .button("Forget saved answers")
            .on_hover_text("Delete every remembered VirusTotal answer")
            .clicked()
        {
            self.collector.clear_vt_answers();
            self.notify("Saved VirusTotal answers deleted");
        }
    }

    fn traffic_settings(&mut self, ui: &mut Ui) {
        section(
            ui,
            "Traffic measurement",
            "Per-program and per-connection traffic comes from Windows' own network event \
             trace, which only programs running as administrator may read. Nothing is \
             captured: only sizes, addresses and process IDs.",
        );
        if self.snapshot.traffic_source.is_measuring() {
            ui.horizontal(|ui| {
                widgets::dot(ui, theme::ok());
                ui.label("Measuring traffic per program and per connection.");
            });
        } else {
            let reason = match &self.snapshot.traffic_source {
                wiresight_core::TrafficSource::Unavailable { reason } => reason.clone(),
                wiresight_core::TrafficSource::Measuring => String::new(),
            };
            ui.horizontal(|ui| {
                widgets::dot(ui, theme::warning());
                ui.label(reason);
            });
            if ui.button("Restart as administrator").clicked() {
                self.restart_as_admin(&ui.ctx().clone());
            }
            if let Some(e) = &self.restart_error {
                ui.label(RichText::new(format!("Could not restart: {e}")).color(theme::warning()));
            }
        }
        let config = &mut self.prefs.collector;
        ui.checkbox(
            &mut config.count_loopback,
            "Count traffic between programs on this PC",
        )
        .on_hover_text(
            "Local traffic (to 127.0.0.1 and similar) never uses your connection; it is \
             left out by default so totals match what your network carries.",
        );

        sub(ui, "Usage history");
        field(ui, "Keep history for", |ui| {
            ui.add(
                egui::DragValue::new(&mut config.history_days)
                    .range(0..=90)
                    .suffix(" days"),
            );
            ui.label(widgets::small(if config.history_days == 0 {
                "this run only, nothing saved"
            } else {
                "saved in this PC's app data folder"
            }));
        });
        ui.label(widgets::small(
            "History records how much each program sent and received, per minute. It is \
             what tells steady hogs from short bursts.",
        ));
        if ui.button("Clear usage history").clicked() {
            self.collector.clear_usage();
            self.forget_usage_cache();
            self.notify("Usage history cleared");
        }

        self.connection_history_settings(ui);
        sub(ui, "Host names");
        ui.label(widgets::small(
            "Names shown for remote addresses in Connections and Traffic.",
        ));
        for mode in HostNames::ALL {
            ui.radio_value(&mut self.prefs.collector.host_names, mode, mode.label());
        }
        if self.prefs.collector.host_names == HostNames::CacheAndReverse {
            ui.label(
                widgets::small(
                    "Reverse lookups tell your DNS server (often your internet provider) which \
                     addresses this PC talks to.",
                )
                .color(theme::warning()),
            );
        }
    }

    fn display_settings(&mut self, ui: &mut Ui) {
        section(ui, "Display", "");
        sub(ui, "Theme");
        let appearance = &mut self.prefs.appearance;
        ui.horizontal_wrapped(|ui| {
            for choice in crate::theme::Theme::ALL {
                if theme_button(ui, choice, appearance.theme == choice).clicked() {
                    appearance.theme = choice;
                }
            }
        });

        sub(ui, "Graph colours and units");
        field(ui, "Incoming and outgoing", |ui| {
            egui::ComboBox::from_id_salt("graph-colours")
                .selected_text(appearance.graph.label())
                .show_ui(ui, |ui| {
                    for choice in crate::theme::GraphColors::ALL {
                        ui.horizontal(|ui| {
                            let (down, up) =
                                choice.colors((appearance.custom_down, appearance.custom_up));
                            crate::views::shell::swatch(ui, down, up);
                            ui.selectable_value(&mut appearance.graph, choice, choice.label());
                        });
                    }
                });
            let (down, up) = appearance
                .graph
                .colors((appearance.custom_down, appearance.custom_up));
            crate::views::shell::swatch(ui, down, up);
        });
        if appearance.graph == crate::theme::GraphColors::Custom {
            field(ui, "Incoming", |ui| {
                crate::views::shell::color_edit(ui, &mut appearance.custom_down);
            });
            field(ui, "Outgoing", |ui| {
                crate::views::shell::color_edit(ui, &mut appearance.custom_up);
            });
        }
        field(ui, "Speeds in", |ui| {
            ui.radio_value(&mut appearance.bits, false, "Bytes per second (MB/s)");
            ui.radio_value(&mut appearance.bits, true, "Bits per second (Mbit/s)");
        });
        ui.checkbox(&mut appearance.program_icons, "Show program icons")
            .on_hover_text(
                "Show each program's own icon beside its name, read from the program file.",
            );

        sub(ui, "Chart styles");
        let before = self.prefs.traffic_chart;
        field(ui, "Traffic chart style", |ui| {
            egui::ComboBox::from_id_salt("traffic-chart-style")
                .selected_text(self.prefs.traffic_chart.label())
                .width(180.0)
                .show_ui(ui, |ui| {
                    for style in ChartStyle::ALL {
                        ui.selectable_value(&mut self.prefs.traffic_chart, style, style.label())
                            .on_hover_text(style.explain());
                    }
                });
        });
        if self.prefs.traffic_chart != before {
            self.usage_page.chart_style = None;
        }
        ui.add(
            egui::Label::new(widgets::small(format!(
                "{} The buttons on the Usage page's chart switch styles for the moment; \
                 this is the one it starts with.",
                self.prefs.traffic_chart.explain()
            )))
            .wrap(),
        );
        field(ui, "Overview graph style", |ui| {
            egui::ComboBox::from_id_salt("overview-graph-style")
                .selected_text(self.prefs.overview.chart_style.label())
                .width(180.0)
                .show_ui(ui, |ui| {
                    for style in LiveStyle::ALL {
                        ui.selectable_value(
                            &mut self.prefs.overview.chart_style,
                            style,
                            style.label(),
                        );
                    }
                });
        });

        sub(ui, "Overview cards");
        let overview = &mut self.prefs.overview;
        ui.columns(2, |columns| {
            card_toggles(&mut columns[0], overview);
            let ui = &mut columns[1];
            ui.checkbox(
                &mut overview.group_by_program,
                "Combine processes of one program",
            )
            .on_hover_text("Browsers and similar apps run many processes; show them as one.");
            ui.add_space(4.0);
            ui.label(widgets::muted("Chart length"));
            ui.add(egui::Slider::new(&mut overview.chart_minutes, 1..=60).suffix(" min"));
            ui.label(widgets::muted("Rows per card"));
            ui.add(egui::Slider::new(&mut overview.rows, 3..=20));
            ui.label(widgets::muted("“Over time” card covers"));
            egui::ComboBox::from_id_salt("overview-window-settings")
                .selected_text(overview.over_time_window.label())
                .show_ui(ui, |ui| {
                    for w in UsageWindow::ALL {
                        ui.selectable_value(&mut overview.over_time_window, w, w.label());
                    }
                });
        });

        sub(ui, "Tables");
        ui.label(widgets::small(
            "Choose columns with the Columns button above each table, and click a heading to \
             sort by it.",
        ));
        field(ui, "Highlight connections newer than", |ui| {
            ui.add(
                egui::DragValue::new(&mut self.prefs.highlight_new_secs)
                    .range(0..=3600)
                    .suffix(" s"),
            );
        });
        if ui.button("Reset table columns").clicked() {
            self.prefs.process_columns = crate::columns::ProcCol::DEFAULT.to_vec();
            self.prefs.connection_columns = crate::columns::ConnCol::DEFAULT.to_vec();
        }

        sub(ui, "Refresh");
        ui.horizontal(|ui| {
            for (label, value) in [
                ("1 second", 1.0),
                ("2 seconds", 2.0),
                ("5 seconds", 5.0),
                ("10 seconds", 10.0),
            ] {
                ui.radio_value(&mut self.prefs.refresh_secs, value, label);
            }
        });
    }

    fn privacy(&mut self, ui: &mut Ui) {
        section(ui, "Privacy", "");
        let vt_auto = self.prefs.collector.virustotal.enabled;
        let reverse = self.prefs.collector.host_names == HostNames::CacheAndReverse;
        let lines = [
            "No account, no telemetry, no crash reports, no update checks.".to_owned(),
            "Signature checks use only this computer's certificate store and never go online."
                .to_owned(),
            if vt_auto {
                "VirusTotal: file fingerprints are sent automatically, as set above, and when \
                 you ask."
                    .to_owned()
            } else {
                "VirusTotal: a file fingerprint is sent only when you ask.".to_owned()
            },
            if reverse {
                "Host names: reverse DNS lookups are on.".to_owned()
            } else {
                "Host names come from this PC's own DNS cache; nothing is sent.".to_owned()
            },
        ];
        for line in lines {
            ui.horizontal_top(|ui| {
                ui.add_space(2.0);
                ui.label(widgets::muted("•"));
                ui.add(egui::Label::new(widgets::muted(line)).wrap());
            });
        }
        if let Some(dir) = wiresight_collect::data_dir() {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(widgets::small("Settings, history and saved answers are in"));
                ui.label(
                    RichText::new(dir.display().to_string())
                        .monospace()
                        .size(12.0),
                );
            });
        }
        ui.add_space(8.0);
        ui.label(widgets::small(format!(
            "{APP_NAME} {} — free software under the GNU General Public License, version 3 or \
             later.",
            env!("CARGO_PKG_VERSION")
        )));
    }

    /// Text box for typing or pasting a key, with show/hide, a length
    /// counter and Save (Enter also saves).
    fn key_entry(&mut self, ui: &mut Ui) {
        let form = &mut self.key_form;
        let mut save = false;
        ui.horizontal(|ui| {
            let response = ui.add(
                egui::TextEdit::singleline(&mut form.input)
                    .password(!form.reveal)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("Paste your API key (Ctrl+V)")
                    .desired_width(420.0)
                    .margin(egui::Margin::symmetric(10, 7)),
            );
            if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                save = true;
            }
            let eye = if form.reveal { "Hide" } else { "Show" };
            if ui.button(eye).clicked() {
                form.reveal = !form.reveal;
            }
            let ready = !form.input.trim().is_empty();
            if ui
                .add_enabled(ready, egui::Button::new("Save key"))
                .clicked()
            {
                save = true;
            }
            if form.replacing && ui.button("Cancel").clicked() {
                form.replacing = false;
                form.input.clear();
            }
        });

        // Pasted keys often carry spaces, line breaks or quotes; drop them.
        let cleaned: String = form
            .input
            .chars()
            .filter(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '`'))
            .collect();
        if cleaned != form.input {
            form.input = cleaned;
        }
        let len = form.input.chars().count();
        if len > 0 {
            let valid = len == 64 && form.input.chars().all(|c| c.is_ascii_hexdigit());
            let (text, color) = if valid {
                ("64 of 64 characters - looks right".to_owned(), theme::ok())
            } else if form.input.chars().all(|c| c.is_ascii_hexdigit()) {
                (format!("{len} of 64 characters"), theme::warning())
            } else {
                (
                    "Only digits 0-9 and letters a-f belong in a key".to_owned(),
                    theme::warning(),
                )
            };
            ui.label(RichText::new(text).size(12.0).color(color));
        }

        let mut saved = false;
        if save && !form.input.is_empty() {
            form.message = Some(match virustotal::set_api_key(&form.input) {
                Ok(()) => (true, "Key saved.".to_owned()),
                Err(e) => (false, e),
            });
            if matches!(form.message, Some((true, _))) {
                form.stored = virustotal::has_api_key();
                form.replacing = false;
                form.reveal = false;
                form.input.clear();
                saved = true;
            }
        }
        if saved {
            self.collector.vt_key_changed();
        }
    }
}
