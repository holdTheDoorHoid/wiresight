//! Pop-ups in the corner of the screen: a small borderless window that
//! stays on top, shows the latest alerts as cards and lets the user act on
//! them without opening the main window. It keeps working while the main
//! window is minimised.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, Stroke, Ui, Vec2,
    ViewportBuilder, ViewportCommand, ViewportId,
};
use wiresight_collect::alerting::{self, AlertEvent, Corner, Popups};
use wiresight_core::Severity;

use crate::app::{App, View};
use crate::format;
use crate::theme;
use crate::widgets;

/// Width of a pop-up card, in points.
const CARD_WIDTH: f32 = 380.0;
/// Height of one card with its buttons, in points.
const CARD_HEIGHT: f32 = 124.0;
/// Space between cards and around the stack.
const GAP: f32 = 10.0;
/// Distance from the screen edge.
const EDGE: f32 = 14.0;

/// A pop-up on screen.
#[derive(Debug)]
struct Card {
    event: AlertEvent,
    /// When it appeared, or when the pointer last left it.
    since: Instant,
}

/// Pop-ups waiting to be closed, and rules muted from a pop-up.
#[derive(Debug, Default)]
pub(crate) struct PopupState {
    cards: Vec<Card>,
    /// Rule id → muted until (Unix seconds).
    muted: HashMap<u64, u64>,
    /// The main window had focus last frame.
    window_active: bool,
}

impl PopupState {
    /// Take every pop-up off the screen.
    pub(crate) fn clear(&mut self) {
        self.cards.clear();
    }
}

/// What the user did on a card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CardAction {
    Close,
    Show,
    Block,
    Mute,
}

fn severity_icon(severity: Severity) -> &'static str {
    match severity {
        Severity::Notice => "i",
        Severity::Warning => "!",
        Severity::Alert => "!!",
    }
}

/// Draw one alert as a pop-up card. Used for the real pop-ups and for the
/// preview in Settings.
pub(crate) fn card(
    ui: &mut Ui,
    event: &AlertEvent,
    now: u64,
    buttons: bool,
    width: f32,
) -> Option<CardAction> {
    let mut action = None;
    let color = theme::severity_color(event.severity);
    Frame::new()
        .fill(theme::popup())
        .stroke(Stroke::new(1.0, theme::border()))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(width - 24.0);
            ui.horizontal_top(|ui| {
                let program = crate::views::alerts::event_program(event)
                    .filter(|_| crate::icons::enabled(ui.ctx()));
                if let Some(program) = program {
                    // The program's own icon, with a dot in the rating's
                    // colour on its corner.
                    let at = ui.cursor().min;
                    ui.allocate_ui(Vec2::splat(34.0), |ui| {
                        ui.add_space(1.0);
                        ui.horizontal(|ui| {
                            ui.add_space(1.0);
                            widgets::program_icon_sized(ui, program, 32.0);
                        });
                    });
                    let dot = at + Vec2::new(29.0, 29.0);
                    ui.painter().circle_filled(dot, 7.0, theme::popup());
                    ui.painter().circle_filled(dot, 5.5, color);
                } else {
                    // Round badge in the rating's colour, as in the alert list.
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(34.0), egui::Sense::hover());
                    ui.painter().circle_filled(rect.center(), 17.0, color);
                    ui.painter().text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        severity_icon(event.severity),
                        egui::FontId::proportional(15.0),
                        Color32::WHITE,
                    );
                }
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(event.rule_name.as_str())
                                .size(12.0)
                                .color(theme::muted()),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(theme::icon::CLOSE)
                                            .family(theme::icons())
                                            .size(10.0),
                                    )
                                    .frame(false),
                                )
                                .on_hover_text("Close")
                                .clicked()
                            {
                                action = Some(CardAction::Close);
                            }
                            let age = now.saturating_sub(event.at);
                            ui.label(widgets::small(if age < 5 {
                                "just now".to_owned()
                            } else {
                                format!("{} ago", format::age(age))
                            }));
                        });
                    });
                    ui.label(widgets::strong(event.subject.as_str()).size(14.0));
                    ui.add(
                        egui::Label::new(
                            RichText::new(event.message.as_str())
                                .size(12.5)
                                .color(theme::text()),
                        )
                        .truncate(),
                    )
                    .on_hover_text(event.message.as_str());
                    if buttons {
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if ui.button("Show").clicked() {
                                action = Some(CardAction::Show);
                            }
                            if event.exe.is_some()
                                && ui
                                    .button(RichText::new("Block").color(theme::alert()))
                                    .on_hover_text("Stop this program from connecting")
                                    .clicked()
                            {
                                action = Some(CardAction::Block);
                            }
                            if ui
                                .button("Mute 1 hour")
                                .on_hover_text("No pop-ups from this alert rule for an hour")
                                .clicked()
                            {
                                action = Some(CardAction::Mute);
                            }
                        });
                    }
                });
            });
        });
    action
}

impl App {
    /// Queue a pop-up for an alert, if the pop-up settings allow it.
    pub(crate) fn popup(&mut self, event: &AlertEvent) {
        let config = &self.prefs.alerts.popups;
        if event.severity < config.min_severity {
            return;
        }
        let now = Self::wall_clock();
        if self.prefs.alerts.is_snoozed(now) {
            return;
        }
        let state = &mut self.alert_state.popups;
        state.muted.retain(|_, until| *until > now);
        if state.muted.contains_key(&event.rule_id) {
            return;
        }
        if state.window_active && !config.when_window_active {
            return;
        }
        state.cards.push(Card {
            event: event.clone(),
            since: Instant::now(),
        });
        let max = usize::from(config.max_visible.max(1));
        if state.cards.len() > max {
            let extra = state.cards.len() - max;
            state.cards.drain(..extra);
        }
    }

    /// Show a sample pop-up, to try the settings out.
    pub(crate) fn test_popup(&mut self) {
        let event = sample_event(Self::wall_clock());
        let state = &mut self.alert_state.popups;
        state.cards.push(Card {
            event,
            since: Instant::now(),
        });
        let max = usize::from(self.prefs.alerts.popups.max_visible.max(1));
        if state.cards.len() > max {
            let extra = state.cards.len() - max;
            state.cards.drain(..extra);
        }
    }

    /// Draw the pop-up window. Runs every frame.
    pub(crate) fn popups(&mut self, ctx: &egui::Context) {
        self.alert_state.popups.window_active = ctx.input(|i| i.viewport().focused == Some(true));
        if self.alert_state.popups.cards.is_empty() {
            return;
        }
        let config = self.prefs.alerts.popups.clone();
        let limit = Duration::from_secs(u64::from(config.seconds));
        if config.seconds > 0 {
            self.alert_state
                .popups
                .cards
                .retain(|c| c.since.elapsed() < limit);
            if self.alert_state.popups.cards.is_empty() {
                return;
            }
        }
        ctx.request_repaint_after(Duration::from_millis(250));

        let count = self.alert_state.popups.cards.len();
        let card_height = if config.buttons {
            CARD_HEIGHT
        } else {
            CARD_HEIGHT - 32.0
        };
        let size = Vec2::new(
            CARD_WIDTH + 2.0 * GAP,
            count as f32 * (card_height + GAP) + GAP,
        );
        let position = corner_position(ctx, config.corner, size);
        let mut builder = ViewportBuilder::default()
            .with_title("Wiresight alert")
            .with_decorations(false)
            .with_transparent(true)
            .with_always_on_top()
            .with_taskbar(false)
            .with_resizable(false)
            .with_active(false)
            .with_inner_size(size);
        if let Some(pos) = position {
            builder = builder.with_position(pos);
        }
        let id = ViewportId::from_hash_of("wiresight-popups");
        let now = Self::wall_clock();
        let cards: Vec<AlertEvent> = self
            .alert_state
            .popups
            .cards
            .iter()
            .map(|c| c.event.clone())
            .collect();
        // Newest nearest the screen edge.
        let bottom = matches!(config.corner, Corner::BottomLeft | Corner::BottomRight);
        let (actions, hovered) = ctx.show_viewport_immediate(id, builder, |ui, _class| {
            let ctx = ui.ctx().clone();
            // Keep the window where it belongs as the stack grows or shrinks.
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(size));
            if let Some(pos) = position {
                ctx.send_viewport_cmd(ViewportCommand::OuterPosition(pos));
            }
            let mut actions = Vec::new();
            let mut hovered = false;
            egui::CentralPanel::default()
                .frame(Frame::new().fill(Color32::TRANSPARENT).inner_margin(GAP))
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = GAP;
                    let layout = if bottom {
                        Layout::bottom_up(Align::Min)
                    } else {
                        Layout::top_down(Align::Min)
                    };
                    ui.with_layout(layout, |ui| {
                        for (i, event) in cards.iter().enumerate().rev() {
                            let response =
                                ui.scope(|ui| card(ui, event, now, config.buttons, CARD_WIDTH));
                            if response.response.contains_pointer() {
                                hovered = true;
                            }
                            if let Some(a) = response.inner {
                                actions.push((i, a));
                            }
                        }
                    });
                });
            if ctx.input(|i| i.pointer.has_pointer()) {
                hovered = true;
            }
            (actions, hovered)
        });

        // Pointing at the pop-ups keeps them up.
        if hovered {
            for c in &mut self.alert_state.popups.cards {
                c.since = Instant::now();
            }
        }
        for (i, action) in actions.into_iter().rev() {
            let Some(event) = self
                .alert_state
                .popups
                .cards
                .get(i)
                .map(|c| c.event.clone())
            else {
                continue;
            };
            self.alert_state.popups.cards.remove(i);
            match action {
                CardAction::Close => {}
                CardAction::Show => {
                    self.alert_state.engine.acknowledge(event.seq);
                    self.alert_state.engine.save();
                    match event.pid {
                        Some(pid) if self.snapshot.process(pid).is_some() => self.show_process(pid),
                        _ => self.view = View::Alerts,
                    }
                    ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Focus);
                }
                CardAction::Block => {
                    if let Some(exe) = &event.exe {
                        self.block_from_alert(exe, &event.rule_name);
                    }
                }
                CardAction::Mute => {
                    self.alert_state
                        .popups
                        .muted
                        .insert(event.rule_id, now + 3600);
                    self.notify(format!(
                        "No pop-ups from \u{201c}{}\u{201d} for an hour",
                        event.rule_name
                    ));
                }
            }
        }
    }
}

/// Where the pop-up window goes, in points, from the screen's work area.
pub(crate) fn corner_position(
    ctx: &egui::Context,
    corner: Corner,
    size: Vec2,
) -> Option<egui::Pos2> {
    let (left, top, right, bottom) = alerting::work_area()?;
    let scale = ctx.native_pixels_per_point().unwrap_or(1.0).max(0.5);
    let (left, top, right, bottom) = (
        left as f32 / scale,
        top as f32 / scale,
        right as f32 / scale,
        bottom as f32 / scale,
    );
    let x = match corner {
        Corner::BottomLeft | Corner::TopLeft => left + EDGE,
        Corner::BottomRight | Corner::TopRight => right - size.x - EDGE,
    };
    let y = match corner {
        Corner::TopLeft | Corner::TopRight => top + EDGE,
        Corner::BottomLeft | Corner::BottomRight => bottom - size.y - EDGE,
    };
    Some(egui::pos2(x, y))
}

/// An alert for trying pop-ups out. It names Wiresight itself, so it shows
/// a program icon like real alerts do; with no program file given, it never
/// offers to block anything.
pub(crate) fn sample_event(now: u64) -> AlertEvent {
    let subject = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "wiresight.exe".to_owned());
    AlertEvent {
        seq: 0,
        at: now,
        rule_id: 0,
        rule_name: "Test pop-up".to_owned(),
        severity: Severity::Warning,
        subject,
        message: "This is how an alert will look. Nothing happened.".to_owned(),
        pid: Some(std::process::id()),
        exe: None,
        responses: alerting::Responses::default(),
        acknowledged: true,
    }
}

/// Settings for pop-ups, shown in Settings › Alerts.
pub(crate) fn settings(ui: &mut Ui, config: &mut Popups) {
    use crate::views::settings::field;
    field(ui, "Show as", |ui| {
        egui::ComboBox::from_id_salt("popup-style")
            .selected_text(config.style.label())
            .show_ui(ui, |ui| {
                for style in alerting::PopupStyle::ALL {
                    ui.selectable_value(&mut config.style, style, style.label());
                }
            });
    });
    if config.style.own() {
        field(ui, "Corner of the screen", |ui| {
            egui::ComboBox::from_id_salt("popup-corner")
                .selected_text(config.corner.label())
                .show_ui(ui, |ui| {
                    for corner in Corner::ALL {
                        ui.selectable_value(&mut config.corner, corner, corner.label());
                    }
                });
        });
        field(ui, "Stays for", |ui| {
            ui.add(
                egui::DragValue::new(&mut config.seconds)
                    .range(0..=600)
                    .suffix(" s"),
            );
            ui.label(widgets::small(if config.seconds == 0 {
                "until you close it"
            } else {
                "longer while you point at it"
            }));
        });
        field(ui, "At most on screen", |ui| {
            ui.add(egui::DragValue::new(&mut config.max_visible).range(1..=8));
        });
        ui.checkbox(
            &mut config.buttons,
            "Show buttons: Show, Block and Mute 1 hour",
        );
    }
    field(ui, "Lowest rating that pops up", |ui| {
        egui::ComboBox::from_id_salt("popup-min")
            .selected_text(config.min_severity.label())
            .show_ui(ui, |ui| {
                for s in [Severity::Notice, Severity::Warning, Severity::Alert] {
                    ui.selectable_value(&mut config.min_severity, s, s.label());
                }
            });
    });
    ui.checkbox(
        &mut config.when_window_active,
        "Also pop up while the Wiresight window is in front",
    );
}
