//! Ask to connect: questions about programs the firewall holds back, as
//! small always-on-top cards in a corner of the screen and as a list on the
//! Firewall page.

use super::*;
use eframe::egui::{Vec2, ViewportBuilder, ViewportCommand, ViewportId};
use wiresight_collect::firewall::ask::{self, Answer, Parked, Question, Request};
use wiresight_core::SignatureStatus;

/// Width of a question card, in points.
const CARD_WIDTH: f32 = 400.0;
/// Height of one card with its buttons, in points.
const CARD_HEIGHT: f32 = 160.0;
/// Space between cards and around the stack.
const GAP: f32 = 10.0;

/// What the interface knows about a program's publisher, in words, with a
/// colour.
fn publisher(signature: Option<&SignatureStatus>) -> (String, Color32) {
    match signature {
        Some(SignatureStatus::Signed { subject, .. }) => (format!("Signed by {subject}"), allow()),
        Some(SignatureStatus::Unsigned) => (
            "Not signed: the publisher cannot be confirmed".to_owned(),
            theme::warning(),
        ),
        Some(SignatureStatus::Invalid { .. }) => (
            "The signature does not check out: be careful".to_owned(),
            block(),
        ),
        Some(SignatureStatus::Pending) => ("Checking the signature…".to_owned(), theme::muted()),
        Some(SignatureStatus::Unavailable { .. }) | None => {
            ("Publisher not known".to_owned(), theme::muted())
        }
    }
}

/// The signature of a running copy of `program`, if one is in the snapshot.
fn signature_of<'a>(snapshot: &'a Snapshot, program: &Path) -> Option<&'a SignatureStatus> {
    snapshot
        .processes
        .iter()
        .find(|p| {
            p.info
                .exe
                .as_deref()
                .is_some_and(|exe| same_program(exe, program))
        })
        .map(|p| &p.image.signature)
}

/// One question as a card. Used for the pop-ups and for the preview in
/// Settings. Returns the answer clicked, if any.
pub(super) fn question_card(
    ui: &mut Ui,
    question: &Question,
    signature: Option<&SignatureStatus>,
    now: u64,
    width: f32,
) -> Option<Answer> {
    let mut answer = None;
    let (who, who_color) = publisher(signature);
    Frame::new()
        .fill(theme::popup())
        .stroke(Stroke::new(1.0, theme::warning().gamma_multiply(0.7)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(width - 24.0);
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Wiresight · Ask to connect")
                        .size(12.0)
                        .color(theme::muted()),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let left = question.left(now);
                    ui.label(widgets::small(if left > 0 {
                        format!("blocked in {left} s if you do not answer")
                    } else {
                        "blocked for now".to_owned()
                    }))
                    .on_hover_text(
                        "Without an answer the program stays blocked, without a rule. You can \
                         still decide on the Firewall page.",
                    );
                });
            });
            ui.horizontal(|ui| {
                widgets::program_icon_sized(ui, question.program.as_path(), 20.0);
                ui.label(widgets::strong(question.name()).size(15.0))
                    .on_hover_text(question.program.display().to_string());
            });
            ui.label(RichText::new(who).size(12.0).color(who_color));
            ui.add(
                egui::Label::new(
                    RichText::new(format!("wants to connect to {}", question.place()))
                        .size(12.5)
                        .color(theme::text()),
                )
                .truncate(),
            )
            .on_hover_text(question.place());
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui
                    .button(RichText::new("Allow").color(allow()))
                    .on_hover_text("Let this program connect from now on (an Allow rule)")
                    .clicked()
                {
                    answer = Some(Answer::Allow);
                }
                if ui
                    .button(RichText::new("Block").color(block()))
                    .on_hover_text("Keep it off the network from now on (a Block rule)")
                    .clicked()
                {
                    answer = Some(Answer::Block);
                }
                if ui
                    .button(Answer::LocalOnly.label())
                    .on_hover_text(
                        "Allow printers, NAS and other PCs on your network; block the internet",
                    )
                    .clicked()
                {
                    answer = Some(Answer::LocalOnly);
                }
                if ui
                    .button(Answer::Later.label())
                    .on_hover_text(
                        "Keep it blocked for now and put the question on the Firewall page",
                    )
                    .clicked()
                {
                    answer = Some(Answer::Later);
                }
            });
        });
    answer
}

/// A made-up question, for the preview in Settings.
fn sample_question(now: u64, timeout: u32) -> Question {
    Question {
        program: PathBuf::from(r"C:\Program Files\Example\example.exe"),
        remote: "93.184.215.14".parse().ok(),
        host: Some("example.com".to_owned()),
        port: 443,
        protocol: 6,
        asked: now,
        deadline: now + u64::from(timeout),
        attempts: 1,
        parked: None,
    }
}

impl App {
    /// Pick up programs held back to ask about, park questions whose time
    /// is up, and draw the cards. Runs every frame.
    pub(super) fn firewall_ask_tick(&mut self, ctx: &egui::Context, events: &[Event]) {
        let now = App::wall_clock();
        let timeout = self.prefs.firewall.ask_timeout_secs;
        let touring = self.touring();
        let page = &mut self.firewall_page;
        let Some(fw) = &page.firewall else { return };
        let fresh = self.snapshot.taken_at != page.ask_seen_snapshot;
        if touring {
            // The screenshot tour shows the list with a made-up question.
            if page.ask.is_empty() {
                let q = sample_question(now, ask::MAX_TIMEOUT);
                page.ask.offer(
                    Request {
                        program: q.program,
                        remote: q.remote,
                        host: q.host,
                        port: q.port,
                        protocol: q.protocol,
                    },
                    now,
                    ask::MAX_TIMEOUT,
                );
            }
            return;
        }
        let may_ask = fw.may_ask();
        if !may_ask && page.ask.is_empty() {
            return;
        }
        for event in events {
            if let Event::Ask(b) = event
                && let Some(program) = &b.program
                && !ask::never_asked(program, &fw.windows_dir(), None)
            {
                let host = b.remote.and_then(|ip| {
                    self.snapshot
                        .remote_hosts
                        .iter()
                        .find(|h| h.ip == ip)
                        .and_then(|h| h.host.clone())
                });
                page.ask.offer(
                    Request {
                        program: program.clone(),
                        remote: b.remote,
                        host,
                        port: b.port,
                        protocol: b.protocol,
                    },
                    now,
                    timeout,
                );
            }
        }
        if fresh && may_ask {
            page.ask_seen_snapshot = self.snapshot.taken_at;
            for request in fw.ask_requests(&self.snapshot) {
                page.ask.offer(request, now, timeout);
            }
        }
        if fresh || page.revision != page.ask_revision {
            // Rules made elsewhere can answer a question.
            page.ask_revision = page.revision;
            page.ask.retain(|q| fw.still_asks(q));
        }
        page.ask.expire(now);
        for question in page.ask.questions() {
            if let Some(signature) = signature_of(&self.snapshot, &question.program) {
                page.ask_publishers.insert(
                    question.program.to_string_lossy().to_lowercase(),
                    signature.clone(),
                );
            }
        }
        if page.ask.open() > 0 {
            ctx.request_repaint_after(Duration::from_millis(500));
            self.firewall_ask_cards(ctx, now);
        }
    }

    /// The publisher known for `program`, from the snapshot or remembered.
    fn ask_signature(&self, program: &Path) -> Option<SignatureStatus> {
        signature_of(&self.snapshot, program).cloned().or_else(|| {
            self.firewall_page
                .ask_publishers
                .get(&program.to_string_lossy().to_lowercase())
                .cloned()
        })
    }

    /// The always-on-top window with up to three question cards.
    fn firewall_ask_cards(&mut self, ctx: &egui::Context, now: u64) {
        let cards: Vec<(Question, Option<SignatureStatus>)> = self
            .firewall_page
            .ask
            .cards()
            .map(|q| (q.clone(), self.ask_signature(&q.program)))
            .collect();
        if cards.is_empty() {
            return;
        }
        let corner = self.prefs.firewall.ask_corner;
        let size = Vec2::new(
            CARD_WIDTH + 2.0 * GAP,
            cards.len() as f32 * (CARD_HEIGHT + GAP) + GAP,
        );
        let position = crate::views::popups::corner_position(ctx, corner, size);
        let mut builder = ViewportBuilder::default()
            .with_title("Wiresight: ask to connect")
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
        let bottom = matches!(
            corner,
            wiresight_collect::alerting::Corner::BottomLeft
                | wiresight_collect::alerting::Corner::BottomRight
        );
        let id = ViewportId::from_hash_of("wiresight-ask");
        let answers = ctx.show_viewport_immediate(id, builder, |ui, _class| {
            let ctx = ui.ctx().clone();
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(size));
            if let Some(pos) = position {
                ctx.send_viewport_cmd(ViewportCommand::OuterPosition(pos));
            }
            let mut answers = Vec::new();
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
                        for (question, signature) in &cards {
                            if let Some(answer) =
                                question_card(ui, question, signature.as_ref(), now, CARD_WIDTH)
                            {
                                answers.push((question.program.clone(), answer));
                            }
                        }
                    });
                });
            answers
        });
        for (program, answer) in answers {
            self.firewall_answer(&program, answer);
        }
    }

    /// Act on an answer: make its rules, or park the question.
    pub(super) fn firewall_answer(&mut self, program: &Path, answer: Answer) {
        let Some(question) = self.firewall_page.ask.answer(program, answer) else {
            return;
        };
        let rules = ask::rules_for(&question.program, answer);
        if rules.is_empty() {
            return;
        }
        // A program set to ask gets its answer instead of that setting.
        if let Some(fw) = self.firewall_handle() {
            fw.update(|file| {
                file.rules.retain(|r| {
                    !(r.origin == Origin::ProgramSetting(ProgramSetting::DefaultAsk)
                        && r.program
                            .as_deref()
                            .is_some_and(|p| same_program(p, &question.program)))
                });
            });
        }
        self.firewall_add_many(rules);
    }

    /// The list of questions on the Firewall page.
    pub(super) fn firewall_questions(&mut self, ui: &mut Ui) {
        let now = App::wall_clock();
        let mode = self.firewall_page.file.mode;
        let questions: Vec<(Question, Option<SignatureStatus>)> = self
            .firewall_page
            .ask
            .questions()
            .iter()
            .map(|q| (q.clone(), self.ask_signature(&q.program)))
            .collect();
        if questions.is_empty() {
            if mode == Mode::Ask {
                notice(ui, theme::notice(), |ui| {
                    ui.label(widgets::strong("Ask to connect is on"));
                    wrap(
                        ui,
                        widgets::small(format!(
                            "When a program without a rule tries to go out, it is held back \
                             and a question appears in the {} corner of the screen. Questions \
                             not answered within {} seconds keep the program blocked and wait \
                             here.",
                            self.prefs.firewall.ask_corner.label().to_lowercase(),
                            self.prefs.firewall.ask_timeout_secs
                        )),
                    );
                });
                ui.add_space(8.0);
            }
            return;
        }
        let mut answers = Vec::new();
        let mut clear = false;
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(widgets::strong("Waiting for your decision").size(16.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .button("Clear list")
                        .on_hover_text(
                            "Forget these questions. The programs stay blocked and are asked \
                             about again when they next try.",
                        )
                        .clicked()
                    {
                        clear = true;
                    }
                });
            });
            wrap(
                ui,
                widgets::small(
                    "These programs tried to connect and are held back until you decide. \
                     Every answer except \"Later\" becomes a rule that lasts until you \
                     remove it.",
                ),
            );
            ui.add_space(6.0);
            TableBuilder::new(ui)
                .id_salt("fw-questions")
                .vscroll(false)
                .cell_layout(Layout::left_to_right(Align::Center))
                .column(Column::initial(240.0).at_least(140.0).clip(true))
                .column(Column::remainder().at_least(160.0).clip(true))
                .column(Column::exact(170.0))
                .column(Column::exact(370.0))
                .body(|body| {
                    body.rows(42.0, questions.len(), |mut row| {
                        let (q, signature) = &questions[row.index()];
                        row.col(|ui| {
                            widgets::program_icon(ui, q.program.as_path());
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.add(
                                    egui::Label::new(widgets::strong(q.name()))
                                        .selectable(false)
                                        .truncate(),
                                )
                                .on_hover_text(q.program.display().to_string());
                                let (who, color) = publisher(signature.as_ref());
                                ui.add(
                                    egui::Label::new(RichText::new(who).size(11.5).color(color))
                                        .selectable(false)
                                        .truncate(),
                                );
                            });
                        });
                        row.col(|ui| {
                            ui.add(
                                egui::Label::new(widgets::small(format!(
                                    "{}{}",
                                    q.place(),
                                    if q.attempts > 1 {
                                        format!(" · {} attempts", q.attempts)
                                    } else {
                                        String::new()
                                    }
                                )))
                                .truncate(),
                            );
                        });
                        row.col(|ui| {
                            ui.label(widgets::small(match q.parked {
                                Some(Parked::TimedOut) => "No answer in time; blocked".to_owned(),
                                Some(Parked::Later) => "Later; blocked for now".to_owned(),
                                None => format!("{} left to answer", countdown(q.left(now))),
                            }));
                        });
                        row.col(|ui| {
                            for answer in [Answer::Allow, Answer::Block, Answer::LocalOnly] {
                                let text = RichText::new(answer.label());
                                let text = match answer {
                                    Answer::Allow => text.color(allow()),
                                    Answer::Block => text.color(block()),
                                    _ => text,
                                };
                                if ui.small_button(text).clicked() {
                                    answers.push((q.program.clone(), answer));
                                }
                            }
                            if q.parked.is_none() && ui.small_button("Later").clicked() {
                                answers.push((q.program.clone(), Answer::Later));
                            }
                        });
                    });
                });
        });
        ui.add_space(8.0);
        if clear {
            self.firewall_page.ask.clear();
        }
        for (program, answer) in answers {
            self.firewall_answer(&program, answer);
        }
    }

    /// Ask to connect's part of Settings › Firewall.
    pub(super) fn firewall_ask_settings(&mut self, ui: &mut Ui) {
        let config = &mut self.prefs.firewall;
        ui.add_space(10.0);
        ui.label(widgets::strong("Ask to connect"));
        wrap(
            ui,
            widgets::small(
                "In Ask mode, a program without a rule is held back when it tries to go out, \
                 and a small card asks you what to do. Your answer becomes a rule. The cards \
                 also appear while the Wiresight window is minimised.",
            ),
        );
        crate::views::settings::field(ui, "Wait for an answer", |ui| {
            ui.add(
                egui::DragValue::new(&mut config.ask_timeout_secs)
                    .range(ask::MIN_TIMEOUT..=ask::MAX_TIMEOUT)
                    .suffix(" s"),
            );
            ui.label(widgets::small(
                "then the program stays blocked, without a rule",
            ));
        });
        crate::views::settings::field(ui, "Corner of the screen", |ui| {
            egui::ComboBox::from_id_salt("fw-ask-corner")
                .selected_text(config.ask_corner.label())
                .show_ui(ui, |ui| {
                    for corner in wiresight_collect::alerting::Corner::ALL {
                        ui.selectable_value(&mut config.ask_corner, corner, corner.label());
                    }
                });
        });
        let timeout = config.ask_timeout_secs;
        let now = App::wall_clock();
        ui.add_space(4.0);
        ui.label(widgets::small(
            "A question looks like this (the buttons do nothing here):",
        ));
        let sample = sample_question(now, timeout);
        question_card(
            ui,
            &sample,
            Some(&SignatureStatus::Signed {
                subject: "Example Software Ltd".to_owned(),
                via_catalog: false,
            }),
            now,
            CARD_WIDTH,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publisher_text_follows_the_signature() {
        assert_eq!(publisher(None).0, "Publisher not known");
        let signed = SignatureStatus::Signed {
            subject: "Acme".into(),
            via_catalog: true,
        };
        assert_eq!(
            publisher(Some(&signed)),
            ("Signed by Acme".to_owned(), allow())
        );
        assert_eq!(
            publisher(Some(&SignatureStatus::Unsigned)).1,
            theme::warning()
        );
        let q = sample_question(100, 60);
        assert_eq!(q.left(130), 30);
        assert_eq!(q.place(), "example.com (93.184.215.14), port 443 TCP");
    }
}
