//! Web pages, certificates, and what smart devices say when asked: their
//! part of the device detail, and their settings in Settings › Network scan.

use eframe::egui::{self, RichText, Ui};
use wiresight_collect::discovery::DeviceView;
use wiresight_collect::discovery::banner::PortDetail;
use wiresight_collect::discovery::cert::{CertFlag, CertInfo};
use wiresight_collect::discovery::device_api::{Api, ApiReport, AskConfig};
use wiresight_collect::discovery::identity::SerialDisplay;
use wiresight_collect::quality::time as qtime;

use super::identity::serial_value;
use super::{ago, field, sub};
use crate::app::App;
use crate::theme;
use crate::widgets;

/// Settings for web details, certificates and smart-device questions.
/// `banners`: whether open ports are asked anything at all.
pub(crate) fn ask_settings(ui: &mut Ui, config: &mut AskConfig, banners: bool) {
    sub(ui, "Web pages and certificates");
    ui.add(
        egui::Label::new(widgets::small(
            "When a port scan finds a web page or an encrypted port, Wiresight can read a few \
             public details from it. It only reads; it never logs in.",
        ))
        .wrap(),
    );
    if !banners {
        ui.label(
            widgets::small(
                "Turn on \u{201c}Ask open ports what they are\u{201d} above to use these.",
            )
            .color(theme::warning()),
        );
    }
    ui.add_enabled_ui(banners, |ui| {
        ui.checkbox(
            &mut config.web_details,
            "Read web pages' title and server name",
        )
        .on_hover_text(
            "Asks each open web port for its front page and reads the title, the server's \
             name and the software behind it. If the page points elsewhere, Wiresight does \
             not follow.",
        );
        ui.add_enabled_ui(config.web_details, |ui| {
            ui.checkbox(&mut config.favicon, "Recognise the page's icon")
                .on_hover_text(
                    "Downloads the small icon a web page shows in browser tabs (100 KB at \
                     most, from the same device only) and compares it with icons of known \
                     products.",
                );
        });
        ui.checkbox(
            &mut config.certificates,
            "Read security certificates (HTTPS and other encrypted ports)",
        )
        .on_hover_text(
            "Shows who a certificate is for, who issued it, when it expires and how strong \
             it is, and warns about expired or weak ones. Any certificate is accepted for \
             reading; nothing is sent over the connection.",
        );
    });

    sub(ui, "Asking smart devices");
    ui.add(
        egui::Label::new(widgets::small(
            "Many smart devices have a small information page that anyone on your network \
             can read without a password. Wiresight reads it only when there is a sign the \
             device is that kind: its name, maker, what it announces, or an open port. \
             Nothing on the device is changed.",
        ))
        .wrap(),
    );
    ui.checkbox(
        &mut config.smart_devices,
        "Ask smart devices for their model, firmware and name",
    );
    ui.add_enabled_ui(config.smart_devices, |ui| {
        ui.indent("ask-brands", |ui| {
            for api in Api::ALL {
                ui.checkbox(config.brands.get_mut(api), api.label())
                    .on_hover_text(api.explain());
            }
        });
    });
    field(ui, "Wait at most", |ui| {
        ui.add(
            egui::DragValue::new(&mut config.timeout_ms)
                .range(500..=10_000)
                .speed(50)
                .suffix(" ms"),
        );
        ui.label(widgets::small("per question or web page"));
    });
}

/// "1 Jan 2034" in local time.
fn date(unix: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    if unix <= 0 {
        return "unknown".into();
    }
    let at = unix as u64;
    let local = qtime::local(at, qtime::offset_at(at));
    format!(
        "{} {} {}",
        local.day,
        MONTHS[(local.month as usize + 11) % 12],
        local.year
    )
}

fn grid_line(ui: &mut Ui, label: &str, value: RichText) {
    ui.label(widgets::muted(label));
    ui.add(egui::Label::new(value).wrap());
    ui.end_row();
}

fn flag_color(flag: CertFlag) -> egui::Color32 {
    match flag {
        CertFlag::Expired | CertFlag::WeakKey | CertFlag::Md5 => theme::alert(),
        _ => theme::warning(),
    }
}

impl App {
    /// "From the device itself" and "Web pages and certificates", for the
    /// device detail.
    pub(crate) fn asked_detail(&mut self, ui: &mut Ui, entry: &DeviceView) {
        let d = &entry.device;
        let serials = self.prefs.discovery.identity.serials;
        let now = App::wall_clock();
        if !d.asked.reports.is_empty() {
            widgets::caption(ui, "From the device itself");
            for report in &d.asked.reports {
                report_section(ui, &d.key, report, serials, now);
            }
            ui.add_space(10.0);
        }
        let web: Vec<(u16, &PortDetail)> = d
            .ports
            .iter()
            .filter(|(_, p)| p.detail.http.is_some() || p.detail.cert.is_some())
            .map(|(port, p)| (*port, &p.detail))
            .take(12)
            .collect();
        if !web.is_empty() {
            widgets::caption(ui, "Web pages and certificates");
            for (port, detail) in web {
                port_section(ui, &d.key, port, detail, now);
            }
            ui.add_space(10.0);
        }
    }
}

fn report_section(ui: &mut Ui, key: &str, r: &ApiReport, serials: SerialDisplay, now: u64) {
    let source = r.kind().map_or("Other", Api::label);
    ui.horizontal(|ui| {
        ui.label(widgets::strong(source).size(13.0));
        ui.label(widgets::small(if r.kind() == Some(Api::EspHome) {
            format!("announced, {}", ago(now, r.at))
        } else {
            format!("asked {}", ago(now, r.at))
        }));
    });
    egui::Grid::new(("asked", key, r.api.as_str()))
        .num_columns(2)
        .spacing([16.0, 4.0])
        .show(ui, |ui| {
            if let Some(name) = &r.name {
                grid_line(ui, "Name", RichText::new(name.as_str()));
            }
            if let Some(product) = r.product() {
                grid_line(ui, "Model", RichText::new(product));
            }
            if let Some(firmware) = &r.firmware {
                grid_line(ui, "Firmware", RichText::new(firmware.as_str()));
            }
            if let Some(state) = &r.state {
                grid_line(ui, "Status", RichText::new(state.as_str()));
            }
            for (label, value) in &r.extra {
                let text = RichText::new(value.as_str());
                let text = if value.starts_with("Not set") {
                    text.color(theme::warning())
                } else {
                    text
                };
                grid_line(ui, label, text);
            }
            if let Some(serial) = &r.serial
                && serials != SerialDisplay::Hidden
            {
                ui.label(widgets::muted("Serial number"));
                serial_value(ui, &format!("{key}/{}", r.api), serial, serials);
                ui.end_row();
            }
        });
    ui.add_space(4.0);
}

fn port_section(ui: &mut Ui, key: &str, port: u16, detail: &PortDetail, now: u64) {
    let heading = match (detail.tls, detail.http.is_some()) {
        (true, true) => format!("Port {port} · encrypted web page (HTTPS)"),
        (false, true) => format!("Port {port} · web page"),
        (true, false) => format!("Port {port} · encrypted (TLS)"),
        (false, false) => format!("Port {port}"),
    };
    ui.label(widgets::strong(heading).size(13.0));
    if let Some(cert) = &detail.cert {
        for flag in cert.flags(now as i64) {
            ui.label(RichText::new(flag.label()).color(flag_color(flag)))
                .on_hover_text(flag.explain());
        }
    }
    egui::Grid::new(("web", key, port))
        .num_columns(2)
        .spacing([16.0, 4.0])
        .show(ui, |ui| {
            if let Some(http) = &detail.http {
                if let Some(title) = &http.title {
                    grid_line(ui, "Page title", RichText::new(title.as_str()));
                }
                if let Some(server) = &http.server {
                    grid_line(ui, "Server", RichText::new(server.as_str()));
                }
                if let Some(by) = &http.powered_by {
                    grid_line(ui, "Runs on", RichText::new(by.as_str()));
                }
                let answer = match http.status {
                    200 => None,
                    301 | 302 | 303 | 307 | 308 => Some("sends visitors to another page"),
                    401 | 403 => Some("needs a login"),
                    404 => Some("no page at this address"),
                    _ => Some(""),
                };
                if let Some(what) = answer {
                    let text = if what.is_empty() {
                        format!("HTTP {}", http.status)
                    } else {
                        format!("HTTP {}: {what}", http.status)
                    };
                    grid_line(ui, "Answer", widgets::muted(text));
                }
                if let Some(icon) = &http.favicon {
                    let what = icon
                        .product
                        .clone()
                        .unwrap_or_else(|| "Not a product Wiresight knows".into());
                    ui.label(widgets::muted("Page icon"));
                    ui.label(RichText::new(what)).on_hover_text(format!(
                        "{} bytes\nShodan hash {}\nSHA-256 {}",
                        icon.bytes, icon.mmh3, icon.sha256
                    ));
                    ui.end_row();
                }
            }
            if let Some(cert) = &detail.cert {
                cert_lines(ui, cert);
            }
        });
    ui.add_space(4.0);
}

fn cert_lines(ui: &mut Ui, c: &CertInfo) {
    let subject = match (&c.subject_cn, &c.subject_org) {
        (Some(cn), Some(org)) => format!("{cn} ({org})"),
        (Some(cn), None) => cn.clone(),
        (None, Some(org)) => org.clone(),
        (None, None) => "No name".into(),
    };
    grid_line(ui, "Certificate for", RichText::new(subject));
    let others: Vec<&str> = c
        .sans
        .iter()
        .map(String::as_str)
        .filter(|s| Some(*s) != c.subject_cn.as_deref())
        .take(6)
        .collect();
    if !others.is_empty() {
        let more = c.sans.len().saturating_sub(others.len() + 1);
        let text = if more > 0 {
            format!("{} and {more} more", others.join(", "))
        } else {
            others.join(", ")
        };
        grid_line(ui, "Also valid for", RichText::new(text));
    }
    let issuer = if c.self_signed {
        widgets::muted("Itself (self-signed, as most home devices are)")
    } else {
        RichText::new(c.issuer.clone().unwrap_or_else(|| "Unknown".into()))
    };
    grid_line(ui, "Issued by", issuer);
    grid_line(
        ui,
        "Valid",
        RichText::new(format!("{} to {}", date(c.not_before), date(c.not_after))),
    );
    grid_line(ui, "Key", RichText::new(c.key()));
    grid_line(ui, "Signature", RichText::new(c.signature.as_str()));
}
