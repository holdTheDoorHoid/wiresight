//! Computer details (Windows file sharing, remote login, Remote Desktop,
//! SNMP) and the operating system guess: their part of the device detail,
//! and their settings in Settings › Network scan.

use eframe::egui::{self, Id, RichText, Ui};
use wiresight_collect::discovery::DeviceView;
use wiresight_collect::discovery::computer::{
    ComputerConfig, ComputerDetails, MAX_COMMUNITIES, MAX_COMMUNITY,
};
use wiresight_collect::discovery::protocols::ntlm::NtlmInfo;
use wiresight_collect::discovery::snmp;

use super::{ago, field, notice, sub};
use crate::theme;
use crate::widgets;

/// Settings for computer details, the operating system guess and SNMP.
pub(crate) fn computer_settings(ui: &mut Ui, config: &mut ComputerConfig) {
    sub(ui, "Computer details");
    ui.add(
        egui::Label::new(widgets::small(
            "After a port scan, Wiresight can ask computers and file servers about \
             themselves. It never logs in, never sends a password and never changes \
             anything.",
        ))
        .wrap(),
    );
    ui.checkbox(
        &mut config.smb,
        "Ask Windows file sharing for the computer name and Windows version (SMB)",
    )
    .on_hover_text(
        "Starts a file sharing connection on port 445 and stops before logging in. No user \
         name or password is sent.",
    );
    ui.indent("smb1", |ui| {
        ui.add_enabled(
            config.smb,
            egui::Checkbox::new(
                &mut config.smb1_check,
                "Also check whether the old, unsafe SMB version 1 is still switched on",
            ),
        )
        .on_hover_text(
            "SMB version 1 is decades old and was used by the WannaCry ransomware. A device \
             that still accepts it is worth updating.",
        );
    });
    ui.checkbox(
        &mut config.ssh,
        "Read what remote login (SSH) servers say about themselves",
    )
    .on_hover_text(
        "SSH servers announce their software and often their system, such as \
         \u{201c}OpenSSH 9.6 Ubuntu\u{201d}. Wiresight only reads that line.",
    );
    ui.checkbox(
        &mut config.rdp,
        "Check whether Remote Desktop asks who you are before showing its login screen",
    )
    .on_hover_text(
        "Remote Desktop should require Network Level Authentication, so strangers cannot \
         reach the Windows login screen.",
    );
    ui.indent("rdp-details", |ui| {
        ui.add_enabled(
            config.rdp,
            egui::Checkbox::new(
                &mut config.rdp_details,
                "Also read its computer name and Windows version",
            ),
        )
        .on_hover_text("Stops before logging in. No user name or password is sent.");
    });
    ui.checkbox(&mut config.os_guess, "Guess each device's operating system")
        .on_hover_text(
            "From how its ping replies look and from what the checks above find. A guess, not \
         a certainty.",
        );

    sub(ui, "SNMP");
    ui.add(
        egui::Label::new(widgets::small(
            "Printers, NAS boxes and network equipment can describe themselves over SNMP: \
             their model, name, location and how long they have been running. Asking means \
             sending a \u{201c}community string\u{201d}, which works like a shared password. \
             Wiresight only sends the ones you enter below, to devices on your own network, \
             and never tries others. That is why this is off unless you turn it on.",
        ))
        .wrap(),
    );
    ui.checkbox(
        &mut config.snmp,
        "Ask devices over SNMP, sending the community strings below",
    );
    ui.add_enabled_ui(config.snmp, |ui| {
        let show_id = Id::unique("snmp-show-communities");
        let mut show = ui.data(|d| d.get_temp::<bool>(show_id)).unwrap_or(false);
        let mut remove = None;
        for (i, community) in config.snmp_communities.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(community)
                        .hint_text("public")
                        .password(!show)
                        .char_limit(MAX_COMMUNITY)
                        .desired_width(180.0),
                );
                if ui.small_button("Remove").clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = remove {
            config.snmp_communities.remove(i);
        }
        ui.horizontal(|ui| {
            if config.snmp_communities.len() < MAX_COMMUNITIES
                && ui.button("Add a community string").clicked()
            {
                let suggestion = if config.snmp_communities.is_empty() {
                    "public"
                } else {
                    ""
                };
                config.snmp_communities.push(suggestion.into());
            }
            if ui.checkbox(&mut show, "Show").changed() {
                ui.data_mut(|d| d.insert_temp(show_id, show));
            }
        });
        ui.label(widgets::small(
            "Most devices use \u{201c}public\u{201d} unless someone changed it. They are \
             tried in this order until one gets an answer.",
        ));
        field(ui, "Wait for an answer", |ui| {
            ui.add(
                egui::DragValue::new(&mut config.snmp_timeout_ms)
                    .range(100..=10_000)
                    .suffix(" ms"),
            );
        });
        field(ui, "Ask again when there is no answer", |ui| {
            ui.add(
                egui::DragValue::new(&mut config.snmp_retries)
                    .range(0..=5)
                    .suffix(" times"),
            );
        });
        ui.checkbox(
            &mut config.snmp_extras,
            "Also ask printers for their model, and devices for their main hardware",
        );
    });
}

fn grid_line(ui: &mut Ui, label: &str, value: RichText) {
    ui.label(widgets::muted(label));
    ui.add(egui::Label::new(value).wrap());
    ui.end_row();
}

/// The best NTLM challenge: from file sharing, else Remote Desktop.
fn challenge(c: &ComputerDetails) -> Option<&NtlmInfo> {
    c.smb
        .as_ref()
        .and_then(|s| s.challenge.as_ref())
        .or_else(|| c.rdp.as_ref().and_then(|r| r.challenge.as_ref()))
}

/// "3 minutes ahead of this PC", when the clocks differ by more than two
/// minutes.
fn clock_gap(server: u64, read_at: u64) -> Option<String> {
    let (gap, way) = if server > read_at {
        (server - read_at, "ahead of")
    } else {
        (read_at - server, "behind")
    };
    (gap > 120).then(|| {
        let mins = gap / 60;
        if mins < 120 {
            format!("{mins} minutes {way} this PC")
        } else {
            format!("{} hours {way} this PC", mins / 60)
        }
    })
}

/// The "Computer details" part of the device detail: the operating
/// system guess and what the device said about itself.
pub(crate) fn computer_detail(ui: &mut Ui, entry: &DeviceView, now: u64) {
    let c = &entry.device.computer;
    if c.os.is_none() && c.is_empty() {
        return;
    }
    widgets::caption(ui, "Computer details");

    if c.smb.as_ref().is_some_and(|s| s.smb1 == Some(true)) {
        notice(
            ui,
            theme::warning(),
            "Old file sharing (SMB version 1) is switched on",
            "SMB version 1 is decades old and has well-known security holes; the WannaCry \
             ransomware spread through it. Unless something on your network still needs it, \
             turn it off on this device or update it.",
        );
        ui.add_space(6.0);
    }
    if c.rdp
        .as_ref()
        .is_some_and(|r| r.nla_required == Some(false))
    {
        notice(
            ui,
            theme::warning(),
            "Remote Desktop shows its login screen to anyone",
            "It does not require Network Level Authentication, so anyone on the network can \
             reach the Windows login screen and try passwords. Turn on \u{201c}Require \
             computers to use Network Level Authentication\u{201d} in its Remote Desktop \
             settings.",
        );
        ui.add_space(6.0);
    }

    if let Some(os) = &c.os {
        ui.horizontal(|ui| {
            ui.label(widgets::muted("Operating system (guess)"));
            ui.label(RichText::new(os.describe()).color(theme::text()));
        });
        for reason in os.reasons.iter().take(5) {
            ui.add(egui::Label::new(widgets::small(format!("• {reason}"))).wrap());
        }
        ui.add_space(4.0);
    }

    egui::Grid::new("computer-details")
        .num_columns(2)
        .spacing([16.0, 5.0])
        .show(ui, |ui| {
            if let Some(ch) = challenge(c) {
                if let Some(name) = &ch.computer {
                    grid_line(ui, "Computer name", RichText::new(name.as_str()));
                }
                if ch.in_domain() {
                    if let Some(domain) = &ch.dns_domain {
                        grid_line(ui, "Windows domain", RichText::new(domain.as_str()));
                    }
                } else if let Some(group) = ch.domain.as_ref().filter(|d| {
                    ch.computer
                        .as_ref()
                        .is_none_or(|n| !n.eq_ignore_ascii_case(d))
                }) {
                    grid_line(ui, "Workgroup or domain", RichText::new(group.as_str()));
                }
                if let Some(dns) = ch.dns_computer.as_ref().filter(|d| d.contains('.')) {
                    grid_line(ui, "Full name", RichText::new(dns.as_str()).monospace());
                }
                match (ch.windows(), ch.version_text()) {
                    (Some(release), Some(version)) => grid_line(
                        ui,
                        "Windows version",
                        RichText::new(format!("{release} ({version})")),
                    ),
                    (None, _) if ch.non_windows_version() => grid_line(
                        ui,
                        "System",
                        widgets::muted("Not Windows (Samba or similar)"),
                    ),
                    _ => {}
                }
                if let Some(gap) = ch.server_time.and_then(|t| {
                    let read_at = c.smb.as_ref().map_or(now, |s| s.at).max(1);
                    clock_gap(t, read_at)
                }) {
                    grid_line(ui, "Its clock", RichText::new(gap).color(theme::warning()));
                }
            }
            if let Some(smb) = &c.smb {
                let mut parts: Vec<String> = Vec::new();
                if let Some(d) = &smb.dialect {
                    parts.push(format!("SMB {d}"));
                }
                parts.push(if smb.signing_required {
                    "signing required".into()
                } else {
                    "signing not required".into()
                });
                match smb.smb1 {
                    Some(true) => parts.push("SMB 1 on".into()),
                    Some(false) => parts.push("SMB 1 off".into()),
                    None => {}
                }
                grid_line(ui, "File sharing", RichText::new(parts.join(" · ")));
            }
            if let Some(ssh) = &c.ssh {
                let version = ssh.version.as_deref().unwrap_or("");
                let comment = ssh.comment.as_deref().unwrap_or("");
                let text = format!("{} {version} {comment}", ssh.software);
                grid_line(
                    ui,
                    "Remote login (SSH)",
                    RichText::new(text.split_whitespace().collect::<Vec<_>>().join(" ")),
                );
                if let Some(os) = &ssh.os {
                    grid_line(ui, "SSH points to", RichText::new(os.as_str()));
                }
            }
            if let Some(rdp) = &c.rdp {
                let text = match (&rdp.security, &rdp.refused) {
                    (Some(s), _) => s.clone(),
                    (None, Some(r)) => r.clone(),
                    (None, None) => "Answers".into(),
                };
                grid_line(ui, "Remote Desktop", RichText::new(text));
                match rdp.nla_required {
                    Some(true) => grid_line(
                        ui,
                        "Login first",
                        RichText::new("Required (Network Level Authentication)").color(theme::ok()),
                    ),
                    Some(false) => grid_line(
                        ui,
                        "Login first",
                        RichText::new("Not required").color(theme::warning()),
                    ),
                    None => {}
                }
            }
            if let Some(s) = &c.snmp {
                if let Some(descr) = &s.descr {
                    grid_line(ui, "Describes itself", RichText::new(descr.as_str()));
                }
                if let Some(name) = &s.name {
                    grid_line(ui, "SNMP name", RichText::new(name.as_str()));
                }
                if let Some(ticks) = s.uptime {
                    // Running since it was asked, too.
                    let since = now.saturating_sub(s.at).min(u64::from(u32::MAX) / 100);
                    let total = u64::from(ticks).saturating_add(since * 100);
                    let total = u32::try_from(total).unwrap_or(u32::MAX);
                    grid_line(ui, "Up for", RichText::new(snmp::uptime_text(total)));
                }
                if let Some(model) = &s.printer {
                    grid_line(ui, "Printer model", RichText::new(model.as_str()));
                }
                if let Some(hw) = &s.hr_device {
                    grid_line(ui, "Hardware", RichText::new(hw.as_str()));
                }
                if let Some(location) = &s.location {
                    grid_line(ui, "Location", RichText::new(location.as_str()));
                }
                if let Some(contact) = &s.contact {
                    grid_line(ui, "Contact", RichText::new(contact.as_str()));
                }
                if let Some(oid) = &s.object_id {
                    let text = match s.maker() {
                        Some(maker) => format!("{maker} ({oid})"),
                        None => oid.clone(),
                    };
                    grid_line(ui, "SNMP identity", widgets::muted(text));
                }
            }
        });
    let read = [
        c.smb.as_ref().map(|s| s.at),
        c.ssh.as_ref().map(|s| s.at),
        c.rdp.as_ref().map(|s| s.at),
        c.snmp.as_ref().map(|s| s.at),
    ]
    .into_iter()
    .flatten()
    .max();
    if let Some(at) = read {
        ui.label(widgets::small(format!(
            "Read {} during a port scan, without logging in.",
            ago(now, at)
        )));
    }
    ui.add_space(10.0);
}
