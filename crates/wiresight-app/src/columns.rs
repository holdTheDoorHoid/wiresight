//! The columns the Processes and Connections tables can show.

use serde::{Deserialize, Serialize};

/// A table column the user can show, hide and sort by.
pub trait TableColumn: Copy + PartialEq + 'static {
    const ALL: &'static [Self];
    fn label(self) -> &'static str;
    /// Text in the table heading; the full label is in the column menu.
    fn heading(self) -> &'static str {
        self.label()
    }
    fn describe(self) -> &'static str;
    fn width(self) -> f32;
    /// Numbers are right-aligned and sort largest first on the first click.
    fn numeric(self) -> bool;
    /// Needs the traffic measurement, which needs administrator rights.
    fn needs_traffic(self) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProcCol {
    Status,
    Name,
    Pid,
    ParentPid,
    Publisher,
    Cpu,
    Memory,
    PrivateBytes,
    Threads,
    Handles,
    DiskRead,
    DiskWrite,
    Gpu,
    GpuMemory,
    NetDown,
    NetUp,
    NetRate,
    TotalDown,
    TotalUp,
    NetTotal,
    Connections,
    Listening,
    Sockets,
    User,
    Session,
    Running,
    Services,
    Path,
    VirusTotal,
}

impl ProcCol {
    pub const DEFAULT: [ProcCol; 11] = [
        ProcCol::Status,
        ProcCol::Name,
        ProcCol::Pid,
        ProcCol::Publisher,
        ProcCol::Cpu,
        ProcCol::Memory,
        ProcCol::NetDown,
        ProcCol::NetUp,
        ProcCol::NetTotal,
        ProcCol::Connections,
        ProcCol::User,
    ];
}

impl TableColumn for ProcCol {
    const ALL: &'static [ProcCol] = &[
        ProcCol::Status,
        ProcCol::Name,
        ProcCol::Pid,
        ProcCol::ParentPid,
        ProcCol::Publisher,
        ProcCol::Cpu,
        ProcCol::Memory,
        ProcCol::PrivateBytes,
        ProcCol::Threads,
        ProcCol::Handles,
        ProcCol::DiskRead,
        ProcCol::DiskWrite,
        ProcCol::Gpu,
        ProcCol::GpuMemory,
        ProcCol::NetDown,
        ProcCol::NetUp,
        ProcCol::NetRate,
        ProcCol::TotalDown,
        ProcCol::TotalUp,
        ProcCol::NetTotal,
        ProcCol::Connections,
        ProcCol::Listening,
        ProcCol::Sockets,
        ProcCol::User,
        ProcCol::Session,
        ProcCol::Running,
        ProcCol::Services,
        ProcCol::Path,
        ProcCol::VirusTotal,
    ];

    fn label(self) -> &'static str {
        match self {
            ProcCol::Status => "Status",
            ProcCol::Name => "Name",
            ProcCol::Pid => "PID",
            ProcCol::ParentPid => "Parent",
            ProcCol::Publisher => "Publisher",
            ProcCol::Cpu => "CPU %",
            ProcCol::Memory => "Memory",
            ProcCol::PrivateBytes => "Private",
            ProcCol::Threads => "Threads",
            ProcCol::Handles => "Handles",
            ProcCol::DiskRead => "Disk read",
            ProcCol::DiskWrite => "Disk write",
            ProcCol::Gpu => "GPU %",
            ProcCol::GpuMemory => "GPU memory",
            ProcCol::NetDown => "Down",
            ProcCol::NetUp => "Up",
            ProcCol::NetRate => "Network",
            ProcCol::TotalDown => "Total down",
            ProcCol::TotalUp => "Total up",
            ProcCol::NetTotal => "Total",
            ProcCol::Connections => "Conns",
            ProcCol::Listening => "Open ports",
            ProcCol::Sockets => "Sockets",
            ProcCol::User => "User",
            ProcCol::Session => "Session",
            ProcCol::Running => "Running for",
            ProcCol::Services => "Services",
            ProcCol::Path => "Path",
            ProcCol::VirusTotal => "VirusTotal",
        }
    }

    fn heading(self) -> &'static str {
        match self {
            ProcCol::Status => "",
            other => other.label(),
        }
    }

    fn describe(self) -> &'static str {
        match self {
            ProcCol::Status => "Coloured dot when a finding needs attention",
            ProcCol::Name => "Program file name",
            ProcCol::Pid => "Process ID",
            ProcCol::ParentPid => "ID of the process that started this one",
            ProcCol::Publisher => "Who signed the program file",
            ProcCol::Cpu => "Share of total CPU right now",
            ProcCol::Memory => "Physical memory in use (working set)",
            ProcCol::PrivateBytes => "Memory committed to this process alone",
            ProcCol::Threads => "Threads",
            ProcCol::Handles => "Open handles",
            ProcCol::DiskRead => "File and device reads per second",
            ProcCol::DiskWrite => "File and device writes per second",
            ProcCol::Gpu => {
                "Use of the graphics engine this process keeps busiest, as in Task Manager"
            }
            ProcCol::GpuMemory => "Dedicated graphics memory the process holds",
            ProcCol::NetDown => "Network download rate right now",
            ProcCol::NetUp => "Network upload rate right now",
            ProcCol::NetRate => "Download plus upload rate right now",
            ProcCol::TotalDown => "Downloaded since Wiresight started",
            ProcCol::TotalUp => "Uploaded since Wiresight started",
            ProcCol::NetTotal => "Downloaded plus uploaded since Wiresight started",
            ProcCol::Connections => "Established connections to other machines",
            ProcCol::Listening => "Ports open for incoming connections",
            ProcCol::Sockets => "All TCP and UDP sockets",
            ProcCol::User => "Account the process runs as",
            ProcCol::Session => "Windows session (0 is services)",
            ProcCol::Running => "Time since the process started",
            ProcCol::Services => "Windows services hosted in this process",
            ProcCol::Path => "Full path of the program file",
            ProcCol::VirusTotal => "Engines flagging the file on VirusTotal",
        }
    }

    fn width(self) -> f32 {
        match self {
            ProcCol::Status => 26.0,
            ProcCol::Name => 200.0,
            ProcCol::Pid | ProcCol::ParentPid | ProcCol::Session => 62.0,
            ProcCol::Publisher => 190.0,
            ProcCol::Cpu | ProcCol::Gpu => 58.0,
            ProcCol::GpuMemory => 92.0,
            ProcCol::Threads | ProcCol::Handles | ProcCol::Sockets => 68.0,
            ProcCol::Connections => 60.0,
            ProcCol::Listening => 80.0,
            ProcCol::User => 120.0,
            ProcCol::Running => 96.0,
            ProcCol::Services => 220.0,
            ProcCol::Path => 320.0,
            ProcCol::VirusTotal => 90.0,
            _ => 84.0,
        }
    }

    fn numeric(self) -> bool {
        !matches!(
            self,
            ProcCol::Status
                | ProcCol::Name
                | ProcCol::Publisher
                | ProcCol::User
                | ProcCol::Services
                | ProcCol::Path
        )
    }

    fn needs_traffic(self) -> bool {
        matches!(
            self,
            ProcCol::NetDown
                | ProcCol::NetUp
                | ProcCol::NetRate
                | ProcCol::TotalDown
                | ProcCol::TotalUp
                | ProcCol::NetTotal
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConnCol {
    Program,
    Pid,
    Protocol,
    State,
    LocalAddress,
    LocalPort,
    RemoteAddress,
    RemotePort,
    Host,
    Reach,
    Country,
    Place,
    Org,
    Asn,
    Down,
    Up,
    TotalDown,
    TotalUp,
    Age,
    Services,
    Publisher,
    Path,
    ThreatList,
}

impl ConnCol {
    pub const DEFAULT: [ConnCol; 12] = [
        ConnCol::Program,
        ConnCol::Protocol,
        ConnCol::State,
        ConnCol::Host,
        ConnCol::RemoteAddress,
        ConnCol::RemotePort,
        ConnCol::Reach,
        ConnCol::Country,
        ConnCol::Org,
        ConnCol::Down,
        ConnCol::Up,
        ConnCol::Age,
    ];
}

impl TableColumn for ConnCol {
    const ALL: &'static [ConnCol] = &[
        ConnCol::Program,
        ConnCol::Pid,
        ConnCol::Protocol,
        ConnCol::State,
        ConnCol::LocalAddress,
        ConnCol::LocalPort,
        ConnCol::RemoteAddress,
        ConnCol::RemotePort,
        ConnCol::Host,
        ConnCol::Reach,
        ConnCol::Country,
        ConnCol::Place,
        ConnCol::Org,
        ConnCol::Asn,
        ConnCol::ThreatList,
        ConnCol::Down,
        ConnCol::Up,
        ConnCol::TotalDown,
        ConnCol::TotalUp,
        ConnCol::Age,
        ConnCol::Services,
        ConnCol::Publisher,
        ConnCol::Path,
    ];

    fn label(self) -> &'static str {
        match self {
            ConnCol::Program => "Program",
            ConnCol::Pid => "PID",
            ConnCol::Protocol => "Type",
            ConnCol::State => "State",
            ConnCol::LocalAddress => "Local address",
            ConnCol::LocalPort => "Local port",
            ConnCol::RemoteAddress => "Remote address",
            ConnCol::RemotePort => "Remote port",
            ConnCol::Host => "Host name",
            ConnCol::Reach => "Reach",
            ConnCol::Country => "Country",
            ConnCol::Place => "City / region",
            ConnCol::Org => "ISP / organisation",
            ConnCol::Asn => "ASN",
            ConnCol::Down => "Down",
            ConnCol::Up => "Up",
            ConnCol::TotalDown => "Total down",
            ConnCol::TotalUp => "Total up",
            ConnCol::Age => "Age",
            ConnCol::Services => "Services",
            ConnCol::Publisher => "Publisher",
            ConnCol::Path => "Path",
            ConnCol::ThreatList => "Threat list",
        }
    }

    fn describe(self) -> &'static str {
        match self {
            ConnCol::Program => "Program that owns the socket",
            ConnCol::Pid => "Process ID",
            ConnCol::Protocol => "TCP or UDP",
            ConnCol::State => "TCP connection state",
            ConnCol::LocalAddress => "Address on this PC",
            ConnCol::LocalPort => "Port on this PC",
            ConnCol::RemoteAddress => "Address of the other end",
            ConnCol::RemotePort => "Port of the other end",
            ConnCol::Host => "Name of the other end, when known",
            ConnCol::Reach => "This PC, the local network, or the internet",
            ConnCol::Country => "Country of the other end (offline database)",
            ConnCol::Place => "City and region of the other end (offline database)",
            ConnCol::Org => "Internet provider or company running the other end's network",
            ConnCol::Asn => "Autonomous system number of the other end's network",
            ConnCol::Down => "Download rate on this connection",
            ConnCol::Up => "Upload rate on this connection",
            ConnCol::TotalDown => "Downloaded on this connection",
            ConnCol::TotalUp => "Uploaded on this connection",
            ConnCol::Age => "Time since Wiresight first saw the socket",
            ConnCol::Services => "Windows services in the owning process",
            ConnCol::Publisher => "Who signed the owning program",
            ConnCol::Path => "Full path of the owning program",
            ConnCol::ThreatList => {
                "Threat lists that name the other end's address or host name (Firewall › Threat \
                 lists)"
            }
        }
    }

    fn width(self) -> f32 {
        match self {
            ConnCol::Program => 170.0,
            ConnCol::Pid | ConnCol::LocalPort | ConnCol::RemotePort => 70.0,
            ConnCol::Protocol => 44.0,
            ConnCol::State => 90.0,
            ConnCol::LocalAddress | ConnCol::RemoteAddress => 150.0,
            ConnCol::Host => 200.0,
            ConnCol::Reach => 100.0,
            ConnCol::Country => 120.0,
            ConnCol::Place => 160.0,
            ConnCol::Org => 190.0,
            ConnCol::Asn => 76.0,
            ConnCol::Age => 70.0,
            ConnCol::Services => 200.0,
            ConnCol::Publisher => 170.0,
            ConnCol::Path => 300.0,
            ConnCol::ThreatList => 150.0,
            _ => 84.0,
        }
    }

    fn numeric(self) -> bool {
        matches!(
            self,
            ConnCol::Pid
                | ConnCol::LocalPort
                | ConnCol::RemotePort
                | ConnCol::Down
                | ConnCol::Up
                | ConnCol::TotalDown
                | ConnCol::TotalUp
                | ConnCol::Age
                | ConnCol::Asn
        )
    }

    fn needs_traffic(self) -> bool {
        matches!(
            self,
            ConnCol::Down | ConnCol::Up | ConnCol::TotalDown | ConnCol::TotalUp
        )
    }
}

/// Columns of the usage-over-time table. All are always shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UsageCol {
    Program,
    Pattern,
    Trend,
    Down,
    Up,
    Total,
    Share,
    Average,
    Peak,
    Active,
}

impl TableColumn for UsageCol {
    const ALL: &'static [UsageCol] = &[
        UsageCol::Program,
        UsageCol::Pattern,
        UsageCol::Trend,
        UsageCol::Down,
        UsageCol::Up,
        UsageCol::Total,
        UsageCol::Share,
        UsageCol::Average,
        UsageCol::Peak,
        UsageCol::Active,
    ];

    fn label(self) -> &'static str {
        match self {
            UsageCol::Program => "Program",
            UsageCol::Pattern => "Pattern",
            UsageCol::Trend => "Over time",
            UsageCol::Down => "Downloaded",
            UsageCol::Up => "Uploaded",
            UsageCol::Total => "Total",
            UsageCol::Share => "Share",
            UsageCol::Average => "Average",
            UsageCol::Peak => "Peak",
            UsageCol::Active => "Busy",
        }
    }

    fn describe(self) -> &'static str {
        match self {
            UsageCol::Program => "Program, combining all its processes",
            UsageCol::Pattern => "Steady hog, intermittent, short bursts, or quiet",
            UsageCol::Trend => "Download (teal) and upload (purple) across the window",
            UsageCol::Down => "Downloaded in the window",
            UsageCol::Up => "Uploaded in the window",
            UsageCol::Total => "Downloaded plus uploaded in the window",
            UsageCol::Share => "Share of all measured traffic in the window",
            UsageCol::Average => "Average rate across the window",
            UsageCol::Peak => "Busiest moment in the window",
            UsageCol::Active => "Share of the window spent moving more than 2 KB/s",
        }
    }

    fn width(self) -> f32 {
        match self {
            UsageCol::Program => 190.0,
            UsageCol::Pattern => 104.0,
            UsageCol::Trend => 170.0,
            UsageCol::Share | UsageCol::Active => 64.0,
            _ => 90.0,
        }
    }

    fn numeric(self) -> bool {
        !matches!(self, UsageCol::Program | UsageCol::Pattern)
    }
}

/// Show or hide `col`, keeping the table's own column order.
pub fn toggle<C: TableColumn>(visible: &mut Vec<C>, col: C, show: bool) {
    let present = visible.contains(&col);
    if show && !present {
        let rank = |c: &C| C::ALL.iter().position(|x| x == c).unwrap_or(usize::MAX);
        let at = visible
            .iter()
            .position(|c| rank(c) > rank(&col))
            .unwrap_or(visible.len());
        visible.insert(at, col);
    } else if !show && present {
        visible.retain(|c| *c != col);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggling_keeps_table_order() {
        let mut cols = vec![ProcCol::Name, ProcCol::Memory];
        toggle(&mut cols, ProcCol::Pid, true);
        toggle(&mut cols, ProcCol::Path, true);
        assert_eq!(
            cols,
            vec![ProcCol::Name, ProcCol::Pid, ProcCol::Memory, ProcCol::Path]
        );
        toggle(&mut cols, ProcCol::Memory, false);
        assert_eq!(cols, vec![ProcCol::Name, ProcCol::Pid, ProcCol::Path]);
    }
}
