//! Writing alerts to the Windows Application event log.
//!
//! The source name "Wiresight" is not registered in the registry (that would
//! need administrator rights and a message file), so Event Viewer shows each
//! entry with a "description cannot be found" preface followed by the text.

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE,
    RegisterEventSourceW, ReportEventW,
};
use windows::core::{PCWSTR, w};

use crate::Error;
use crate::wide::to_wide;

/// Longest message written; the event log limits one string to 31,839
/// characters.
const MAX_CHARS: usize = 8_000;

/// How serious an event-log entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventLevel {
    Information,
    Warning,
    Error,
}

/// An open handle to the Application log, under the source "Wiresight".
#[derive(Debug)]
pub struct EventLog(HANDLE);

impl EventLog {
    pub fn open() -> Result<Self, Error> {
        // SAFETY: a null server name means this computer; the source name is
        // a static NUL-terminated string.
        let handle = unsafe { RegisterEventSourceW(PCWSTR::null(), w!("Wiresight")) }
            .map_err(|e| Error::Os(e.message()))?;
        Ok(EventLog(handle))
    }

    /// Write one entry. `id` shows as the Event ID.
    pub fn write(&self, level: EventLevel, id: u32, text: &str) -> Result<(), Error> {
        let mut text: String = text
            .chars()
            .filter(|c| *c != '\0')
            .take(MAX_CHARS)
            .collect();
        if text.is_empty() {
            text.push(' ');
        }
        let wide = to_wide(text.as_ref())?;
        let kind = match level {
            EventLevel::Information => EVENTLOG_INFORMATION_TYPE,
            EventLevel::Warning => EVENTLOG_WARNING_TYPE,
            EventLevel::Error => EVENTLOG_ERROR_TYPE,
        };
        let strings = [PCWSTR(wide.as_ptr())];
        // SAFETY: the handle is open; `strings` holds one NUL-terminated
        // string that outlives the call; no raw data is attached.
        unsafe { ReportEventW(self.0, kind, 0, id, None, 0, Some(&strings), None) }
            .map_err(|e| Error::Os(e.message()))
    }
}

impl Drop for EventLog {
    fn drop(&mut self) {
        // SAFETY: the handle came from RegisterEventSourceW and is closed
        // once.
        let _ = unsafe { DeregisterEventSource(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_the_application_log() {
        // Opening a source never needs administrator rights.
        let log = EventLog::open().expect("open");
        drop(log);
    }
}
