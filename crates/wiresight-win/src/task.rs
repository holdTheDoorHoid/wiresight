//! Starting Wiresight with administrator rights at sign-in, through a
//! Windows scheduled task. The per-user Run key cannot start a program with
//! administrator rights without a consent prompt; a task registered by an
//! administrator with "run with highest privileges" can.
//!
//! Registering, changing or removing the task needs administrator rights.
//! Reading it does not, for the account that registered it.

use std::path::Path;

use windows::Win32::Foundation::{E_ACCESSDENIED, ERROR_FILE_NOT_FOUND};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::TaskScheduler::{
    ITaskFolder, ITaskService, TASK_CREATE_OR_UPDATE, TASK_LOGON_INTERACTIVE_TOKEN, TaskScheduler,
};
use windows::Win32::System::Variant::VARIANT;
use windows::core::{BSTR, HRESULT};

/// The task as Windows has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInTask {
    /// The program it starts.
    pub program: String,
    /// The arguments it passes.
    pub arguments: String,
    /// Whether it runs with administrator rights.
    pub highest: bool,
}

/// Undoes `CoInitializeEx` on this thread when dropped.
struct ComScope;

impl Drop for ComScope {
    fn drop(&mut self) {
        // SAFETY: paired with a successful CoInitializeEx on this thread.
        unsafe { CoUninitialize() };
    }
}

/// Runs `work` against the root task folder on a short-lived thread of its
/// own, so the caller's COM apartment does not matter.
fn with_root<T: Send + 'static>(
    work: impl FnOnce(&ITaskFolder) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    std::thread::spawn(move || {
        // SAFETY: initialises COM on this new thread; undone by `ComScope`
        // when it succeeded.
        let _scope = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }
            .is_ok()
            .then_some(ComScope);
        // SAFETY: creates the in-process Task Scheduler object by its
        // constant class ID.
        let service: ITaskService =
            unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }
                .map_err(|e| describe(e.code()))?;
        let empty = VARIANT::default();
        // SAFETY: empty VARIANTs connect to this computer as the current
        // account.
        unsafe { service.Connect(&empty, &empty, &empty, &empty) }
            .map_err(|e| describe(e.code()))?;
        // SAFETY: a valid BSTR naming the root folder.
        let root =
            unsafe { service.GetFolder(&BSTR::from("\\")) }.map_err(|e| describe(e.code()))?;
        work(&root)
    })
    .join()
    .map_err(|_| "the task scheduler check stopped unexpectedly".to_owned())?
}

fn describe(code: HRESULT) -> String {
    if code == E_ACCESSDENIED {
        "this needs administrator rights".to_owned()
    } else {
        format!("Windows Task Scheduler error 0x{:08X}", code.0 as u32)
    }
}

/// The task named `name` in the root folder, if there is one.
pub fn sign_in_task(name: &str) -> Result<Option<SignInTask>, String> {
    let name = name.to_owned();
    with_root(move |root| {
        let name = BSTR::from(name);
        // SAFETY: `name` is a valid BSTR.
        let task = match unsafe { root.GetTask(&name) } {
            Ok(task) => task,
            Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => return Ok(None),
            Err(e) => return Err(describe(e.code())),
        };
        // SAFETY: reads the task's definition as XML text.
        let xml = unsafe { task.Xml() }.map_err(|e| describe(e.code()))?;
        Ok(Some(parse(&String::from_utf16_lossy(&xml))))
    })
}

/// Register (or replace) the task named `name`, which starts `program` with
/// `arguments` and administrator rights when the current account signs in.
/// Needs administrator rights.
pub fn set_sign_in_task(name: &str, program: &Path, arguments: &str) -> Result<(), String> {
    let account = account();
    let xml = task_xml(&account, &program.to_string_lossy(), arguments);
    let name = name.to_owned();
    with_root(move |root| {
        let (name, xml) = (BSTR::from(name), BSTR::from(xml));
        let empty = VARIANT::default();
        // SAFETY: all strings are valid BSTRs; empty VARIANTs leave the
        // account, password and security descriptor to the XML and the
        // defaults. The interactive token means no password is stored.
        unsafe {
            root.RegisterTask(
                &name,
                &xml,
                TASK_CREATE_OR_UPDATE.0,
                &empty,
                &empty,
                TASK_LOGON_INTERACTIVE_TOKEN,
                &empty,
            )
        }
        .map(|_| ())
        .map_err(|e| describe(e.code()))
    })
}

/// Remove the task named `name`; removing a task that is not there is not
/// an error. Needs administrator rights for a task registered with them.
pub fn remove_sign_in_task(name: &str) -> Result<(), String> {
    let name = name.to_owned();
    with_root(move |root| {
        let name = BSTR::from(name);
        // SAFETY: `name` is a valid BSTR.
        match unsafe { root.DeleteTask(&name, 0) } {
            Ok(()) => Ok(()),
            Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Ok(()),
            Err(e) => Err(describe(e.code())),
        }
    })
}

/// `DOMAIN\user` for the account this process runs as.
fn account() -> String {
    let user = std::env::var("USERNAME").unwrap_or_default();
    match std::env::var("USERDOMAIN") {
        Ok(domain) if !domain.is_empty() => format!("{domain}\\{user}"),
        _ => user,
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn task_xml(account: &str, program: &str, arguments: &str) -> String {
    let account = escape(account);
    let program = escape(program);
    let arguments = escape(arguments);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Wiresight</Author>
    <Description>Starts Wiresight with administrator rights when you sign in. Turn it off in Wiresight's Settings, General.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{account}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{account}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{program}</Command>
      <Arguments>{arguments}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// The text of the first `<tag>â€¦</tag>` in `xml`.
fn element(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(unescape(xml[start..end].trim()))
}

fn parse(xml: &str) -> SignInTask {
    let program = element(xml, "Command").unwrap_or_default();
    SignInTask {
        program: program.trim_matches('"').to_owned(),
        arguments: element(xml, "Arguments").unwrap_or_default(),
        highest: element(xml, "RunLevel").as_deref() == Some("HighestAvailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_text_round_trips() {
        let xml = task_xml(
            "PC\\Sam & Co",
            r"C:\Program Files\Wire<sight>\wiresight.exe",
            "--background",
        );
        assert!(xml.contains("<UserId>PC\\Sam &amp; Co</UserId>"));
        assert_eq!(
            parse(&xml),
            SignInTask {
                program: r"C:\Program Files\Wire<sight>\wiresight.exe".to_owned(),
                arguments: "--background".to_owned(),
                highest: true,
            }
        );
    }

    #[test]
    fn windows_accepts_the_task_text() {
        // Parses the text into an unregistered task definition, which
        // checks it against the task schema without changing anything.
        let xml = task_xml(
            &account(),
            r"C:\Program Files\Wiresight\wiresight.exe",
            "--background",
        );
        // SAFETY: as in `with_root`; this test's thread owns its COM scope.
        let _scope = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }
            .is_ok()
            .then_some(ComScope);
        // SAFETY: as in `with_root`.
        let service: ITaskService =
            unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }
                .expect("task scheduler");
        let empty = VARIANT::default();
        // SAFETY: as in `with_root`.
        unsafe { service.Connect(&empty, &empty, &empty, &empty) }.expect("connect");
        // SAFETY: creates an empty definition that is never registered.
        let definition = unsafe { service.NewTask(0) }.expect("new task");
        // SAFETY: `xml` is a valid BSTR.
        unsafe { definition.SetXmlText(&BSTR::from(xml)) }.expect("task XML is accepted");
    }

    #[test]
    fn missing_task_reads_as_none() {
        // Reads only; never registers a task in tests.
        assert_eq!(
            sign_in_task("Wiresight test task that does not exist"),
            Ok(None)
        );
    }
}
