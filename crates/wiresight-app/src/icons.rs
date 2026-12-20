//! Program icons as textures, shared by every view through the egui context.
//!
//! Icons are read from each program's own file by the cache in
//! `wiresight_collect::icons`, on a worker thread. Here they become textures,
//! one per program and size, made the first time a program is drawn. Views
//! that only know a program's name (such as "chrome.exe") are matched to its
//! file through the processes seen so far.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use eframe::egui::{self, ColorImage, Context, TextureHandle, TextureOptions};
use wiresight_collect::icons::{Icon, IconCache, Lookup, ProgramIcon};
use wiresight_core::Snapshot;

/// Programs remembered by name at most.
const MAX_NAMES: usize = 4096;
/// Textures kept at most before they are all dropped and made again.
const MAX_TEXTURES: usize = 1024;

/// A program to show the icon of: its file when known, and its name.
#[derive(Debug, Clone, Copy)]
pub struct Program<'a> {
    pub exe: Option<&'a Path>,
    pub name: &'a str,
}

impl<'a> Program<'a> {
    pub fn new(exe: Option<&'a Path>, name: &'a str) -> Self {
        Program { exe, name }
    }

    /// Only the file is known.
    pub fn path(exe: &'a Path) -> Self {
        Program {
            exe: Some(exe),
            name: "",
        }
    }

    /// Only the name, such as "chrome.exe", or a full path as text.
    pub fn name(name: &'a str) -> Self {
        Program { exe: None, name }
    }
}

/// What to draw for a program.
#[derive(Clone)]
pub enum Image {
    Texture(TextureHandle),
    /// Still being read, or the program has no icon.
    Placeholder,
    /// Program icons are switched off.
    Off,
}

struct Icons {
    enabled: bool,
    cache: IconCache,
    /// Lower-case file name → program file.
    names: HashMap<String, PathBuf>,
    /// (cache key, large) → texture.
    textures: HashMap<(String, bool), TextureHandle>,
    /// The snapshot names were last learned from.
    learned: usize,
}

type Shared = Arc<Mutex<Icons>>;

fn id() -> egui::Id {
    egui::Id::unique("wiresight-program-icons")
}

fn shared(ctx: &Context) -> Option<Shared> {
    ctx.data(|d| d.get_temp::<Shared>(id()))
}

fn lock(icons: &Shared) -> MutexGuard<'_, Icons> {
    icons.lock().unwrap_or_else(|e| e.into_inner())
}

/// Set up program icons for this window. Redraws when an icon arrives.
pub fn install(ctx: &Context, enabled: bool) {
    let cache = IconCache::default();
    let wake = ctx.clone();
    cache.set_wake(move || wake.request_repaint());
    let icons = Icons {
        enabled,
        cache,
        names: HashMap::new(),
        textures: HashMap::new(),
        learned: 0,
    };
    ctx.data_mut(|d| d.insert_temp(id(), Arc::new(Mutex::new(icons))));
}

/// Switch program icons on or off.
pub fn set_enabled(ctx: &Context, enabled: bool) {
    if let Some(icons) = shared(ctx) {
        let mut icons = lock(&icons);
        if icons.enabled != enabled {
            icons.enabled = enabled;
            if !enabled {
                icons.textures.clear();
            }
        }
    }
}

/// Program icons are switched on.
pub fn enabled(ctx: &Context) -> bool {
    shared(ctx).is_some_and(|icons| lock(&icons).enabled)
}

/// Remember which file each running program name belongs to, so views that
/// only know the name can show the icon.
pub fn learn(ctx: &Context, snapshot: &Arc<Snapshot>) {
    let Some(icons) = shared(ctx) else {
        return;
    };
    let mut icons = lock(&icons);
    let marker = Arc::as_ptr(snapshot) as usize;
    if icons.learned == marker {
        return;
    }
    icons.learned = marker;
    if icons.names.len() > MAX_NAMES {
        icons.names.clear();
    }
    for p in &snapshot.processes {
        if let Some(exe) = &p.info.exe {
            icons
                .names
                .entry(p.info.name.to_lowercase())
                .or_insert_with(|| exe.clone());
        }
    }
}

/// The program file for `program`, from its path, a path given as its
/// name, or a running program of that name.
fn resolve(icons: &Icons, program: Program<'_>) -> Option<PathBuf> {
    if let Some(exe) = program.exe.filter(|p| !p.as_os_str().is_empty()) {
        return Some(exe.to_path_buf());
    }
    let name = program.name.trim().trim_matches('"');
    if name.is_empty() {
        return None;
    }
    let as_path = Path::new(name);
    if as_path.is_absolute() {
        return Some(as_path.to_path_buf());
    }
    let lower = name.to_lowercase();
    icons
        .names
        .get(&lower)
        .or_else(|| icons.names.get(&format!("{lower}.exe")))
        .cloned()
}

fn texture(ctx: &Context, key: &str, icon: &Icon, large: bool) -> TextureHandle {
    let image =
        ColorImage::from_rgba_unmultiplied([icon.width as usize, icon.height as usize], &icon.rgba);
    let options = if large {
        // Drawn smaller than its pixels on most screens: smooth it.
        TextureOptions {
            mipmap_mode: Some(egui::TextureFilter::Linear),
            ..TextureOptions::LINEAR
        }
    } else {
        TextureOptions::LINEAR
    };
    ctx.load_texture(format!("program-icon:{key}:{large}"), image, options)
}

/// What to draw for `program`, for an icon `points` wide. Never waits: an
/// icon not read yet is a placeholder until it arrives.
pub fn image(ctx: &Context, program: Program<'_>, points: f32) -> Image {
    let Some(icons) = shared(ctx) else {
        return Image::Off;
    };
    let mut icons = lock(&icons);
    if !icons.enabled {
        return Image::Off;
    }
    let Some(path) = resolve(&icons, program) else {
        return Image::Placeholder;
    };
    let large = points * ctx.pixels_per_point() > 16.5;
    let key = wiresight_collect::icons::key(&path);
    if let Some(t) = icons.textures.get(&(key.clone(), large)) {
        return Image::Texture(t.clone());
    }
    let Lookup::Ready(found) = icons.cache.get(&path) else {
        return Image::Placeholder;
    };
    let pick: &ProgramIcon = &found;
    let t = texture(
        ctx,
        &key,
        if large { &pick.large } else { &pick.small },
        large,
    );
    if icons.textures.len() >= MAX_TEXTURES {
        icons.textures.clear();
    }
    icons.textures.insert((key, large), t.clone());
    Image::Texture(t)
}

/// The program's 32-pixel icon for a Windows notification, if it has been
/// read already (it has whenever the program was shown in a list).
pub fn notification_icon(ctx: &Context, program: Program<'_>) -> Option<Icon> {
    let icons = shared(ctx)?;
    let icons = lock(&icons);
    if !icons.enabled {
        return None;
    }
    let path = resolve(&icons, program)?;
    match icons.cache.get(&path) {
        Lookup::Ready(found) => Some(found.large.clone()),
        Lookup::Pending | Lookup::Missing => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn icons() -> Icons {
        Icons {
            enabled: true,
            cache: IconCache::new(4),
            names: HashMap::from([(
                "chrome.exe".to_owned(),
                PathBuf::from(r"C:\Apps\Chrome\chrome.exe"),
            )]),
            textures: HashMap::new(),
            learned: 0,
        }
    }

    #[test]
    fn programs_are_found_by_path_name_or_bare_name() {
        let icons = icons();
        let chrome = Some(PathBuf::from(r"C:\Apps\Chrome\chrome.exe"));
        assert_eq!(resolve(&icons, Program::name("Chrome.exe")), chrome);
        assert_eq!(resolve(&icons, Program::name("chrome")), chrome);
        assert_eq!(
            resolve(&icons, Program::name(r#""C:\Tools\x.exe""#)),
            Some(PathBuf::from(r"C:\Tools\x.exe"))
        );
        assert_eq!(
            resolve(
                &icons,
                Program::new(Some(Path::new(r"D:\y.exe")), "chrome.exe")
            ),
            Some(PathBuf::from(r"D:\y.exe"))
        );
        assert_eq!(resolve(&icons, Program::name("System")), None);
        assert_eq!(resolve(&icons, Program::name("")), None);
    }

    #[test]
    fn switched_off_icons_draw_nothing() {
        let ctx = Context::default();
        install(&ctx, false);
        assert!(matches!(
            image(&ctx, Program::name("chrome.exe"), 16.0),
            Image::Off
        ));
        set_enabled(&ctx, true);
        assert!(matches!(
            image(&ctx, Program::name("unknown.exe"), 16.0),
            Image::Placeholder
        ));
    }
}
