//! Which graphics backends the renderer tries, in which order.
//!
//! wgpu's own default tries every backend at once and prefers Vulkan over Direct3D 12 and never
//! a software adapter. A [`BackendPlan`] makes the order explicit: hardware first, then a
//! software adapter (WARP on Windows) before the renderer gives up. The app stores the plan
//! with [`BackendPlan::set_global`] before the event loop starts; the vendored `iced_wgpu` reads
//! it for the first window and for every renderer rebuild.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use wgpu::Backends;

/// The environment variable wgpu itself honours; when set it wins over the user's choice.
pub const BACKEND_ENV: &str = "WGPU_BACKEND";

/// What the user picked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackendChoice {
    /// The platform's order: see [`BackendPlan::for_choice`].
    #[default]
    Auto,
    Direct3D12,
    Vulkan,
    OpenGl,
    /// A software adapter only.
    Software,
}

/// The platform family that decides the automatic order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Windows,
    Linux,
    Other,
}

impl Platform {
    pub const fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(all(unix, not(target_os = "macos"))) {
            Self::Linux
        } else {
            Self::Other
        }
    }
}

/// One adapter request: the backends the instance is created with and whether the request asks
/// for the fallback (software) adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    pub backends: Backends,
    pub force_fallback_adapter: bool,
}

impl Attempt {
    const fn hardware(backends: Backends) -> Self {
        Self {
            backends,
            force_fallback_adapter: false,
        }
    }

    const fn software(backends: Backends) -> Self {
        Self {
            backends,
            force_fallback_adapter: true,
        }
    }
}

/// The ordered attempts to get an adapter and device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendPlan {
    attempts: Vec<Attempt>,
}

static GLOBAL: OnceLock<BackendPlan> = OnceLock::new();

/// Set while a [`HardwareProbe`] is alive.
static PROBING: AtomicBool = AtomicBool::new(false);

/// While alive, [`BackendPlan::global`] lists the hardware attempts only, so a rebuild that
/// tries to leave a software adapter never lands on one again. One event loop rebuilds at a
/// time.
#[derive(Debug)]
pub struct HardwareProbe(());

impl HardwareProbe {
    pub fn begin() -> Self {
        PROBING.store(true, Ordering::Release);
        Self(())
    }
}

impl Drop for HardwareProbe {
    fn drop(&mut self) {
        PROBING.store(false, Ordering::Release);
    }
}

/// Whether the adapter called `name` renders in software (WARP, llvmpipe and the like), which
/// wgpu may list as a regular adapter.
pub fn is_software_adapter(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["basic render driver", "llvmpipe", "lavapipe", "swiftshader"]
        .iter()
        .any(|software| name.contains(software))
}

impl BackendPlan {
    /// The attempts for `choice` on `platform`; `env` is the value of [`BACKEND_ENV`], which
    /// wins over `choice` when it names at least one backend.
    ///
    /// - Automatic on Windows: Direct3D 12, Vulkan and OpenGL on hardware, then Direct3D 12's
    ///   software adapter (WARP).
    /// - Automatic on Linux: Vulkan and OpenGL on hardware, then a software adapter of either.
    /// - Elsewhere: whatever the platform offers.
    /// - A named backend: that backend on hardware only.
    /// - Software: only a software adapter.
    pub fn for_choice(choice: BackendChoice, platform: Platform, env: Option<&str>) -> Self {
        if let Some(backends) = env.map(Backends::from_comma_list).filter(|b| !b.is_empty()) {
            return Self::single(Attempt::hardware(backends));
        }
        let software_backends = match platform {
            Platform::Windows => Backends::DX12,
            Platform::Linux | Platform::Other => Backends::VULKAN | Backends::GL,
        };
        let attempts = match choice {
            BackendChoice::Direct3D12 => vec![Attempt::hardware(Backends::DX12)],
            BackendChoice::Vulkan => vec![Attempt::hardware(Backends::VULKAN)],
            BackendChoice::OpenGl => vec![Attempt::hardware(Backends::GL)],
            BackendChoice::Software => vec![Attempt::software(software_backends)],
            BackendChoice::Auto => match platform {
                Platform::Windows => vec![
                    Attempt::hardware(Backends::DX12),
                    Attempt::hardware(Backends::VULKAN),
                    Attempt::hardware(Backends::GL),
                    Attempt::software(Backends::DX12),
                ],
                Platform::Linux => vec![
                    Attempt::hardware(Backends::VULKAN),
                    Attempt::hardware(Backends::GL),
                    Attempt::software(software_backends),
                ],
                Platform::Other => vec![Attempt::hardware(Backends::all())],
            },
        };
        Self { attempts }
    }

    fn single(attempt: Attempt) -> Self {
        Self {
            attempts: vec![attempt],
        }
    }

    /// The plan for `choice` on this platform with the process environment.
    pub fn for_this_process(choice: BackendChoice) -> Self {
        let env = std::env::var(BACKEND_ENV).ok();
        Self::for_choice(choice, Platform::current(), env.as_deref())
    }

    pub fn attempts(&self) -> &[Attempt] {
        &self.attempts
    }

    /// Whether any attempt asks for a hardware adapter.
    pub fn has_hardware(&self) -> bool {
        self.attempts.iter().any(|a| !a.force_fallback_adapter)
    }

    /// This plan less its software attempts.
    pub fn hardware_only(&self) -> Self {
        Self {
            attempts: self
                .attempts
                .iter()
                .copied()
                .filter(|a| !a.force_fallback_adapter)
                .collect(),
        }
    }

    /// Stores the plan the renderer uses. Only the first call counts; returns whether this one
    /// was stored.
    pub fn set_global(plan: Self) -> bool {
        GLOBAL.set(plan).is_ok()
    }

    /// The stored plan, else the automatic one; hardware attempts only during a
    /// [`HardwareProbe`].
    pub fn global() -> Self {
        let plan = GLOBAL
            .get()
            .cloned()
            .unwrap_or_else(|| Self::for_this_process(BackendChoice::Auto));
        if PROBING.load(Ordering::Acquire) {
            plan.hardware_only()
        } else {
            plan
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(choice: BackendChoice, platform: Platform, env: Option<&str>) -> Vec<Attempt> {
        BackendPlan::for_choice(choice, platform, env).attempts
    }

    #[test]
    fn automatic_on_windows_is_dx12_vulkan_gl_then_the_dx12_software_adapter() {
        assert_eq!(
            plan(BackendChoice::Auto, Platform::Windows, None),
            [
                Attempt::hardware(Backends::DX12),
                Attempt::hardware(Backends::VULKAN),
                Attempt::hardware(Backends::GL),
                Attempt::software(Backends::DX12),
            ]
        );
    }

    #[test]
    fn automatic_on_linux_never_lists_dx12() {
        let attempts = plan(BackendChoice::Auto, Platform::Linux, None);
        assert_eq!(attempts.len(), 3);
        assert!(
            attempts
                .iter()
                .all(|a| !a.backends.contains(Backends::DX12))
        );
        assert!(attempts[2].force_fallback_adapter);
        assert!(!attempts[0].force_fallback_adapter);
    }

    #[test]
    fn the_environment_wins_over_the_choice() {
        assert_eq!(
            plan(BackendChoice::Direct3D12, Platform::Windows, Some("vulkan")),
            [Attempt::hardware(Backends::VULKAN)]
        );
        assert_eq!(
            plan(BackendChoice::Software, Platform::Windows, Some("dx12,gl")),
            [Attempt::hardware(Backends::DX12 | Backends::GL)]
        );
    }

    #[test]
    fn an_empty_or_unknown_environment_value_is_ignored() {
        for env in ["", "  ", "nonsense"] {
            assert_eq!(
                plan(BackendChoice::OpenGl, Platform::Windows, Some(env)),
                [Attempt::hardware(Backends::GL)],
                "{env:?}"
            );
        }
    }

    #[test]
    fn software_is_only_a_fallback_adapter() {
        assert_eq!(
            plan(BackendChoice::Software, Platform::Windows, None),
            [Attempt::software(Backends::DX12)]
        );
        let linux = plan(BackendChoice::Software, Platform::Linux, None);
        assert_eq!(linux.len(), 1);
        assert!(linux[0].force_fallback_adapter);
    }

    #[test]
    fn a_hardware_only_plan_drops_the_software_attempts() {
        let auto = BackendPlan::for_choice(BackendChoice::Auto, Platform::Windows, None);
        assert!(auto.has_hardware());
        let hardware = auto.hardware_only();
        assert_eq!(hardware.attempts().len(), 3);
        assert!(
            hardware
                .attempts()
                .iter()
                .all(|a| !a.force_fallback_adapter)
        );
        let software = BackendPlan::for_choice(BackendChoice::Software, Platform::Linux, None);
        assert!(!software.has_hardware() && software.hardware_only().attempts().is_empty());
    }

    #[test]
    fn software_adapters_are_told_by_name() {
        for name in [
            "Microsoft Basic Render Driver",
            "llvmpipe (LLVM 17.0.6, 256 bits)",
        ] {
            assert!(is_software_adapter(name), "{name}");
        }
        for name in [
            "NVIDIA GeForce RTX 4070",
            "Intel(R) UHD Graphics",
            "AMD Radeon RX 7800",
        ] {
            assert!(!is_software_adapter(name), "{name}");
        }
    }

    #[test]
    fn a_probe_limits_the_global_plan_until_it_is_dropped() {
        let probe = HardwareProbe::begin();
        assert!(
            BackendPlan::global()
                .attempts()
                .iter()
                .all(|a| !a.force_fallback_adapter)
        );
        drop(probe);
        assert!(!PROBING.load(Ordering::Acquire));
    }

    #[test]
    fn a_named_backend_is_that_backend_on_hardware_only() {
        assert_eq!(
            plan(BackendChoice::Vulkan, Platform::Windows, None),
            [Attempt::hardware(Backends::VULKAN)]
        );
        assert_eq!(
            plan(BackendChoice::Direct3D12, Platform::Windows, None),
            [Attempt::hardware(Backends::DX12)]
        );
        assert_eq!(
            plan(BackendChoice::OpenGl, Platform::Linux, None),
            [Attempt::hardware(Backends::GL)]
        );
    }
}
