// SPDX-FileCopyrightText: 2026 tobagin
// SPDX-License-Identifier: AGPL-3.0-only

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QGuiApplication>
#include <QKeySequence>
#include <QMetaObject>
#include <QOffscreenSurface>
#include <QOpenGLContext>
#include <QPalette>
#include <QProcess>
#include <QSettings>
#include <QStyleHints>
#include <QSurfaceFormat>
#include <QThread>
#include <QTimer>
#include <QWidget>

#include <cstdlib>
#include <fmt/format.h>

#include "common/fs/path_util.h"
#include "common/logging.h"
#include "common/settings.h"
#include "core/core.h"
#include "core/hle/service/am/applet_manager.h"
#include "video_core/gpu.h"
#include "video_core/host_screen.h"
#include "video_core/renderer_base.h"
#include "frontend_common/joycon_rails.h"
#include "hid_core/frontend/emulated_controller.h"
#include "hid_core/hid_core.h"
#include "qt_common/config/qt_config.h"
#include "qt_common/config/uisettings.h"
#include "qt_common/qt_common.h"
#include "harbor_setup/menu_input.h"
#include "yuzu/harbor_desktop.h"
#include "yuzu/harbor_menu.h"
#include "yuzu/harbor_test_drivers.h"
#ifdef HAS_LSFG
#include "yuzu/harbor_frame_gen.h"
#endif

namespace {
QString HarborIni() {
    return QString::fromStdString(
        (Common::FS::GetEdenPath(Common::FS::EdenPath::ConfigDir) / "harbor.ini").string());
}

bool ReadFlag(const char* key) {
    return QSettings(HarborIni(), QSettings::IniFormat).value(QString::fromUtf8(key), false).toBool();
}

void WriteFlag(const char* key, bool value) {
    QSettings(HarborIni(), QSettings::IniFormat).setValue(QString::fromUtf8(key), value);
}

/// What the menu draws with (nanovg's GL3 back end): OpenGL 3.3 core, 8-bit RGBA. The picture
/// itself is the menu's own framebuffer, so the surface needs no depth or stencil.
QSurfaceFormat MenuGlFormat() {
    QSurfaceFormat format;
    format.setRenderableType(QSurfaceFormat::OpenGL);
    format.setVersion(3, 3);
    format.setProfile(QSurfaceFormat::CoreProfile);
    format.setRedBufferSize(8);
    format.setGreenBufferSize(8);
    format.setBlueBufferSize(8);
    format.setAlphaBufferSize(8);
    return format;
}

/// A Qt context on the offscreen surface, current on the menu's thread, which owns it.
class QtMenuGl final : public HarborSetup::MenuGl {
public:
    explicit QtMenuGl(std::unique_ptr<QOpenGLContext> context_) : context{std::move(context_)} {}
    ~QtMenuGl() override {
        context->doneCurrent();
    }
    void* ProcAddress(const char* name) override {
        return reinterpret_cast<void*>(context->getProcAddress(name));
    }

private:
    std::unique_ptr<QOpenGLContext> context;
};
} // namespace

HarborMenu::HarborMenu(QWidget* window_, InputCommon::InputSubsystem& input_, Hooks hooks_)
    : window{window_}, input{input_}, hooks{std::move(hooks_)} {
    show_fps = ReadFlag("show_fps");
    show_device_line = ReadFlag("show_device_line");
    controls_hint_seen = ReadFlag("controls_hint_seen");
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    auto* hints = QGuiApplication::styleHints();
    platform_dark_theme.store(hints->colorScheme() == Qt::ColorScheme::Dark);
    QObject::connect(hints, &QStyleHints::colorSchemeChanged, window,
                     [this](Qt::ColorScheme scheme) {
                         platform_dark_theme.store(scheme == Qt::ColorScheme::Dark);
                     });
#else
    platform_dark_theme.store(QGuiApplication::palette().color(QPalette::Window).lightness() < 128);
#endif
    // Before MenuSetHost: the menu's thread starts there and asks for its context at once.
    gl_surface = std::make_unique<QOffscreenSurface>();
    gl_surface->setFormat(MenuGlFormat());
    gl_surface->create();
    threaded_gl = QOpenGLContext::supportsThreadedOpenGL();
    HarborSetup::MenuSetHost(*this);
    WatchChord();
    // A known pad that connects gets its saved mapping back: a look once a second, on the GUI
    // thread, where the input configuration changes.
    auto* pads = new QTimer(window);
    QObject::connect(pads, &QTimer::timeout, window, [this] {
        if (!HarborSetup::MenuIsOpen()) {
            HarborSetup::CheckControllers(*this);
        }
    });
    pads->start(1000);
}

HarborMenu::~HarborMenu() {
    {
        std::scoped_lock lk{gui_sync_mutex};
        gui_shutting_down.store(true);
        if (active_gui_wait) {
            std::scoped_lock plk{active_gui_wait->mutex};
            active_gui_wait->work = nullptr;
            active_gui_wait->done = true;
            active_gui_wait->cv.notify_all();
        }
    }
    auto& hid = QtCommon::system->HIDCore();
    if (player1_callback >= 0) {
        hid.GetEmulatedController(Core::HID::NpadIdType::Player1)->DeleteCallback(player1_callback);
    }
    if (handheld_callback >= 0) {
        hid.GetEmulatedController(Core::HID::NpadIdType::Handheld)->DeleteCallback(handheld_callback);
    }
    HarborSetup::MenuShutdown();
}

void HarborMenu::Toggle() {
    if (HarborSetup::MenuIsOpen()) {
        HarborSetup::MenuClose();
    } else {
        HarborSetup::MenuOpen();
    }
}

/// Plus and Minus together open the menu, as on Android. (The press also reaches the console, as
/// Eden's own controller hotkeys do; while the menu is open the controllers are its own.)
void HarborMenu::WatchChord() {
    auto& hid = QtCommon::system->HIDCore();
    const auto watch = [](Core::HID::EmulatedController* controller) {
        return controller->SetCallback({
            .on_change =
                [controller](Core::HID::ControllerTriggerType type) {
                    if (type != Core::HID::ControllerTriggerType::Button || controller->IsConfiguring()) {
                        return;
                    }
                    const auto buttons = controller->GetNpadButtons();
                    if (buttons.plus && buttons.minus && !HarborSetup::MenuIsOpen()) {
                        LOG_INFO(Frontend, "harbor: menu asked for by Plus+Minus");
                        HarborSetup::MenuOpen();
                    }
                },
            .is_npad_service = false,
        });
    };
    player1_callback = watch(hid.GetEmulatedController(Core::HID::NpadIdType::Player1));
    handheld_callback = watch(hid.GetEmulatedController(Core::HID::NpadIdType::Handheld));
}

std::unique_ptr<HarborSetup::MenuGl> HarborMenu::CreateMenuGl() {
    if (!gl_surface || !gl_surface->isValid()) {
        LOG_ERROR(Frontend, "harbor: menu: Qt made no offscreen surface");
        return nullptr;
    }
    if (!threaded_gl) {
        LOG_WARNING(Frontend, "harbor: menu: Qt reports no OpenGL off the GUI thread here; trying anyway");
    }
    // Made on this (the menu's) thread, so it belongs to it and may be made current here.
    auto context = std::make_unique<QOpenGLContext>();
    context->setFormat(MenuGlFormat());
    if (!context->create()) {
        LOG_ERROR(Frontend, "harbor: menu: Qt made no OpenGL context");
        return nullptr;
    }
    const auto format = context->format();
    if (format.renderableType() != QSurfaceFormat::OpenGL ||
        format.version() < qMakePair(3, 2)) {
        LOG_ERROR(Frontend, "harbor: menu: Qt gave OpenGL{} {}.{}, the menu needs OpenGL 3.2 or later",
                  format.renderableType() == QSurfaceFormat::OpenGLES ? " ES" : "",
                  format.majorVersion(), format.minorVersion());
        return nullptr;
    }
    if (!context->makeCurrent(gl_surface.get())) {
        LOG_ERROR(Frontend, "harbor: menu: the OpenGL context did not become current");
        return nullptr;
    }
    LOG_INFO(Frontend, "harbor: menu: Qt offscreen OpenGL {}.{} on {}", format.majorVersion(),
             format.minorVersion(), QGuiApplication::platformName().toStdString());
    return std::make_unique<QtMenuGl>(std::move(context));
}

void HarborMenu::OnGui(std::function<void()> work) {
    QMetaObject::invokeMethod(window, std::move(work), Qt::QueuedConnection);
}

void HarborMenu::OnInputThread(std::function<void()> work) {
    if (!work) {
        return;
    }
    if (!window || QThread::currentThread() == window->thread()) {
        work();
        return;
    }
    auto pending = std::make_shared<PendingGuiWork>();
    pending->work = std::move(work);
    {
        std::scoped_lock lk{gui_sync_mutex};
        if (gui_shutting_down.load()) {
            return;
        }
        active_gui_wait = pending;
    }
    const bool queued = QMetaObject::invokeMethod(
        window,
        [pending] {
            std::function<void()> task;
            {
                std::scoped_lock lk{pending->mutex};
                task = std::move(pending->work);
            }
            if (task) {
                task();
            }
            {
                std::scoped_lock lk{pending->mutex};
                pending->done = true;
            }
            pending->cv.notify_all();
        },
        Qt::QueuedConnection);
    if (queued) {
        std::unique_lock lk{pending->mutex};
        pending->cv.wait(lk, [&pending] { return pending->done; });
    }
    {
        std::scoped_lock lk{gui_sync_mutex};
        if (active_gui_wait.get() == pending.get()) {
            active_gui_wait.reset();
        }
    }
}

Core::System& HarborMenu::System() {
    return *QtCommon::system;
}

InputCommon::InputSubsystem& HarborMenu::Input() {
    return input;
}

bool HarborMenu::PlatformDarkTheme() {
    return platform_dark_theme.load();
}

void HarborMenu::SaveConfig() {
    OnGui([this] { hooks.save_config(); });
}

bool HarborMenu::JoyconsDetached() {
    return FrontendCommon::JoyconsDetached(QtCommon::system->HIDCore());
}

void HarborMenu::SetJoyconsDetached(bool detached) {
    OnGui([this, detached] { hooks.joycons(detached); });
}

void HarborMenu::Restart() {
    OnGui([this] { hooks.restart(); });
}

void HarborMenu::SetupAgain() {
    // The setup runs before Qt, in a new process (Borealis runs it once per process).
    OnGui([this] {
        LOG_INFO(Frontend, "harbor: set up again: starting the setup in a new process");
        QProcess::startDetached(QCoreApplication::applicationFilePath(), {QStringLiteral("--harbor-setup")});
        hooks.exit();
    });
}

void HarborMenu::Exit() {
    OnGui([this] { hooks.exit(); });
}


bool HarborMenu::ShowFps() {
    return show_fps;
}

void HarborMenu::SetShowFps(bool show) {
    show_fps = show;
    WriteFlag("show_fps", show);
}

bool HarborMenu::ShowDeviceLine() {
    return show_device_line;
}

void HarborMenu::SetShowDeviceLine(bool show) {
    show_device_line = show;
    WriteFlag("show_device_line", show);
}

void HarborMenu::SetStats(double fps_, double speed_) {
    fps = fps_;
    speed = speed_;
}

/// "N FPS · speed N%", as on Android, and the GPU and its driver under it when chosen.
/// A notice waits for four seconds of the console's pictures (past its boot logo, a notice made
/// while it restarts), then stays eight seconds.
constexpr u64 NoticeWaitFrames = 240;

std::optional<std::string> HarborMenu::HudText() {
    auto& system = *QtCommon::system;
    std::string note;
    {
        std::scoped_lock lk{notice_mutex};
        // Its time runs from when the console shows pictures again (NoticeWaitFrames).
        if (!notice.empty() && !notice_shown && system.IsPoweredOn() &&
            VideoCore::HostScreen::GuestFrames() >= notice_frames + NoticeWaitFrames) {
            notice_shown = true;
            notice_until = std::chrono::steady_clock::now() + std::chrono::seconds(8);
        }
        if (notice_shown && std::chrono::steady_clock::now() < notice_until) {
            note = notice;
        }
    }
    if (!system.IsPoweredOn() || (!show_fps && note.empty())) {
        return std::nullopt;
    }
    std::string text;
    if (show_fps) {
        text = fmt::format("{:.0f} FPS · speed {:.0f}%", fps.load(), speed.load() * 100.0);
        if (show_device_line) {
            text += "\n" + system.GPU().Renderer().GetDeviceDescription();
        }
    }
    if (!note.empty()) {
        text += (text.empty() ? "" : "\n") + note;
    }
    return text;
}

void HarborMenu::HostNotice(const std::string& text) {
    LOG_INFO(Frontend, "harbor: notice: {}", text);
    {
        std::scoped_lock lk{notice_mutex};
        notice = text;
        notice_shown = false;
        notice_frames = VideoCore::HostScreen::GuestFrames();
    }
    HarborSetup::MenuRefreshHud();
}

void HarborMenu::HostToast(const std::string& text, int seconds) {
    LOG_INFO(Frontend, "harbor: toast: {}", text);
    {
        std::scoped_lock lk{notice_mutex};
        notice = text;
        notice_shown = true;
        notice_until = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    }
    HarborSetup::MenuRefreshHud();
}

void HarborMenu::ToggleControlsGuide() {
    bool mark_seen = false;
    {
        std::scoped_lock lk{notice_mutex};
        const bool next = !controls_shown_last;
        controls_override = next;
        if (!next && !controls_hint_seen) {
            controls_hint_seen = true;
            mark_seen = true;
        }
    }
    if (mark_seen) {
        OnGui([] { WriteFlag("controls_hint_seen", true); });
    }
    HarborSetup::MenuRefreshHud();
}

std::optional<HarborSetup::HudPopover> HarborMenu::Popover() {
    auto& system = *QtCommon::system;
    if (!system.IsPoweredOn()) {
        std::scoped_lock lk{notice_mutex};
        controls_shown_last = false;
        return std::nullopt;
    }
    const bool starter = system.GetAppletManager().IsStarterRunning();
    const bool scripted = std::getenv("HARBOR_CONTROL") != nullptr;
    const u64 frames = VideoCore::HostScreen::GuestFrames();

    bool show = false;
    bool mark_seen = false;
    {
        std::scoped_lock lk{notice_mutex};
        if (controls_override.has_value()) {
            show = *controls_override;
        } else if (!scripted && frames > 0) {
            if (starter) {
                show = true;
            } else if (!controls_hint_seen && frames >= 60) {
                const auto now = std::chrono::steady_clock::now();
                if (!controls_hint_armed) {
                    controls_hint_armed = true;
                    controls_hint_until = now + std::chrono::seconds(15);
                }
                if (now < controls_hint_until) {
                    show = true;
                } else {
                    controls_hint_seen = true;
                    mark_seen = true;
                }
            }
        }
        controls_shown_last = show;
    }
    if (mark_seen) {
        OnGui([] { WriteFlag("controls_hint_seen", true); });
    }
    if (!show) {
        return std::nullopt;
    }

    const bool docked = Settings::IsDockedMode();
    const bool detached = JoyconsDetached();

    HarborSetup::HudPopover pop;
    pop.title = starter ? "Switch Setup Guide" : "Harbor Controls";
    if (starter) {
        pop.subtitle =
            "When setup asks to detach Joy-Con, press F7. Press F6 to dock or undock.";
    }
    pop.items = {
        {"F7", detached ? "Attach Joy-Con (currently detached)"
                        : "Detach Joy-Con (currently attached)"},
        {"F6", docked ? "Undock to Handheld (currently Docked)"
                      : "Dock to TV mode (currently Handheld)"},
        {"F1", "Harbor Menu (settings & controllers)"},
        {"F8", "HOME button (hold: Quick Settings)"},
        {"F5", "Sleep / Wake (hold: Power menu)"},
        {"F4", "Capture screenshot"},
        {"F11", "Toggle fullscreen"},
    };
    if (!starter) {
        pop.items.push_back({"F10", "Force-close running game"});
    }
    pop.footer = "Press F3 anytime to hide or show this guide";
    return pop;
}

bool HarborMenu::AutoResolution() {
    return HarborDesktop::AutoResolution();
}

void HarborMenu::SetAutoResolution(bool automatic) {
    HarborDesktop::SetAutoResolution(automatic);
}

bool HarborMenu::FrameGenSupported() {
#ifdef HAS_LSFG
    return HarborFrameGen::GpuSupported();
#else
    return false;
#endif
}

void HarborMenu::ChooseLosslessDll() {
#ifdef HAS_LSFG
    OnGui([this] { HarborFrameGen::ChooseDll(window, hooks.change_dll); });
#endif
}

void HarborMenu::RemoveLosslessDll() {
#ifdef HAS_LSFG
    OnGui([this] { HarborFrameGen::RemoveDll(hooks.change_dll, hooks.save_config); });
#endif
}

std::optional<HarborSetup::KeyboardDefaults> HarborMenu::DefaultKeyboard() {
    HarborSetup::KeyboardDefaults defaults;
    defaults.buttons = QtConfig::default_buttons;
    defaults.analogs = QtConfig::default_analogs;
    defaults.modifiers = QtConfig::default_stick_mod;
    return defaults;
}

std::string HarborMenu::KeyName(int code) {
    if (code == 0) {
        return {};
    }
    if (code == Qt::Key_Space) {
        return "Space";
    }
    if (code > Qt::Key_Space && code <= Qt::Key_AsciiTilde) {
        return std::string(1, static_cast<char>(code));
    }
    if (code >= Qt::Key_F1 && code <= Qt::Key_F24) {
        return "F" + std::to_string(code - Qt::Key_F1 + 1);
    }
    switch (code) {
    case Qt::Key_Escape: return "Esc";
    case Qt::Key_Tab: return "Tab";
    case Qt::Key_Backtab: return "Backtab";
    case Qt::Key_Backspace: return "Backspace";
    case Qt::Key_Return: return "Return";
    case Qt::Key_Enter: return "Enter";
    case Qt::Key_Insert: return "Ins";
    case Qt::Key_Delete: return "Del";
    case Qt::Key_Pause: return "Pause";
    case Qt::Key_Print: return "Print";
    case Qt::Key_Home: return "Home";
    case Qt::Key_End: return "End";
    case Qt::Key_Left: return "Left";
    case Qt::Key_Up: return "Up";
    case Qt::Key_Right: return "Right";
    case Qt::Key_Down: return "Down";
    case Qt::Key_PageUp: return "PgUp";
    case Qt::Key_PageDown: return "PgDown";
    case Qt::Key_Shift: return "Shift";
    case Qt::Key_Control: return "Ctrl";
    case Qt::Key_Meta: return "Meta";
    case Qt::Key_Alt: return "Alt";
    case Qt::Key_CapsLock: return "CapsLock";
    case Qt::Key_NumLock: return "NumLock";
    case Qt::Key_ScrollLock: return "ScrollLock";
    default: break;
    }
    std::string name;
    OnInputThread([code, &name] {
        name = QKeySequence(code).toString(QKeySequence::PortableText).toStdString();
    });
    return name;
}

void HarborMenu::ConsoleAction(const std::string& name) {
    OnGui([this, name] { hooks.console_action(name); });
}

bool HarborMenu::HasDriverChoice() {
    return HarborDesktop::TestDriverStore() != nullptr;
}

std::vector<HarborSetup::MenuChoice> HarborMenu::Drivers() {
    std::vector<HarborSetup::MenuChoice> out;
    auto* store = HarborDesktop::TestDriverStore();
    if (!store) {
        return out;
    }
    out.push_back({"", "The phone's own driver", ""});
    for (const auto& driver : store->InstalledDrivers()) {
        out.push_back({driver.id, driver.name, driver.detail});
    }
    return out;
}

std::string HarborMenu::CurrentDriver() {
    auto* store = HarborDesktop::TestDriverStore();
    return store ? store->CurrentDriver() : std::string{};
}

void HarborMenu::ChooseDriver(const std::string& id) {
    // The test store only records the choice: the desktop does not load phone drivers.
    if (auto* store = HarborDesktop::TestDriverStore()) {
        store->SelectDriver(id, nullptr);
        HostNotice("Graphics driver chosen (test store)");
    }
}

HarborSetup::Host* HarborMenu::DriverHost() {
    return HarborDesktop::TestDriverStore();
}

HarborSetup::DeviceInfo HarborMenu::DriverDevice() {
    auto* store = HarborDesktop::TestDriverStore();
    return store ? store->Probe() : HarborSetup::DeviceInfo{};
}

void HarborMenu::ShareCrashReport(const Common::HarborCrash::Report& report) {
    OnGui([this, report] {
        const QString target = QFileDialog::getSaveFileName(
            window, QObject::tr("Save a copy of the crash report"),
            QDir::home().filePath(QString::fromStdString(report.name)), QObject::tr("Text files (*.txt)"));
        if (target.isEmpty()) {
            LOG_INFO(Frontend, "harbor: crash report {}: no copy saved", report.name);
            return;
        }
        QFile::remove(target);
        const bool copied =
            QFile::copy(QString::fromStdString(Common::FS::PathToUTF8String(report.path)), target);
        LOG_INFO(Frontend, "harbor: crash report {} {}", report.name,
                 copied ? "saved as a copy" : "could not be copied");
    });
}

void HarborMenu::HostPageAction(const std::string& action, const std::string&) {
    LOG_INFO(Frontend, "harbor: host page asks for {}", action);
    OnGui([this, action] {
        if (hooks.host_page) {
            hooks.host_page(action);
        }
    });
}
