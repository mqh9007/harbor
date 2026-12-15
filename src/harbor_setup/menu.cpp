// SPDX-FileCopyrightText: 2026 tobagin
// SPDX-License-Identifier: AGPL-3.0-only

// The menu's thread: an offscreen GL context (on the desktop the frontend's toolkit makes it, so it
// works with WGL, CGL, GLX and EGL alike; on Android EGL), Borealis on a platform that draws into it
// and reads the console's own input, and the picture handed to the presenter
// (video_core/host_screen.h) once a frame while the menu is open.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>

#ifdef __ANDROID__
#include <dlfcn.h>

#include <EGL/egl.h>
#include <EGL/eglext.h>
#endif

#include <glad/glad.h>
#ifdef __ANDROID__
#define NANOVG_GLES2
#else
#define NANOVG_GL3
#endif
#include <borealis.hpp>
#include <borealis/platforms/desktop/desktop_platform.hpp>
#include <nanovg_gl.h>

#include "common/logging.h"
#include "common/settings.h"
#include "common/thread.h"
#include "core/core.h"
#include "core/online_speed_lock.h"
#include "core/openpak/session.h"
#include "harbor_setup/menu.h"
#include "harbor_setup/menu_input.h"
#include "harbor_setup/menu_view.h"
#include "harbor_setup/title_settings.h"
#include "harbor_setup/view.h"
#include "hid_core/frontend/emulated_console.h"
#include "hid_core/frontend/emulated_controller.h"
#include "hid_core/hid_core.h"
#include "input_common/main.h"
#include "video_core/host_screen.h"
#include "common/harbor_crash.h"

// The text font (Noto Sans, OFL-1.1), embedded by CMake.
extern const unsigned char harbor_setup_font[];
extern const std::size_t harbor_setup_font_size;

namespace HarborSetup {

namespace {

namespace NativeButton = Settings::NativeButton;

// ---- The offscreen GL context ----

#ifdef __ANDROID__

struct Egl {
    void* library = nullptr;
    void* gl_library = nullptr;
    EGLDisplay display = EGL_NO_DISPLAY;
    EGLSurface surface = EGL_NO_SURFACE;
    EGLContext context = EGL_NO_CONTEXT;
    PFNEGLGETPROCADDRESSPROC get_proc = nullptr;
} egl;

template <typename T>
T EglFunction(const char* name) {
    return reinterpret_cast<T>(dlsym(egl.library, name));
}

void* GlProc(const char* name) {
    void* proc = egl.get_proc ? reinterpret_cast<void*>(egl.get_proc(name)) : nullptr;
    if (!proc && egl.gl_library) {
        proc = dlsym(egl.gl_library, name);
    }
    return proc;
}

bool CreateGlContext(MenuHost&) {
    egl.library = dlopen("libEGL.so", RTLD_NOW | RTLD_LOCAL);
    egl.gl_library = dlopen("libGLESv2.so", RTLD_NOW | RTLD_LOCAL);
    if (!egl.library) {
        LOG_ERROR(Frontend, "harbor: menu: no EGL library");
        return false;
    }
    const auto get_display = EglFunction<PFNEGLGETDISPLAYPROC>("eglGetDisplay");
    HARBOR_CRUMB("menu: EGL setup");
    const auto initialize = EglFunction<PFNEGLINITIALIZEPROC>("eglInitialize");
    const auto bind_api = EglFunction<PFNEGLBINDAPIPROC>("eglBindAPI");
    const auto choose_config = EglFunction<PFNEGLCHOOSECONFIGPROC>("eglChooseConfig");
    const auto create_pbuffer = EglFunction<PFNEGLCREATEPBUFFERSURFACEPROC>("eglCreatePbufferSurface");
    const auto create_context = EglFunction<PFNEGLCREATECONTEXTPROC>("eglCreateContext");
    const auto make_current = EglFunction<PFNEGLMAKECURRENTPROC>("eglMakeCurrent");
    const auto get_error = EglFunction<PFNEGLGETERRORPROC>("eglGetError");
    egl.get_proc = EglFunction<PFNEGLGETPROCADDRESSPROC>("eglGetProcAddress");
    if (!get_display || !initialize || !bind_api || !choose_config || !create_pbuffer ||
        !create_context || !make_current || !get_error || !egl.get_proc) {
        LOG_ERROR(Frontend, "harbor: menu: incomplete EGL library");
        return false;
    }

    EGLint major = 0, minor = 0;
    egl.display = get_display(EGL_DEFAULT_DISPLAY);
    if (egl.display == EGL_NO_DISPLAY || !initialize(egl.display, &major, &minor)) {
        LOG_ERROR(Frontend, "harbor: menu: EGL did not start (0x{:x})", get_error());
        egl.display = EGL_NO_DISPLAY;
        return false;
    }
    bind_api(EGL_OPENGL_ES_API);
    const EGLint config_attribs[] = {EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_RENDERABLE_TYPE,
                                     EGL_OPENGL_ES3_BIT_KHR, EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8,
                                     EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8, EGL_NONE};
    EGLConfig config{};
    EGLint count = 0;
    if (!choose_config(egl.display, config_attribs, &config, 1, &count) || count < 1) {
        LOG_ERROR(Frontend, "harbor: menu: no EGL config (0x{:x})", get_error());
        return false;
    }
    const EGLint surface_attribs[] = {EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE};
    egl.surface = create_pbuffer(egl.display, config, surface_attribs);
    const EGLint context_attribs[] = {EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE};
    egl.context = create_context(egl.display, config, EGL_NO_CONTEXT, context_attribs);
    if (egl.surface == EGL_NO_SURFACE || egl.context == EGL_NO_CONTEXT ||
        !make_current(egl.display, egl.surface, egl.surface, egl.context)) {
        LOG_ERROR(Frontend, "harbor: menu: no offscreen GL context (0x{:x})", get_error());
        return false;
    }
    if (!gladLoadGLLoader(reinterpret_cast<GLADloadproc>(GlProc))) {
        LOG_ERROR(Frontend, "harbor: menu: GL functions did not load");
        return false;
    }
    LOG_INFO(Frontend, "harbor: menu: offscreen GL {} (EGL {}.{})",
             reinterpret_cast<const char*>(glGetString(GL_VERSION)), major, minor);
    return true;
}

/// The EGL context stays with the thread's process.
void ReleaseGlContext() {}

#else

/// The frontend's context (MenuHost::CreateMenuGl), owned by the menu's thread.
std::unique_ptr<MenuGl> desktop_gl;

void* GlProc(const char* name) {
    return desktop_gl ? desktop_gl->ProcAddress(name) : nullptr;
}

bool CreateGlContext(MenuHost& host) {
    HARBOR_CRUMB("menu: GL setup");
    desktop_gl = host.CreateMenuGl();
    if (!desktop_gl) {
        LOG_ERROR(Frontend, "harbor: menu: no offscreen GL context");
        return false;
    }
    if (!gladLoadGLLoader(reinterpret_cast<GLADloadproc>(GlProc))) {
        LOG_ERROR(Frontend, "harbor: menu: GL functions did not load");
        desktop_gl.reset();
        return false;
    }
    LOG_INFO(Frontend, "harbor: menu: offscreen GL {} ({})",
             reinterpret_cast<const char*>(glGetString(GL_VERSION)),
             reinterpret_cast<const char*>(glGetString(GL_RENDERER)));
    return true;
}

/// The context goes on the thread that made it, before the frontend's toolkit shuts down.
void ReleaseGlContext() {
    desktop_gl.reset();
}

#endif

/// The picture the menu draws into, at the console's resolution.
struct Target {
    GLuint framebuffer = 0;
    GLuint colour = 0;
    GLuint depth_stencil = 0;
    int width = 0;
    int height = 0;

    void Resize(int w, int h) {
        if (w == width && h == height) {
            return;
        }
        if (framebuffer) {
            glDeleteFramebuffers(1, &framebuffer);
            glDeleteRenderbuffers(1, &colour);
            glDeleteRenderbuffers(1, &depth_stencil);
        }
        width = w;
        height = h;
        glGenFramebuffers(1, &framebuffer);
        glGenRenderbuffers(1, &colour);
        glGenRenderbuffers(1, &depth_stencil);
        glBindRenderbuffer(GL_RENDERBUFFER, colour);
        glRenderbufferStorage(GL_RENDERBUFFER, GL_RGBA8, w, h);
        glBindRenderbuffer(GL_RENDERBUFFER, depth_stencil);
        glRenderbufferStorage(GL_RENDERBUFFER, GL_DEPTH24_STENCIL8, w, h);
        glBindFramebuffer(GL_FRAMEBUFFER, framebuffer);
        glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, colour);
        glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_DEPTH_ATTACHMENT, GL_RENDERBUFFER, depth_stencil);
        glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_STENCIL_ATTACHMENT, GL_RENDERBUFFER, depth_stencil);
        if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE) {
            LOG_ERROR(Frontend, "harbor: menu: the {}x{} picture is incomplete", w, h);
        }
    }
};

// ---- Borealis on the console's screen ----

class MenuVideo final : public VideoContext {
public:
    MenuVideo() {
#ifdef __ANDROID__
        vg = nvgCreateGLES2(NVG_STENCIL_STROKES | NVG_ANTIALIAS);
#else
        vg = nvgCreateGL3(NVG_STENCIL_STROKES | NVG_ANTIALIAS);
#endif
    }
    void clear(NVGcolor color) override {
        glClearColor(color.r, color.g, color.b, color.a);
        glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT | GL_STENCIL_BUFFER_BIT);
    }
    void beginFrame() override {}
    void endFrame() override {}
    void resetState() override {
        glDisable(GL_CULL_FACE);
        glDisable(GL_BLEND);
        glDisable(GL_DEPTH_TEST);
        glDisable(GL_SCISSOR_TEST);
        glDisable(GL_STENCIL_TEST);
    }
    double getScaleFactor() override {
        return 1.0;
    }
    NVGcontext* getNVGContext() override {
        return vg;
    }
    void setSwapInterval(int) override {}

private:
    NVGcontext* vg = nullptr;
};

/// Borealis' input, filled once a frame from the console's controllers and touch screen.
class MenuInput final : public brls::InputManager {
public:
    brls::ControllerState state{};
    std::vector<brls::RawTouchState> touches;

    short getControllersConnectedCount() override {
        return 1;
    }
    void updateUnifiedControllerState(brls::ControllerState* out) override {
        for (int i = 0; i < brls::_BUTTON_MAX; i++) {
            out->buttons[i] = state.buttons[i];
        }
        for (int i = 0; i < brls::_AXES_MAX; i++) {
            out->axes[i] = state.axes[i];
        }
    }
    void updateControllerState(brls::ControllerState* out, int) override {
        updateUnifiedControllerState(out);
    }
    bool getKeyboardKeyState(brls::BrlsKeyboardScancode) override {
        return false;
    }
    void updateTouchStates(std::vector<brls::RawTouchState>* out) override {
        *out = touches;
    }
    void updateMouseStates(brls::RawMouseState*) override {}
    void sendRumble(unsigned short, unsigned short, unsigned short) override {}
    void sendRumble(unsigned short, unsigned short, unsigned short, unsigned short, unsigned short) override {}
};

class MenuPlatform final : public brls::DesktopPlatform {
public:
    std::string getName() override {
        return "Harbor";
    }
    void createWindow(std::string, uint32_t, uint32_t, float, float) override {}
    bool mainLoopIteration() override {
        return true;
    }
    brls::AudioPlayer* getAudioPlayer() override {
        return &audio;
    }
    VideoContext* getVideoContext() override {
        return &video;
    }
    brls::InputManager* getInputManager() override {
        return &input;
    }

    brls::NullAudioPlayer audio;
    MenuVideo video;
    MenuInput input;
};

MenuPlatform* platform = nullptr;

// ---- State shared with the frontend's threads ----

MenuHost* menu_host = nullptr;
std::mutex mutex;
std::condition_variable cv;
std::thread thread;
bool stopping = false;
bool want_open = false;
bool want_back = false;
bool page_pending = false;
MenuPage want_page = MenuPage::Menu;
std::atomic_bool open{false};
std::atomic_bool failed{false};

// Host pages (MenuShowHostPage): drawn into the frontend's surface, not the console's screen.
bool standalone = false;          ///< guarded by mutex: a host page is wanted
bool host_page_pending = false;   ///< guarded by mutex
HostPage host_page;               ///< guarded by mutex
HostFrameSink host_sink;          ///< guarded by mutex
std::atomic_bool open_standalone{false}; ///< the open page is a host page (menu thread)
bool host_took_input = false; ///< the open host page is a dialog: the console's input is the menu's
std::mutex host_input_mutex;
std::array<bool, 8> host_buttons{};
std::map<int, std::pair<float, float>> host_touches;
std::optional<std::pair<std::string, bool>> host_notice; ///< guarded by host_input_mutex

// ---- Input from the console ----

constexpr std::size_t ControllerCount = 9; // Players 1-8 and Handheld

/// Keys that drive the menu on the desktop keyboard (Eden's keyboard engine, port 0).
struct MenuKey {
    std::unique_ptr<Common::Input::InputDevice> device;
    std::atomic_bool pressed{false};
    brls::ControllerButton button;
};
std::vector<std::unique_ptr<MenuKey>> menu_keys;

void BindMenuKeys() {
    // Qt key codes: the desktop's keyboard engine names keys by them. Android keyboards reach the
    // menu through the controller mapping instead.
    if (menu_host->IsAndroid()) {
        return;
    }
    const std::pair<int, brls::ControllerButton> keys[] = {
        {0x01000004, brls::BUTTON_A},     // Return
        {0x01000005, brls::BUTTON_A},     // Enter (keypad)
        {0x20, brls::BUTTON_A},           // Space
        {0x01000000, brls::BUTTON_B},     // Escape
        {0x01000003, brls::BUTTON_B},     // Backspace
        {0x01000013, brls::BUTTON_UP},    // Up
        {0x01000015, brls::BUTTON_DOWN},  // Down
        {0x01000012, brls::BUTTON_LEFT},  // Left
        {0x01000014, brls::BUTTON_RIGHT}, // Right
        {0x58, brls::BUTTON_X},           // X
    };
    for (const auto& [code, button] : keys) {
        auto key = std::make_unique<MenuKey>();
        key->button = button;
        key->device = Common::Input::CreateInputDevice(
            Common::ParamPackage{InputCommon::GenerateKeyboardParam(code)});
        if (!key->device) {
            continue;
        }
        auto* raw = key.get();
        key->device->SetCallback({.on_change = [raw](const Common::Input::CallbackStatus& status) {
            raw->pressed = status.button_status.value;
        }});
        menu_keys.push_back(std::move(key));
    }
}

/// Buttons held when the menu opened (the Plus+Minus that opened it) count once released.
std::array<bool, brls::_BUTTON_MAX> held_at_open{};

void ReadInput(MenuActivity* activity) {
    auto& input = platform->input;
    brls::ControllerState state{};
    auto& hid = menu_host->System().HIDCore();
    bool plus = false;
    bool minus = false;
    for (std::size_t index = 0; index < ControllerCount; index++) {
        const auto* controller = hid.GetEmulatedControllerByIndex(index);
        if (!controller) {
            continue;
        }
        const auto buttons = controller->GetButtonsValues();
        const auto sticks = controller->GetSticksValues();
        const auto pressed = [&](int button) { return buttons[button].value; };
        // The console's own buttons, by name: A confirms, B goes back.
        state.buttons[brls::BUTTON_A] |= pressed(NativeButton::A);
        state.buttons[brls::BUTTON_B] |= pressed(NativeButton::B);
        state.buttons[brls::BUTTON_X] |= pressed(NativeButton::X);
        state.buttons[brls::BUTTON_Y] |= pressed(NativeButton::Y);
        state.buttons[brls::BUTTON_LB] |= pressed(NativeButton::L);
        state.buttons[brls::BUTTON_RB] |= pressed(NativeButton::R);
        state.buttons[brls::BUTTON_LT] |= pressed(NativeButton::ZL);
        state.buttons[brls::BUTTON_RT] |= pressed(NativeButton::ZR);
        state.buttons[brls::BUTTON_START] |= pressed(NativeButton::Plus);
        state.buttons[brls::BUTTON_BACK] |= pressed(NativeButton::Minus);
        state.buttons[brls::BUTTON_GUIDE] |= pressed(NativeButton::Home);
        state.buttons[brls::BUTTON_UP] |= pressed(NativeButton::DUp);
        state.buttons[brls::BUTTON_DOWN] |= pressed(NativeButton::DDown);
        state.buttons[brls::BUTTON_LEFT] |= pressed(NativeButton::DLeft);
        state.buttons[brls::BUTTON_RIGHT] |= pressed(NativeButton::DRight);
        const auto& left = sticks[Settings::NativeAnalog::LStick];
        state.buttons[brls::BUTTON_NAV_UP] |= left.y.value > 0.5f;
        state.buttons[brls::BUTTON_NAV_DOWN] |= left.y.value < -0.5f;
        state.buttons[brls::BUTTON_NAV_LEFT] |= left.x.value < -0.5f;
        state.buttons[brls::BUTTON_NAV_RIGHT] |= left.x.value > 0.5f;
        plus |= pressed(NativeButton::Plus);
        minus |= pressed(NativeButton::Minus);
    }
    for (const auto& key : menu_keys) {
        state.buttons[key->button] |= key->pressed.load();
    }
    state.buttons[brls::BUTTON_NAV_UP] |= state.buttons[brls::BUTTON_UP];
    state.buttons[brls::BUTTON_NAV_DOWN] |= state.buttons[brls::BUTTON_DOWN];
    state.buttons[brls::BUTTON_NAV_LEFT] |= state.buttons[brls::BUTTON_LEFT];
    state.buttons[brls::BUTTON_NAV_RIGHT] |= state.buttons[brls::BUTTON_RIGHT];

    for (int i = 0; i < brls::_BUTTON_MAX; i++) {
        if (held_at_open[i]) {
            held_at_open[i] = state.buttons[i];
            state.buttons[i] = false;
        }
    }
    // A host page's surface: its own buttons and touches.
    const bool host = open_standalone.load();
    if (host) {
        std::scoped_lock lk{host_input_mutex};
        constexpr brls::ControllerButton map[] = {brls::BUTTON_A,  brls::BUTTON_B,    brls::BUTTON_X,
                                                  brls::BUTTON_Y,  brls::BUTTON_UP,   brls::BUTTON_DOWN,
                                                  brls::BUTTON_LEFT, brls::BUTTON_RIGHT};
        for (std::size_t i = 0; i < host_buttons.size(); i++) {
            state.buttons[map[i]] |= host_buttons[i];
        }
        state.buttons[brls::BUTTON_NAV_UP] |= state.buttons[brls::BUTTON_UP];
        state.buttons[brls::BUTTON_NAV_DOWN] |= state.buttons[brls::BUTTON_DOWN];
        state.buttons[brls::BUTTON_NAV_LEFT] |= state.buttons[brls::BUTTON_LEFT];
        state.buttons[brls::BUTTON_NAV_RIGHT] |= state.buttons[brls::BUTTON_RIGHT];
    }

    // Assigning a button: the controllers belong to the capture.
    if (activity->Capturing()) {
        state = {};
        held_at_open.fill(true);
    } else if (!host && plus && minus && !held_at_open[brls::BUTTON_START]) {
        // Plus and Minus together close the menu again, as they opened it.
        held_at_open.fill(true);
        state = {};
        MenuClose();
    }
    input.state = state;

    // The touch screen (and the desktop's mouse as touch), in the canvas' units.
    input.touches.clear();
    if (host) {
        std::scoped_lock lk{host_input_mutex};
        for (const auto& [id, position] : host_touches) {
            brls::RawTouchState raw;
            raw.fingerId = id;
            raw.pressed = true;
            raw.position.x = position.first * brls::Application::contentWidth;
            raw.position.y = position.second * brls::Application::contentHeight;
            input.touches.push_back(raw);
        }
        return;
    }
    const auto touch = hid.GetEmulatedConsole()->GetHostTouch();
    for (const auto& finger : touch) {
        if (!finger.pressed) {
            continue;
        }
        brls::RawTouchState raw;
        raw.fingerId = static_cast<int>(finger.id);
        raw.pressed = true;
        raw.position.x = finger.position.x * brls::Application::contentWidth;
        raw.position.y = finger.position.y * brls::Application::contentHeight;
        input.touches.push_back(raw);
    }
}

/// While the menu is open the console gets no input: its controllers are in Eden's configuration
/// mode (Eden's own mapping dialog does the same) and the touch screen is the menu's.
void TakeConsoleInput(bool take) {
    menu_host->OnInputThread([take] {
        auto& hid = menu_host->System().HIDCore();
        for (std::size_t index = 0; index < ControllerCount; index++) {
            if (auto* controller = hid.GetEmulatedControllerByIndex(index)) {
                take ? controller->EnableConfiguration() : controller->DisableConfiguration();
            }
        }
        hid.GetEmulatedConsole()->SetHostOwnsTouch(take);
    });
}

std::pair<int, int> ConsoleResolution() {
    return Settings::IsDockedMode() ? std::pair{1920, 1080} : std::pair{1280, 720};
}

// ---- The thread ----

MenuActivity* activity = nullptr;
Target target;
std::function<void()> after_close;

bool InitBorealis() {
    brls::Platform::APP_LOCALE_DEFAULT = brls::LOCALE_EN_US;
    brls::Platform::factory = [] () -> brls::Platform* {
        platform = new MenuPlatform();
        return platform;
    };
    try {
        if (!brls::Application::init()) {
            LOG_ERROR(Frontend, "harbor: menu: Borealis did not start");
            return false;
        }
        brls::Application::createWindow("Harbor");
        brls::Application::loadFontFromMemory(brls::FONT_REGULAR, const_cast<unsigned char*>(harbor_setup_font),
                                              harbor_setup_font_size, false);
        brls::Application::setGlobalQuit(false);
        ApplyBorealisStyle();
    } catch (const std::exception& e) {
        LOG_ERROR(Frontend, "harbor: menu: Borealis stopped: {}", e.what());
        return false;
    }
    BindMenuKeys();
    return true;
}

void CloseNow() {
    if (!open) {
        return;
    }
    open = false;
    if (open_standalone.exchange(false)) {
        LOG_INFO(Frontend, "harbor: host page closed");
        if (std::exchange(host_took_input, false)) {
            TakeConsoleInput(false);
        }
        std::scoped_lock lk{host_input_mutex};
        host_buttons.fill(false);
        host_touches.clear();
    } else {
        VideoCore::HostScreen::Hide();
        TakeConsoleInput(false);
        LOG_INFO(Frontend, "harbor: menu closed");
    }
    if (auto then = std::exchange(after_close, nullptr)) {
        then();
    }
}

void OpenNow(MenuPage page) {
    if (!open) {
        held_at_open.fill(true);
        TakeConsoleInput(true);
        open = true;
    }
    activity->Show(page);
    VideoCore::HostScreen::Show();
}

void OpenHostNow(const HostPage& page) {
    if (open && !open_standalone) {
        // From the console's screen to a host page: the console's input and picture come back first.
        VideoCore::HostScreen::Hide();
        TakeConsoleInput(false);
        open = false;
    }
    if (!open) {
        held_at_open.fill(true);
        open = true;
        open_standalone = true;
    }
    LOG_INFO(Frontend, "harbor: host page {}", static_cast<int>(page.kind));
    // A dialog over a running console: the console gets no input while it is answered.
    const bool take = page.kind == HostPageKind::Dialog;
    if (take != host_took_input) {
        TakeConsoleInput(take);
        host_took_input = take;
    }
    activity->ShowHost(page);
}

/// How long OpenPak may refuse this console's identity before the menu offers a new console: the
/// server's claim (45 s) plus the re-sign-in attempts after it (15 s, then every 30 s).
constexpr auto IdentityRetryWindow = std::chrono::seconds(120);

/// The size Borealis lays the pages out for. Its own, not the picture's: the FPS line
/// (DrawHud) sizes the picture first when it is on, and Borealis then never got a size and
/// drew nothing (a black menu).
std::pair<int, int> canvas_size{};

void DrawFrame() {
    const auto [width, height] = ConsoleResolution();
    target.Resize(width, height);
    if (canvas_size != std::pair{width, height}) {
        canvas_size = {width, height};
        // At once (onWindowResized waits 100 ms): the design canvas scales to the new size.
        brls::Application::setWindowSize(width, height);
        FitCanvas();
    }
    glBindFramebuffer(GL_FRAMEBUFFER, target.framebuffer);
    glViewport(0, 0, width, height);

    ReadInput(activity);
    std::optional<std::pair<std::string, bool>> notice;
    {
        std::scoped_lock lk{host_input_mutex};
        notice = std::exchange(host_notice, std::nullopt);
    }
    if (notice && open_standalone) {
        activity->HostPageNotice(notice->first, notice->second);
    }
    activity->Tick();
    brls::Application::mainLoop();

    auto frame = std::make_shared<VideoCore::HostScreen::Frame>();
    frame->width = static_cast<u32>(width);
    frame->height = static_cast<u32>(height);
    frame->rgba.resize(static_cast<std::size_t>(width) * height * 4);
    glPixelStorei(GL_PACK_ALIGNMENT, 4);
    std::vector<u8> rows(frame->rgba.size());
    glReadPixels(0, 0, width, height, GL_RGBA, GL_UNSIGNED_BYTE, rows.data());
    // GL's rows start at the bottom.
    const std::size_t stride = static_cast<std::size_t>(width) * 4;
    for (int y = 0; y < height; y++) {
        std::memcpy(frame->rgba.data() + static_cast<std::size_t>(y) * stride,
                    rows.data() + static_cast<std::size_t>(height - 1 - y) * stride, stride);
    }
    if (open_standalone) {
        HostFrameSink sink;
        {
            std::scoped_lock lk{mutex};
            sink = host_sink;
        }
        if (sink) {
            sink(std::move(frame));
        }
    } else if (open) {
        VideoCore::HostScreen::Publish(std::move(frame));
    }
}

bool hud_shown = false;
bool hud_dirty = false;

struct HudSnapshot {
    std::optional<std::string> text;
    std::optional<HudPopover> popover;
    int width = 0;
    int height = 0;
    bool operator==(const HudSnapshot&) const = default;
};
std::optional<HudSnapshot> last_hud;

/// Draws a sleek translucent popover card in the bottom-right corner of the console screen.
void DrawPopoverCard(NVGcontext* vg, const HudPopover& pop, int width, int height, float scale) {
    const float margin = 20.0f * scale;
    const float card_w = std::min(430.0f * scale, static_cast<float>(width) - 2.0f * margin);
    const float pad_x = 18.0f * scale;
    const float pad_top = 15.0f * scale;
    const float pad_bottom = 13.0f * scale;
    const float inner_w = card_w - 2.0f * pad_x;
    const float key_col_w = 56.0f * scale;
    const float key_gap = 12.0f * scale;
    const float label_w = inner_w - key_col_w - key_gap;
    const float row_h = 25.0f * scale;
    const float radius = 10.0f * scale;

    const int font = brls::Application::getFont(brls::FONT_REGULAR);
    nvgFontFaceId(vg, font);

    // Measure dynamic height before drawing the background card.
    float content_h = 22.0f * scale; // title
    float subtitle_h = 0.0f;
    if (!pop.subtitle.empty()) {
        nvgFontSize(vg, 13.5f * scale);
        nvgTextAlign(vg, NVG_ALIGN_LEFT | NVG_ALIGN_TOP);
        nvgTextLineHeight(vg, 1.3f);
        float bounds[4]{};
        nvgTextBoxBounds(vg, 0.0f, 0.0f, inner_w, pop.subtitle.c_str(), nullptr, bounds);
        subtitle_h = std::max(18.0f * scale, bounds[3] - bounds[1]);
        content_h += 6.0f * scale + subtitle_h;
    }
    if (!pop.items.empty()) {
        content_h += 10.0f * scale + static_cast<float>(pop.items.size()) * row_h;
    }
    if (!pop.footer.empty()) {
        content_h += 10.0f * scale + 18.0f * scale;
    }

    const float card_h = pad_top + content_h + pad_bottom;
    const float card_x = static_cast<float>(width) - margin - card_w;
    const float card_y = static_cast<float>(height) - margin - card_h;

    // Soft drop shadow behind card.
    NVGpaint shadow = nvgBoxGradient(vg, card_x, card_y + 3.0f * scale, card_w, card_h, radius,
                                     16.0f * scale, nvgRGBA(0, 0, 0, 120), nvgRGBA(0, 0, 0, 0));
    nvgBeginPath(vg);
    nvgRect(vg, card_x - 16.0f * scale, card_y - 12.0f * scale, card_w + 32.0f * scale,
            card_h + 32.0f * scale);
    nvgRoundedRect(vg, card_x, card_y, card_w, card_h, radius);
    nvgPathWinding(vg, NVG_HOLE);
    nvgFillPaint(vg, shadow);
    nvgFill(vg);

    // Translucent dark card body + crisp hairline border.
    nvgBeginPath(vg);
    nvgRoundedRect(vg, card_x, card_y, card_w, card_h, radius);
    nvgFillColor(vg, nvgRGBA(20, 24, 31, 232));
    nvgFill(vg);
    nvgStrokeColor(vg, nvgRGBA(255, 255, 255, 48));
    nvgStrokeWidth(vg, std::max(1.0f, 1.25f * scale));
    nvgStroke(vg);

    // Switch-cyan accent bar along the top edge.
    nvgBeginPath(vg);
    nvgRoundedRect(vg, card_x + pad_x, card_y + 2.0f * scale, 48.0f * scale, 3.0f * scale,
                   1.5f * scale);
    nvgFillColor(vg, nvgRGBA(0, 195, 227, 255));
    nvgFill(vg);

    float y = card_y + pad_top;
    const float x = card_x + pad_x;

    // Title.
    nvgFontSize(vg, 17.0f * scale);
    nvgTextAlign(vg, NVG_ALIGN_LEFT | NVG_ALIGN_TOP);
    nvgFillColor(vg, nvgRGBA(255, 255, 255, 255));
    nvgText(vg, x, y, pop.title.c_str(), nullptr);
    y += 22.0f * scale;

    // Optional onboarding / contextual tip.
    if (!pop.subtitle.empty()) {
        y += 6.0f * scale;
        nvgFontSize(vg, 13.5f * scale);
        nvgTextAlign(vg, NVG_ALIGN_LEFT | NVG_ALIGN_TOP);
        nvgTextLineHeight(vg, 1.3f);
        nvgFillColor(vg, nvgRGBA(138, 228, 255, 255));
        nvgTextBox(vg, x, y, inner_w, pop.subtitle.c_str(), nullptr);
        y += subtitle_h;
    }

    // Shortcut rows with keycap pills.
    if (!pop.items.empty()) {
        y += 10.0f * scale;
        const float pill_h = 20.0f * scale;
        const float pill_r = 4.5f * scale;
        for (const auto& item : pop.items) {
            const float pill_y = y + (row_h - pill_h) * 0.5f;
            nvgBeginPath(vg);
            nvgRoundedRect(vg, x, pill_y, key_col_w, pill_h, pill_r);
            nvgFillColor(vg, nvgRGBA(255, 255, 255, 26));
            nvgFill(vg);
            nvgStrokeColor(vg, nvgRGBA(255, 255, 255, 78));
            nvgStrokeWidth(vg, std::max(1.0f, 1.0f * scale));
            nvgStroke(vg);

            nvgFontSize(vg, 12.5f * scale);
            nvgTextAlign(vg, NVG_ALIGN_CENTER | NVG_ALIGN_MIDDLE);
            nvgFillColor(vg, nvgRGBA(255, 255, 255, 255));
            nvgText(vg, x + key_col_w * 0.5f, pill_y + pill_h * 0.5f + 0.5f * scale,
                    item.key.c_str(), nullptr);

            nvgFontSize(vg, 13.5f * scale);
            nvgTextAlign(vg, NVG_ALIGN_LEFT | NVG_ALIGN_MIDDLE);
            nvgFillColor(vg, nvgRGBA(236, 240, 246, 255));
            nvgText(vg, x + key_col_w + key_gap, y + row_h * 0.5f, item.label.c_str(), nullptr);
            static_cast<void>(label_w);
            y += row_h;
        }
    }

    // Divider and footer hint.
    if (!pop.footer.empty()) {
        y += 5.0f * scale;
        nvgBeginPath(vg);
        nvgMoveTo(vg, x, y);
        nvgLineTo(vg, x + inner_w, y);
        nvgStrokeColor(vg, nvgRGBA(255, 255, 255, 30));
        nvgStrokeWidth(vg, std::max(1.0f, 1.0f * scale));
        nvgStroke(vg);
        y += 5.0f * scale;

        nvgFontSize(vg, 12.5f * scale);
        nvgTextAlign(vg, NVG_ALIGN_LEFT | NVG_ALIGN_TOP);
        nvgFillColor(vg, nvgRGBA(175, 186, 200, 240));
        nvgText(vg, x, y, pop.footer.c_str(), nullptr);
    }
}

/// The FPS line, toasts, and optional controls popover on the console's screen while the menu is
/// closed (desktop), composited over the console's picture via VideoCore::HostScreen.
void DrawHud() {
    const auto text = menu_host->HudText();
    const auto popover = menu_host->Popover();
    if (!text && !popover) {
        if (hud_shown) {
            VideoCore::HostScreen::PublishOverlay(nullptr);
            hud_shown = false;
            last_hud.reset();
        }
        return;
    }
    const auto [width, height] = ConsoleResolution();
    const HudSnapshot snapshot{text, popover, width, height};
    if (hud_shown && last_hud == snapshot) {
        return;
    }

    target.Resize(width, height);
    glBindFramebuffer(GL_FRAMEBUFFER, target.framebuffer);
    glViewport(0, 0, width, height);
    glClearColor(0, 0, 0, 0);
    glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT | GL_STENCIL_BUFFER_BIT);

    NVGcontext* vg = platform->video.getNVGContext();
    const float scale = static_cast<float>(width) / 1280.0f;
    nvgBeginFrame(vg, static_cast<float>(width), static_cast<float>(height), 1.0f);
    nvgFontFaceId(vg, brls::Application::getFont(brls::FONT_REGULAR));
    if (text) {
        nvgFontSize(vg, 17.0f * scale);
        nvgTextAlign(vg, NVG_ALIGN_LEFT | NVG_ALIGN_TOP);
        float y = 10.0f * scale;
        std::size_t start = 0;
        while (start <= text->size()) {
            const std::size_t end = std::min(text->find('\n', start), text->size());
            const std::string line = text->substr(start, end - start);
            // A long notice wraps within the picture.
            const float box = static_cast<float>(width) - 24.0f * scale;
            float bounds[4]{};
            nvgTextBoxBounds(vg, 12.0f * scale, y, box, line.c_str(), nullptr, bounds);
            nvgFillColor(vg, nvgRGBA(0, 0, 0, 200));
            nvgTextBox(vg, 13.0f * scale, y + 1.5f * scale, box, line.c_str(), nullptr);
            nvgFillColor(vg, nvgRGBA(255, 255, 255, 255));
            nvgTextBox(vg, 12.0f * scale, y, box, line.c_str(), nullptr);
            y += std::max(22.0f * scale, bounds[3] - bounds[1] + 4.0f * scale);
            start = end + 1;
        }
    }
    if (popover) {
        DrawPopoverCard(vg, *popover, width, height, scale);
    }
    nvgEndFrame(vg);

    auto frame = std::make_shared<VideoCore::HostScreen::Frame>();
    frame->width = static_cast<u32>(width);
    frame->height = static_cast<u32>(height);
    frame->rgba.resize(static_cast<std::size_t>(width) * height * 4);
    std::vector<u8> rows(frame->rgba.size());
    glPixelStorei(GL_PACK_ALIGNMENT, 4);
    glReadPixels(0, 0, width, height, GL_RGBA, GL_UNSIGNED_BYTE, rows.data());
    const std::size_t stride = static_cast<std::size_t>(width) * 4;
    for (int row = 0; row < height; row++) {
        std::memcpy(frame->rgba.data() + static_cast<std::size_t>(row) * stride,
                    rows.data() + static_cast<std::size_t>(height - 1 - row) * stride, stride);
    }
    VideoCore::HostScreen::PublishOverlay(std::move(frame));
    hud_shown = true;
    last_hud = snapshot;
}

void Run() {
    HARBOR_CRUMB("menu: thread runs");
    Common::SetCurrentThreadName("HarborMenu");
    // No GL is retried at the next open; Borealis that would not start is not (it starts once).
    const bool gl = CreateGlContext(*menu_host);
    if (!gl || !InitBorealis()) {
        failed = !gl;
        ReleaseGlContext();
        std::scoped_lock lk{mutex};
        want_open = false;
        return;
    }
    activity = new MenuActivity(*menu_host, [](std::function<void()> then) {
        bool host;
        {
            std::scoped_lock lk{mutex};
            host = standalone;
        }
        if (host) {
            // A host page stays up until its surface goes; what was asked for runs now.
            if (then) {
                then();
            }
            return;
        }
        after_close = std::move(then);
        std::scoped_lock lk{mutex};
        want_open = false;
    });
    brls::Application::pushActivity(activity, brls::TransitionAnimation::NONE);
    LOG_INFO(Frontend, "harbor: menu ready");

    using Clock = std::chrono::steady_clock;
    constexpr auto FrameTime = std::chrono::microseconds(16'667);
    std::unique_lock lk{mutex};
    while (!stopping) {
        if (!want_open) {
            lk.unlock();
            CloseNow();
            if (menu_host->HasHud()) {
                DrawHud();
            }
            lk.lock();
            if (menu_host->HasHud()) {
                // The FPS line is redrawn twice a second, or immediately when woken by MenuRefreshHud.
                cv.wait_for(lk, std::chrono::milliseconds(500),
                            [] { return stopping || want_open || hud_dirty; });
                hud_dirty = false;
            } else {
                cv.wait(lk, [] { return stopping || want_open; });
            }
            continue;
        }
        const auto page = want_page;
        const bool show_page = std::exchange(page_pending, false);
        const bool show_host = std::exchange(host_page_pending, false);
        const auto host = host_page;
        const bool back = std::exchange(want_back, false);
        lk.unlock();
        const auto start = Clock::now();
        if (show_host) {
            OpenHostNow(host);
        } else if (!open || show_page) {
            OpenNow(page);
        }
        if (back) {
            activity->Back();
        }
        try {
            menu_host->MenuThreadFrame([] { DrawFrame(); });
        } catch (const std::exception& e) {
            LOG_ERROR(Frontend, "harbor: menu: {}", e.what());
        }
        lk.lock();
        cv.wait_until(lk, start + FrameTime, [] { return stopping || want_back || !want_open; });
    }
    lk.unlock();
    ReleaseGlContext();
}

} // namespace

void MenuSetHost(MenuHost& host) {
    HARBOR_CRUMB("menu: MenuSetHost");
    menu_host = &host;
    StartPowerKey(host.System());
    // A game's own Display & Performance values, applied while it runs in the HOME session.
    TitleSettings::Install(host.System());
    // Online play locks the speed to 100%; the user who had chosen another speed is told.
    Core::OnlineSpeedLock::SetNoticeHandler([](const std::string& text) {
        if (menu_host) {
            menu_host->HostNotice(text);
        }
    });
    // OpenPak refused this console's identity (another live console has it): the menu offers to
    // make this one a new console, on every frontend alike.
    // OpenPak refused this console's identity because another live console claims it. Most often
    // that is this console's own last process (killed before it could end its session): Harbor
    // signs in again by itself (session.cpp, ResignInLoop) once the claim lapses. Only a refusal
    // that outlasts that (a real second copy) offers to make this one a new console.
    OpenPak::Session::SetDeviceIdInUseHook([] {
        LOG_INFO(Frontend, "harbor: OpenPak refused this console's identity; signing in again by itself");
        if (menu_host) {
            menu_host->HostNotice("Signing in to OpenPak…");
        }
        std::thread([] {
            Common::SetCurrentThreadName("HarborIdentityWait");
            const auto deadline = std::chrono::steady_clock::now() + IdentityRetryWindow;
            while (std::chrono::steady_clock::now() < deadline) {
                {
                    std::scoped_lock lk{mutex};
                    if (stopping) {
                        return;
                    }
                }
                if (!OpenPak::Session::DeviceIdInUse()) {
                    LOG_INFO(Frontend, "harbor: signed in to OpenPak again; no new console needed");
                    return;
                }
                std::this_thread::sleep_for(std::chrono::seconds(1));
            }
            // Still refused: wait for the menu to be free, then offer the new console.
            while (OpenPak::Session::DeviceIdInUse()) {
                {
                    std::scoped_lock lk{mutex};
                    if (stopping) {
                        return;
                    }
                    if (!want_open) {
                        break;
                    }
                }
                std::this_thread::sleep_for(std::chrono::seconds(1));
            }
            if (OpenPak::Session::DeviceIdInUse()) {
                LOG_INFO(Frontend, "harbor: menu: this console's identity is still in use elsewhere; "
                                   "offering a new console");
                MenuOpen(MenuPage::Console);
            }
        }).detach();
    });
    if (host.HasHud()) {
        // The FPS line is drawn by the menu's thread, so it starts now (closed).
        std::scoped_lock lk{mutex};
        thread = std::thread(Run);
    }
}

void MenuOpen(MenuPage page) {
    if (!menu_host) {
        LOG_WARNING(Frontend, "harbor: the menu cannot open here");
        return;
    }
    std::scoped_lock lk{mutex};
    if (standalone) {
        LOG_INFO(Frontend, "harbor: menu page {} not opened: a host page is up", static_cast<int>(page));
        return;
    }
    if (failed && thread.joinable()) {
        // The last start found no GL: try again.
        thread.join();
        failed = false;
    }
    LOG_INFO(Frontend, "harbor: menu open ({})", static_cast<int>(page));
    want_open = true;
    want_page = page;
    page_pending = true;
    if (!thread.joinable()) {
        thread = std::thread(Run);
    }
    cv.notify_all();
}

void MenuClose() {
    std::scoped_lock lk{mutex};
    if (standalone) {
        return; // a host page stays until its surface goes (MenuEndHostPage)
    }
    want_open = false;
    cv.notify_all();
}

bool MenuIsOpen() {
    std::scoped_lock lk{mutex};
    return want_open;
}

void MenuBack() {
    std::scoped_lock lk{mutex};
    if (want_open) {
        want_back = true;
        cv.notify_all();
    }
}

void MenuOfferCrashReport() {
    {
        std::scoped_lock lk{mutex};
        static bool started = false;
        if (!menu_host || started) {
            return;
        }
        started = true;
    }
    using Common::HarborCrash::Consent;
    if (Common::HarborCrash::GetConsent() != Consent::Unasked && !Common::HarborCrash::PeekOffer()) {
        return;
    }
    LOG_INFO(Frontend, "harbor: crash reports: the question or a report waits for the console's picture");
    // A thread of its own that ends by itself; detached, as the process may end without a shutdown.
    std::thread([] {
        Common::SetCurrentThreadName("HarborCrashOffer");
        while (true) {
            {
                std::scoped_lock lk{mutex};
                if (stopping) {
                    return;
                }
                if (VideoCore::HostScreen::GuestFrameShown() && !want_open) {
                    break;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
        }
        MenuOpen(MenuPage::CrashReport);
    }).detach();
}

std::string status_text; ///< MenuPage::Status, guarded by mutex

void MenuShowStatus(std::string text) {
    {
        std::scoped_lock lk{mutex};
        status_text = std::move(text);
    }
    MenuOpen(MenuPage::Status);
}

std::string MenuStatusText() {
    std::scoped_lock lk{mutex};
    return status_text;
}

void MenuShowHostPage(HostPage page, HostFrameSink sink) {
    if (!menu_host) {
        LOG_WARNING(Frontend, "harbor: host pages cannot be shown here");
        return;
    }
    std::scoped_lock lk{mutex};
    if (failed && thread.joinable()) {
        thread.join();
        failed = false;
    }
    standalone = true;
    host_page = std::move(page);
    host_page_pending = true;
    host_sink = std::move(sink);
    want_open = true;
    if (!thread.joinable()) {
        thread = std::thread(Run);
    }
    cv.notify_all();
}

void MenuEndHostPage() {
    std::scoped_lock lk{mutex};
    if (!standalone) {
        return;
    }
    standalone = false;
    host_page_pending = false;
    host_sink = nullptr;
    want_open = false;
    cv.notify_all();
}

bool MenuHostPageShown() {
    std::scoped_lock lk{mutex};
    return standalone;
}

bool MenuHostReady() {
    std::scoped_lock lk{mutex};
    return menu_host != nullptr && !failed;
}

void MenuHostButton(HostButton button, bool pressed) {
    std::scoped_lock lk{host_input_mutex};
    host_buttons[static_cast<std::size_t>(button)] = pressed;
}

void MenuHostTouch(int id, float x, float y, bool down) {
    std::scoped_lock lk{host_input_mutex};
    if (down) {
        host_touches[id] = {std::clamp(x, 0.0f, 1.0f), std::clamp(y, 0.0f, 1.0f)};
    } else {
        host_touches.erase(id);
    }
}

void MenuHostPageNotice(std::string text, bool bad) {
    std::scoped_lock lk{host_input_mutex};
    host_notice = std::pair{std::move(text), bad};
}

void MenuRefreshHud() {
    std::scoped_lock lk{mutex};
    hud_dirty = true;
    cv.notify_all();
}

void MenuShutdown() {
    {
        std::scoped_lock lk{mutex};
        stopping = true;
        want_open = false;
        cv.notify_all();
    }
    if (thread.joinable()) {
        thread.join();
    }
}

} // namespace HarborSetup
