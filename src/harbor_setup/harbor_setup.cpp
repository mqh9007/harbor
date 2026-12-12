// SPDX-FileCopyrightText: 2026 tobagin
// SPDX-License-Identifier: AGPL-3.0-only

#include <chrono>
#include <cstdlib>
#include <exception>

#include <borealis.hpp>

#include "common/fs/path_util.h"
#include "common/logging.h"
#include "frontend_common/firmware_manager.h"
#include "harbor_setup/harbor_setup.h"
#include "harbor_setup/host.h"
#include "harbor_setup/keys.h"
#include "harbor_setup/view.h"
#include "harbor_setup/wizard.h"

#ifdef _WIN32
#include <SDL3/SDL_system.h>
#include <windows.h>
#endif

// The text font (Noto Sans, OFL-1.1), embedded by CMake.
extern const unsigned char harbor_setup_font[];
extern const std::size_t harbor_setup_font_size;

namespace HarborSetup {

namespace {
Wizard* active_wizard = nullptr; // only touched on the wizard's own thread

#ifdef _WIN32
bool SDLCALL SuppressF10MenuHook(void*, MSG* msg) {
    if ((msg->message == WM_SYSKEYDOWN || msg->message == WM_SYSKEYUP) && msg->wParam == VK_F10) {
        // On Windows, F10 as a system key makes DefWindowProc send WM_SYSCOMMAND(SC_KEYMENU) and
        // enter a blocking modal menu loop that freezes SDL3's event and render loop.
        msg->message = (msg->message == WM_SYSKEYDOWN) ? WM_KEYDOWN : WM_KEYUP;
    }
    return true;
}
#endif
} // namespace

void RequestBack() {
    brls::sync([] {
        if (!active_wizard) {
            return;
        }
        if (active_wizard->OnWelcome()) {
            // Behaviour follows the Ryujinx Harbor (MIT-licensed Ryujinx base): back on the first
            // page leaves the app; the setup is not completed.
            LOG_INFO(Frontend, "harbor: back on Welcome: leaving the setup");
            brls::Application::quit();
            return;
        }
        active_wizard->Back();
    });
}

void ReportPickerFailure(const std::string& message) {
    brls::sync([message] {
        if (active_wizard) {
            active_wizard->PickerFailed(message);
        }
    });
}

Readiness CheckReadiness() {
    Readiness readiness;
    readiness.keys_usable = KeysUsable();
    if (readiness.keys_usable) {
        const auto firmware = FirmwareManager::InspectInstalledFirmware();
        readiness.firmware_present = firmware.present;
        readiness.qlaunch = firmware.has_qlaunch;
        readiness.firmware_version = firmware.version;
        if (firmware.present && firmware.version.empty()) {
            readiness.firmware_problem =
                "The installed firmware cannot be read with these keys. Install it again.";
        } else if (firmware.present && !firmware.has_qlaunch) {
            readiness.firmware_problem = "The installed firmware " + firmware.version +
                                         " has no HOME menu (qlaunch). Install firmware " +
                                         std::string(FirmwareManager::HarborSupportedFirmwareLabel) + ".";
        }
    }
    readiness.record_completed = LoadRecord(RecordPath()).completed;
    return readiness;
}

int RunWizard(Host& host) {
    static bool ran = false;
    if (ran) {
        // Borealis keeps static state that cannot be rebuilt in the same process.
        LOG_ERROR(Frontend, "harbor: the setup can run once per process");
        return 1;
    }
    ran = true;

    const auto started = std::chrono::steady_clock::now();
    const auto readiness = CheckReadiness();
    const auto device = host.Probe();
    for (const auto& row : RunDeviceCheck(device)) {
        LOG_INFO(Frontend, "harbor: check {}: {} ({})", row.title,
                 row.level == CheckLevel::Pass   ? "pass"
                 : row.level == CheckLevel::Warn ? "warn"
                                                 : "FAIL",
                 row.value);
    }
    LOG_INFO(Frontend, "harbor: readiness keys={} firmware={} qlaunch={} record_completed={}",
             readiness.keys_usable, readiness.firmware_version.empty() ? "none" : readiness.firmware_version,
             readiness.qlaunch, readiness.record_completed);

    // The setup is English only; a fixed locale keeps Borealis from looking for other string tables.
    brls::Platform::APP_LOCALE_DEFAULT = brls::LOCALE_EN_US;

    int exit_code = 1;
    try {
#ifdef __ANDROID__
        VideoContext::FULLSCREEN = true;
#endif
        if (!brls::Application::init()) {
            LOG_ERROR(Frontend, "harbor: Borealis did not start");
            return 1;
        }
#ifdef _WIN32
        struct ClearWinHook {
            ~ClearWinHook() {
                SDL_SetWindowsMessageHook(nullptr, nullptr);
            }
        } clear_win_hook;
        SDL_SetWindowsMessageHook(SuppressF10MenuHook, nullptr);
#endif
        brls::Application::createWindow("Harbor setup");
        brls::Application::loadFontFromMemory(brls::FONT_REGULAR,
                                              const_cast<unsigned char*>(harbor_setup_font),
                                              harbor_setup_font_size, false);

        // Buttons by position, as on a Switch: right A, bottom B, top X, left Y. Borealis reads SDL's
        // positional gamepad buttons as Xbox semantics (bottom = A), so its swap gives the Switch's.
        brls::Application::setSwapInputKeys(true);
        brls::Application::setGlobalQuit(false);
        ApplyBorealisStyle();
        SetDarkTheme(SystemDarkTheme());

        FitCanvas();
        brls::Application::getWindowSizeChangedEvent()->subscribe([] { FitCanvas(); });

        Wizard wizard(host, RecordPath(), readiness, device,
                      [](std::function<void()> work) { brls::sync(work); });
        active_wizard = &wizard;
        wizard.finished = [&exit_code] {
            exit_code = 0;
            brls::Application::quit();
        };
        brls::Application::pushActivity(new WizardActivity(wizard), brls::TransitionAnimation::NONE);

        // Test hook: HARBOR_SETUP_AUTO=1 walks the wizard by itself (with HARBOR_SETUP_PICKS and
        // HARBOR_SETUP_TEXT answering its pickers and fields), as a person pressing A would: a
        // scripted run reaches "Start Harbor" without a keyboard.
        const bool automatic = std::getenv("HARBOR_SETUP_AUTO") != nullptr;
        auto next_step_at = std::chrono::steady_clock::now() + std::chrono::seconds(1);
        Step acted_on = Step::Welcome;
        bool acted = false;
        int actions = 0;

        bool first = true;
        while (brls::Application::mainLoop()) {
            if (automatic && !wizard.Busy() && actions < 80 &&
                std::chrono::steady_clock::now() >= next_step_at) {
                next_step_at = std::chrono::steady_clock::now() + std::chrono::milliseconds(700);
                actions++;
                const Step step = wizard.step();
                if (step != acted_on) {
                    acted_on = step;
                    acted = false;
                }
                const bool pick = !wizard.CanGoNext() && !acted &&
                                  (step == Step::Keys || step == Step::Firmware || step == Step::Games);
                LOG_INFO(Frontend, "harbor: setup auto: page {}, {}", static_cast<int>(step),
                         pick ? "choosing" : wizard.CanGoNext() ? "next" : "skip");
                if (pick) {
                    acted = true;
                    step == Step::Keys       ? wizard.ChooseProdKeys()
                    : step == Step::Firmware ? wizard.ChooseFirmwareFile()
                                             : wizard.AddFolder();
                } else if (wizard.CanGoNext()) {
                    wizard.Next();
                } else if (wizard.CanSkip()) {
                    wizard.Skip();
                }
            }
            if (first) {
                first = false;
                LOG_INFO(Frontend, "harbor: setup window up after {} ms",
                         std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - started)
                             .count());
            }
        }
        active_wizard = nullptr;
    } catch (const std::exception& e) {
        active_wizard = nullptr;
        LOG_ERROR(Frontend, "harbor: setup stopped: {}", e.what());
        return 1;
    }
    LOG_INFO(Frontend, "harbor: setup closed, {}", exit_code == 0 ? "completed" : "not completed");
    return exit_code;
}

} // namespace HarborSetup
