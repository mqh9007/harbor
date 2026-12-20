// SPDX-FileCopyrightText: Copyright 2026 Eden Emulator Project
// SPDX-License-Identifier: GPL-3.0-or-later

// SPDX-FileCopyrightText: Copyright 2024 yuzu Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#include <chrono>
#include <filesystem>
#include <cstdlib>
#include <thread>
#include <string_view>

#include "common/fs/path_util.h"
#include "common/settings.h"
#include "common/uuid.h"
#include "core/core.h"
#include "core/hle/kernel/k_process.h"
#include "core/core_timing.h"
#include "core/hle/service/acc/profile_manager.h"
#include "core/hle/service/am/applet_data_broker.h"
#include "core/hle/service/am/applet_manager.h"
#include "core/hle/service/am/frontend/applet_cabinet.h"
#include "core/hle/service/am/frontend/applet_controller.h"
#include "core/hle/service/am/frontend/applet_mii_edit_types.h"
#include "core/hle/service/am/frontend/applet_software_keyboard_types.h"
#include "core/hle/service/am/service/storage.h"
#include "core/hle/service/am/window_system.h"
#include "common/fs/path_util.h"
#include "core/openpak/bcat_key_patch.h"
#include "core/openpak/guest_client.h"
#include "core/openpak/real_firmware.h"
#include "core/openpak/session.h"
#include "hid_core/hid_types.h"
#include "core/hle/service/am/process_creation.h"
#include "common/harbor_crash.h"

namespace Service::AM {

namespace {

constexpr u32 LaunchParameterAccountPreselectedUserMagic = 0xC79497CA;

struct LaunchParameterAccountPreselectedUser {
    u32 magic;
    u32 is_account_selected;
    Common::UUID current_user;
    INSERT_PADDING_BYTES(0x70);
};
static_assert(sizeof(LaunchParameterAccountPreselectedUser) == 0x88);

AppletStorageChannel& InitializeFakeCallerApplet(Core::System& system, std::shared_ptr<Applet>& applet) {
    applet->caller_applet_broker = std::make_shared<AppletDataBroker>(system);
    return applet->caller_applet_broker->GetInData();
}

void PushInShowQlaunch(Core::System& system, AppletStorageChannel& channel) {
    const CommonArguments arguments{
        .arguments_version = CommonArgumentVersion::Version3,
        .size = CommonArgumentSize::Version3,
        .library_version = 0,
        .theme_color = ThemeColor::BasicBlack,
        .play_startup_sound = true,
        .system_tick = system.CoreTiming().GetClockTicks(),
    };

    std::vector<u8> argument_data(sizeof(arguments));
    std::memcpy(argument_data.data(), &arguments, sizeof(arguments));
    channel.Push(system.Kernel(), std::make_shared<IStorage>(system, std::move(argument_data)));
}

void PushInShowAlbum(Core::System& system, AppletStorageChannel& channel) {
    const CommonArguments arguments{
        .arguments_version = CommonArgumentVersion::Version3,
        .size = CommonArgumentSize::Version3,
        .library_version = 1,
        .theme_color = ThemeColor::BasicBlack,
        .play_startup_sound = true,
        .system_tick = system.CoreTiming().GetClockTicks(),
    };

    std::vector<u8> argument_data(sizeof(arguments));
    std::vector<u8> settings_data{2};
    std::memcpy(argument_data.data(), &arguments, sizeof(arguments));
    channel.Push(system.Kernel(), std::make_shared<IStorage>(system, std::move(argument_data)));
    channel.Push(system.Kernel(), std::make_shared<IStorage>(system, std::move(settings_data)));
}

void PushInShowController(Core::System& system, AppletStorageChannel& channel) {
    const CommonArguments common_args = {
        .arguments_version = CommonArgumentVersion::Version3,
        .size = CommonArgumentSize::Version3,
        .library_version = static_cast<u32>(Frontend::ControllerAppletVersion::Version8),
        .theme_color = ThemeColor::BasicBlack,
        .play_startup_sound = true,
        .system_tick = system.CoreTiming().GetClockTicks(),
    };

    Frontend::ControllerSupportArgNew user_args = {
        .header = {.player_count_min = 1,
                   .player_count_max = 4,
                   .enable_take_over_connection = true,
                   .enable_left_justify = false,
                   .enable_permit_joy_dual = true,
                   .enable_single_mode = false,
                   .enable_identification_color = false},
        .identification_colors = {},
        .enable_explain_text = false,
        .explain_text = {},
    };

    Frontend::ControllerSupportArgPrivate private_args = {
        .arg_private_size = sizeof(Frontend::ControllerSupportArgPrivate),
        .arg_size = sizeof(Frontend::ControllerSupportArgNew),
        .is_home_menu = true,
        .flag_1 = true,
        .mode = Frontend::ControllerSupportMode::ShowControllerSupport,
        .caller = Frontend::ControllerSupportCaller::
            Application, // switchbrew: Always zero except with
                         // ShowControllerFirmwareUpdateForSystem/ShowControllerKeyRemappingForSystem,
                         // which sets this to the input param
        .style_set = Core::HID::NpadStyleSet::None,
        .joy_hold_type = 0,
    };
    std::vector<u8> common_args_data(sizeof(common_args));
    std::vector<u8> private_args_data(sizeof(private_args));
    std::vector<u8> user_args_data(sizeof(user_args));

    std::memcpy(common_args_data.data(), &common_args, sizeof(common_args));
    std::memcpy(private_args_data.data(), &private_args, sizeof(private_args));
    std::memcpy(user_args_data.data(), &user_args, sizeof(user_args));

    channel.Push(system.Kernel(), std::make_shared<IStorage>(system, std::move(common_args_data)));
    channel.Push(system.Kernel(), std::make_shared<IStorage>(system, std::move(private_args_data)));
    channel.Push(system.Kernel(), std::make_shared<IStorage>(system, std::move(user_args_data)));
}

void PushInShowCabinetData(Core::System& system, AppletStorageChannel& channel) {
    const CommonArguments arguments{
        .arguments_version = CommonArgumentVersion::Version3,
        .size = CommonArgumentSize::Version3,
        .library_version = static_cast<u32>(Frontend::CabinetAppletVersion::Version1),
        .theme_color = ThemeColor::BasicBlack,
        .play_startup_sound = true,
        .system_tick = system.CoreTiming().GetClockTicks(),
    };

    const Frontend::StartParamForAmiiboSettings amiibo_settings{
        .param_1 = 0,
        .applet_mode = system.GetFrontendAppletHolder().GetCabinetMode(),
        .flags = Frontend::CabinetFlags::None,
        .amiibo_settings_1 = 0,
        .device_handle = 0,
        .tag_info{},
        .register_info{},
        .amiibo_settings_3{},
    };

    std::vector<u8> argument_data(sizeof(arguments));
    std::vector<u8> settings_data(sizeof(amiibo_settings));
    std::memcpy(argument_data.data(), &arguments, sizeof(arguments));
    std::memcpy(settings_data.data(), &amiibo_settings, sizeof(amiibo_settings));
    channel.Push(system.Kernel(), std::make_shared<IStorage>(system, std::move(argument_data)));
    channel.Push(system.Kernel(), std::make_shared<IStorage>(system, std::move(settings_data)));
}

void PushInShowMiiEditData(Core::System& system, AppletStorageChannel& channel) {
    struct MiiEditV3 {
        Frontend::MiiEditAppletInputCommon common;
        Frontend::MiiEditAppletInputV3 input;
    };
    static_assert(sizeof(MiiEditV3) == 0x100, "MiiEditV3 has incorrect size.");

    MiiEditV3 mii_arguments{
        .common =
            {
                .version = Frontend::MiiEditAppletVersion::Version3,
                .applet_mode = Frontend::MiiEditAppletMode::ShowMiiEdit,
            },
        .input{},
    };

    std::vector<u8> argument_data(sizeof(mii_arguments));
    std::memcpy(argument_data.data(), &mii_arguments, sizeof(mii_arguments));

    channel.Push(system.Kernel(), std::make_shared<IStorage>(system, std::move(argument_data)));
}

void PushInShowSoftwareKeyboard(Core::System& system, AppletStorageChannel& channel) {
    const CommonArguments arguments{
        .arguments_version = CommonArgumentVersion::Version3,
        .size = CommonArgumentSize::Version3,
        .library_version = static_cast<u32>(Frontend::SwkbdAppletVersion::Version524301),
        .theme_color = ThemeColor::BasicBlack,
        .play_startup_sound = true,
        .system_tick = system.CoreTiming().GetClockTicks(),
    };

    std::vector<char16_t> initial_string(0);

    const Frontend::SwkbdConfigCommon swkbd_config{
        .type = Frontend::SwkbdType::Qwerty,
        .ok_text{},
        .left_optional_symbol_key{},
        .right_optional_symbol_key{},
        .use_prediction = false,
        .key_disable_flags{},
        .initial_cursor_position = Frontend::SwkbdInitialCursorPosition::Start,
        .header_text{},
        .sub_text{},
        .guide_text{},
        .max_text_length = 500,
        .min_text_length = 0,
        .password_mode = Frontend::SwkbdPasswordMode::Disabled,
        .text_draw_type = Frontend::SwkbdTextDrawType::Box,
        .enable_return_button = true,
        .use_utf8 = false,
        .use_blur_background = true,
        .initial_string_offset{},
        .initial_string_length = static_cast<u32>(initial_string.size()),
        .user_dictionary_offset{},
        .user_dictionary_entries{},
        .use_text_check = false,
    };

    Frontend::SwkbdConfigNew swkbd_config_new{};

    std::vector<u8> argument_data(sizeof(arguments));
    std::vector<u8> swkbd_data(sizeof(swkbd_config) + sizeof(swkbd_config_new));
    std::vector<u8> work_buffer(swkbd_config.initial_string_length * sizeof(char16_t));

    std::memcpy(argument_data.data(), &arguments, sizeof(arguments));
    std::memcpy(swkbd_data.data(), &swkbd_config, sizeof(swkbd_config));
    std::memcpy(swkbd_data.data() + sizeof(swkbd_config), &swkbd_config_new,
                sizeof(Frontend::SwkbdConfigNew));
    std::memcpy(work_buffer.data(), initial_string.data(),
                swkbd_config.initial_string_length * sizeof(char16_t));

    channel.Push(system.Kernel(), std::make_shared<IStorage>(system, std::move(argument_data)));
    channel.Push(system.Kernel(), std::make_shared<IStorage>(system, std::move(swkbd_data)));
    channel.Push(system.Kernel(), std::make_shared<IStorage>(system, std::move(work_buffer)));
}

} // namespace

AppletManager::AppletManager(Core::System& system) : m_system(system) {}
AppletManager::~AppletManager() = default;

void AppletManager::CreateAndInsertByFrontendAppletParameters(
    std::unique_ptr<Process> process, const FrontendAppletParameters& params) {
    {
        std::scoped_lock lk{m_lock};
        m_pending_process = std::move(process);
        m_pending_parameters = params;
        m_home_session = IsHomeSessionRoot(params);
        m_power_request = PowerRequest::None;
        m_sleeping = false;
    }
    {
        std::scoped_lock lk{m_ended_lock};
        m_applets_ended = false;
    }
    m_cv.notify_all();
}

void AppletManager::RequestExit() {
    if (!m_home_session) {
        std::scoped_lock lk{m_lock};
        if (m_window_system) {
            m_window_system->OnExitRequested();
        }
        return;
    }

    {
        std::scoped_lock lk{m_lock};
        if (!m_window_system) {
            return;
        }
        m_window_system->RequestShutdownSequence();
    }

    // The sequence terminates what has not exited after its own timeout; this one only bounds
    // the host's wait if the window system stops updating.
    std::unique_lock lk{m_ended_lock};
    if (!m_ended_cv.wait_for(lk, WindowSystem::ShutdownExitTimeout + std::chrono::seconds{2},
                             [this] { return m_applets_ended; })) {
        LOG_WARNING(Service_AM, "am: shutdown: applets still running; the host stops them");
    }
}

void AppletManager::ReleaseFirmwarePrograms() {
    OpenPak::Session::SetRealFirmwarePresenceActive(false);
    std::vector<std::unique_ptr<Process>> programs;
    {
        std::scoped_lock lk{m_lock};
        programs = std::move(m_real_firmware);
        m_real_firmware.clear();
        m_pending_process.reset();
    }
    for (auto& process : programs) {
        process->Finalize();
    }
    if (!programs.empty()) {
        LOG_INFO(Service_AM, "am: {} real firmware program(s) released", programs.size());
    }
}

void AppletManager::RequestPower(PowerRequest request) {
    m_power_request = request;
    LOG_INFO(Service_AM, "HOME menu requested {}; ending the applets first",
             request == PowerRequest::Reboot ? "reboot" : "shutdown");
    {
        std::scoped_lock lk{m_lock};
        if (m_window_system) {
            // The system exits once the last applet has ended (WindowSystem).
            m_window_system->RequestShutdownSequence();
            return;
        }
    }
    m_system.Exit();
}

void AppletManager::OnAppletsEnded() {
    {
        std::scoped_lock lk{m_ended_lock};
        m_applets_ended = true;
    }
    m_ended_cv.notify_all();
}

void AppletManager::PowerButtonMiddlePress() {
    std::scoped_lock lk{m_lock};
    LOG_INFO(Service_AM, "host: power button held (power menu)");
    if (m_window_system) {
        m_window_system->OnSystemButtonPress(SystemButtonType::PowerButtonLongPressing);
    }
}

void AppletManager::PowerButtonShortPress() {
    std::scoped_lock lk{m_lock};
    LOG_INFO(Service_AM, "host: power button pressed");
    if (m_window_system) {
        m_window_system->OnSystemButtonPress(SystemButtonType::PowerButtonShortPressing);
    }
}

void AppletManager::SetSleepHandler(std::function<void(bool)> handler) {
    HARBOR_CRUMB("am: SetSleepHandler");
    std::scoped_lock lk{m_sleep_lock};
    m_sleep_handler = std::move(handler);
}

void AppletManager::OnSleepStateChanged(bool sleeping) {
    m_sleeping = sleeping;
    std::scoped_lock lk{m_sleep_lock};
    if (m_sleep_handler) {
        m_sleep_handler(sleeping);
    }
}

void AppletManager::SetDimHandler(std::function<void(bool)> handler) {
    HARBOR_CRUMB("am: SetDimHandler");
    std::scoped_lock lk{m_sleep_lock};
    m_dim_handler = std::move(handler);
}

void AppletManager::OnDimChanged(bool dimmed) {
    std::scoped_lock lk{m_sleep_lock};
    // Only a change reaches the frontend: idle:sys clears the dimming as it starts, before a
    // frontend may have registered, and that is no change.
    if (m_dimmed == dimmed) {
        return;
    }
    m_dimmed = dimmed;
    if (m_dim_handler) {
        m_dim_handler(dimmed);
    }
}

void AppletManager::ForceTerminateApplication() {
    std::scoped_lock lk{m_lock};
    LOG_INFO(Service_AM, "host: force-terminate application");
    if (m_window_system) {
        m_window_system->RequestForceTerminateApplication();
    }
}

bool AppletManager::IsStarterRunning() {
    std::scoped_lock lk{m_lock};
    return m_window_system != nullptr && m_window_system->IsStarterRunning();
}

void AppletManager::ReleaseForegroundHold(const Applet& child) {
    std::scoped_lock lk{m_lock};
    if (m_window_system) {
        m_window_system->ReleaseForegroundHold(child);
    }
}

void AppletManager::OperationModeChanged() {
    std::scoped_lock lk{m_lock};
    if (m_window_system) {
        m_window_system->OnOperationModeChanged();
    }
}

void AppletManager::SetWindowSystem(WindowSystem* window_system) {
    std::unique_lock lk{m_lock};

    m_window_system = window_system;
    if (!m_window_system) {
        return;
    }

    m_cv.wait(lk, [&] { return m_pending_process != nullptr; });

    const bool home_session = m_home_session.load();
    if (home_session) {
        LOG_INFO(Service_AM, "HOME session: firmware library applets, overlay applet on");
        ::Common::HarborCrash::LogSignalHandlers("at the HOME session start");
    }

    // The firmware's own system programs run with every session, not just HOME and the
    // starter: a directly booted game needs them too. Real-firmware service ownership already
    // suppresses the HLE ports, so without the providers a game touching one of those services
    // parks its sm:GetService forever (Rivals of Aether and ASTRONEER both stall on pctl with
    // no frame and no crash). Keep HOME lifecycle/overlay behavior separate from this bootstrap.
    if (m_real_firmware.empty()) {
        // bcat only accepts OpenPak's articles with its key patch in the load directory, which
        // the loader reads when the process is created.
        OpenPak::BcatKeyPatch::Install(Common::FS::GetEdenPath(Common::FS::EdenPath::LoadDir));
        for (const u64 program_id : OpenPak::RealFirmware::Programs(m_system)) {
            auto process = CreateProcess(m_system, program_id, 0, 0);
            if (!process) {
                LOG_WARNING(Service_AM, "am: real firmware program {:016x} not found", program_id);
                continue;
            }
            process->Run();
            LOG_INFO(Service_AM, "am: real firmware program {:016x} started, code at {:#x}",
                     program_id, GetInteger(process->GetHandle()->GetEntryPoint()));
            m_real_firmware.push_back(std::move(process));
        }
        if (OpenPak::RealFirmware::Hosts(m_system, "friend:u")) {
            OpenPak::Session::SetRealFirmwarePresenceActive(true);
        }
        // What the am program tells the firmware's own modules once they are up.
        std::thread{[this] {
            OpenPak::GuestClient::NotifyOperationMode(m_system);
            OpenPak::GuestClient::PublishDigitalTwin(m_system);
            OpenPak::GuestClient::LinkPenneAccounts(m_system);
            OpenPak::GuestClient::SetNewsPassphrase(m_system);
            OpenPak::GuestClient::SubscribeDefaultNews(m_system);
        }}.detach();
        // OPENPAK_DUMP_THREADS_AFTER=<s>: every guest thread to the log after that many seconds
        // (a hang shows where each thread waits).
        // <user dir>/openpak/dump-threads: dump every guest thread when the file appears, then
        // delete it (adb on Android, where the variable below cannot be set).
        std::thread{[this] {
            const auto trigger =
                Common::FS::GetEdenPath(Common::FS::EdenPath::EdenDir) / "openpak" / "dump-threads";
            while (m_system.IsPoweredOn()) {
                std::this_thread::sleep_for(std::chrono::seconds{1});
                std::error_code ec;
                if (std::filesystem::remove(trigger, ec)) {
                    m_system.LogGuestThreads();
                }
            }
        }}.detach();
        if (const char* after = std::getenv("OPENPAK_DUMP_THREADS_AFTER"); after != nullptr) {
            const int seconds = std::atoi(after);
            std::thread{[this, seconds] {
                std::this_thread::sleep_for(std::chrono::seconds{seconds});
                m_system.LogGuestThreads();
            }}.detach();
        }
    }

    const auto launch_overlay = [&] {
        if (m_window_system->GetOverlayDisplayApplet() != nullptr) {
            return;
        }
        // For tests: a session without the overlay applet, as after the overlay exited.
        if (const char* no_overlay = std::getenv("OPENPAK_NO_OVERLAY_APPLET");
            no_overlay != nullptr && std::string_view{no_overlay} == "1") {
            LOG_WARNING(Service_AM, "am: overlay applet not started (OPENPAK_NO_OVERLAY_APPLET=1); "
                                    "system pop-ups will not show");
            return;
        }
        HARBOR_CRUMB("am: overlay applet load start");
        auto overlay_process =
            CreateProcess(m_system, static_cast<u64>(AppletProgramId::OverlayDisplay), 0, 0);
        HARBOR_CRUMB("am: overlay applet process created");
        if (!overlay_process) {
            LOG_WARNING(Service_AM, "am: overlay applet {:016x} not started; system pop-ups will not show",
                        static_cast<u64>(AppletProgramId::OverlayDisplay));
            return;
        }
        auto overlay_applet = std::make_shared<Applet>(m_system, std::move(overlay_process), false);
        overlay_applet->program_id = static_cast<u64>(AppletProgramId::OverlayDisplay);
        overlay_applet->applet_id = AppletId::OverlayDisplay;
        overlay_applet->type = AppletType::OverlayApplet;
        overlay_applet->library_applet_mode = LibraryAppletMode::PartialForeground;
        overlay_applet->window_visible = true;
        overlay_applet->home_button_short_pressed_blocked = false;
        overlay_applet->home_button_long_pressed_blocked = false;
        (void)m_window_system->TrackApplet(overlay_applet, false);
        HARBOR_CRUMB("am: overlay applet Run");
        overlay_applet->process->Run();
        LOG_INFO(Service_AM, "am: overlay applet {:016x} started as pid {}",
                 overlay_applet->program_id, overlay_applet->aruid.pid);
    };

    // Stock order: the opt-in overlay starts before the frontend's applet. A HOME session follows
    // the console, where am creates the overlay right after the HOME menu applet.
    if (!home_session && Settings::values.enable_overlay) {
        launch_overlay();
    }

    HARBOR_CRUMB("am: root applet (qlaunch) applet creation");
    const auto& params = m_pending_parameters;
    auto applet = std::make_shared<Applet>(m_system, std::move(m_pending_process),
                                           params.applet_id == AppletId::Application);

    applet->program_id = params.program_id;
    applet->applet_id = params.applet_id;
    applet->type = params.applet_type;
    applet->previous_program_index = params.previous_program_index;

    // Push UserChannel data from previous application
    if (params.launch_type == LaunchType::ApplicationInitiated) {
        applet->user_channel_launch_parameter.swap(m_system.GetUserChannel());
    }

    // TODO: Read whether we need a preselected user from NACP?
    // TODO: This can be done quite easily from loader
    // A console with no user yet (first boot of a HOME session) gets no preselected user.
    if (const auto uuid = m_system.GetProfileManager().GetUser(
            static_cast<std::size_t>(Settings::values.current_user.GetValue()));
        uuid.has_value() && uuid->IsValid()) {
        LaunchParameterAccountPreselectedUser lp{};

        lp.magic = LaunchParameterAccountPreselectedUserMagic;
        lp.is_account_selected = 1;
        lp.current_user = *uuid;

        std::vector<u8> buffer(sizeof(LaunchParameterAccountPreselectedUser));
        std::memcpy(buffer.data(), &lp, buffer.size());

        applet->preselected_user_launch_parameter.push_back(std::move(buffer));
    } else {
        LOG_INFO(Service_AM, "no user on this console: no preselected user launch parameter");
    }

    // Starting from frontend, some applets require input data.
    switch (applet->applet_id) {
    case AppletId::QLaunch:
        PushInShowQlaunch(m_system, InitializeFakeCallerApplet(m_system, applet));
        break;
    case AppletId::Cabinet:
        PushInShowCabinetData(m_system, InitializeFakeCallerApplet(m_system, applet));
        break;
    case AppletId::MiiEdit:
        PushInShowMiiEditData(m_system, InitializeFakeCallerApplet(m_system, applet));
        break;
    case AppletId::PhotoViewer:
        PushInShowAlbum(m_system, InitializeFakeCallerApplet(m_system, applet));
        break;
    case AppletId::SoftwareKeyboard:
        PushInShowSoftwareKeyboard(m_system, InitializeFakeCallerApplet(m_system, applet));
        break;
    case AppletId::Controller:
        PushInShowController(m_system, InitializeFakeCallerApplet(m_system, applet));
        break;
    default:
        break;
    }

    // Applet was started by frontend, so it is foreground.
    applet->lifecycle_manager.SetFocusState(m_system.Kernel(), FocusState::InFocus);

    if (applet->applet_id == AppletId::QLaunch) {
        applet->lifecycle_manager.SetFocusHandlingMode(false);
        applet->lifecycle_manager.SetOutOfFocusSuspendingEnabled(false);
        if (!m_window_system->TrackApplet(applet, false)) {
            return;
        }
        m_window_system->RequestHomeMenuToGetForeground();
    } else {
        if (!m_window_system->TrackApplet(applet, true)) {
            return;
        }
        m_window_system->RequestApplicationToGetForeground();
    }

    applet->process->Run();

    if (home_session) {
        launch_overlay();
    }
}

} // namespace Service::AM
