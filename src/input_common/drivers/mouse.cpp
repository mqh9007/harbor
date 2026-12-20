// SPDX-FileCopyrightText: Copyright 2026 Eden Emulator Project
// SPDX-License-Identifier: GPL-3.0-or-later

// SPDX-FileCopyrightText: Copyright 2021 yuzu Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#include <algorithm>
#include <chrono>
#include <cmath>
#include <numbers>
#include <fmt/ranges.h>
#include <math.h>

#include "common/param_package.h"
#include "common/settings.h"
#include "common/steady_clock.h"
#include "input_common/drivers/mouse.h"

namespace InputCommon {
constexpr float default_panning_sensitivity = 0.0010f;
constexpr float default_stick_sensitivity = 0.0006f;
constexpr float default_deadzone_counterweight = 0.01f;
constexpr float default_motion_panning_sensitivity = 2.5f;
constexpr float default_motion_sensitivity = 0.416f;
constexpr float default_gyro_rad_per_px = 0.00005f;
constexpr float max_virtual_pitch_rad = 1.35f; // ~77 deg up/down
constexpr float maximum_rotation_speed = 2.0f;
constexpr float maximum_stick_range = 1.5f;
constexpr int mouse_axis_x = 0;
constexpr int mouse_axis_y = 1;
constexpr int wheel_axis_x = 2;
constexpr int wheel_axis_y = 3;
constexpr PadIdentifier identifier = {
    .guid = Common::UUID{},
    .port = 0,
    .pad = 0,
};

constexpr PadIdentifier motion_identifier = {
    .guid = Common::UUID{},
    .port = 0,
    .pad = 1,
};

constexpr PadIdentifier real_mouse_identifier = {
    .guid = Common::UUID{},
    .port = 1,
    .pad = 0,
};

constexpr PadIdentifier touch_identifier = {
    .guid = Common::UUID{},
    .port = 2,
    .pad = 0,
};

Mouse::Mouse(std::string input_engine_) : InputEngine(std::move(input_engine_)) {
    PreSetController(identifier);
    PreSetController(real_mouse_identifier);
    PreSetController(touch_identifier);
    PreSetController(motion_identifier);

    // Initialize all mouse axis
    PreSetAxis(identifier, mouse_axis_x);
    PreSetAxis(identifier, mouse_axis_y);
    PreSetAxis(identifier, wheel_axis_x);
    PreSetAxis(identifier, wheel_axis_y);
    PreSetAxis(real_mouse_identifier, mouse_axis_x);
    PreSetAxis(real_mouse_identifier, mouse_axis_y);
    PreSetAxis(touch_identifier, mouse_axis_x);
    PreSetAxis(touch_identifier, mouse_axis_y);

    // Initialize variables
    mouse_origin = {};
    last_mouse_position = {};
    wheel_position = {};
    last_mouse_change = {};
    last_motion_change = {};
    pending_motion_delta = {};
    virtual_pitch = 0.0f;
}

void Mouse::UpdateStickInput(Common::SteadyClock::time_point timestamp) {
    if (IsMousePanningEnabled()) {
        const float length = last_mouse_change.Length();

        // Prevent input from exceeding the max range (1.0f) too much,
        // but allow some room to make it easier to sustain
        if (length > maximum_stick_range) {
            last_mouse_change /= length;
            last_mouse_change *= maximum_stick_range;
        }

        SetAxis(identifier, mouse_axis_x, last_mouse_change[0]);
        SetAxis(identifier, mouse_axis_y, -last_mouse_change[1]);

        // Decay input over time
        const float clamped_length = (std::min)(1.0f, length);
        const float decay_strength = Settings::values.mouse_panning_decay_strength.GetValue();
        const float decay = 1 - clamped_length * clamped_length * decay_strength * 0.01f;
        const float min_decay = Settings::values.mouse_panning_min_decay.GetValue();
        const float clamped_decay = (std::min)(1 - min_decay / 100.0f, decay);
        last_mouse_change *= clamped_decay;
    }
}

void Mouse::UpdateMotionInput(Common::SteadyClock::time_point timestamp) {
    const auto raw_delta_us =
        std::chrono::duration_cast<std::chrono::microseconds>(timestamp - last_notify_timestamp)
            .count();

    if (IsMousePanningEnabled()) {
        const u64 delta_us = static_cast<u64>(std::clamp<s64>(raw_delta_us, 1000, 50000));
        const float dt_sec = static_cast<float>(delta_us) * 1e-6f;
        const float x_sens = Settings::values.mouse_panning_x_sensitivity.GetValue();
        const float y_sens = Settings::values.mouse_panning_y_sensitivity.GetValue();

        const float dx = pending_motion_delta[0];
        const float dy = pending_motion_delta[1];
        pending_motion_delta = {};

        // Mouse UP (dy < 0) -> positive pitch (+gyro_x); mouse RIGHT (dx > 0) -> negative yaw (-gyro_z)
        const float d_pitch = -dy * y_sens * default_gyro_rad_per_px;
        const float d_yaw = -dx * x_sens * default_gyro_rad_per_px;

        const float new_pitch =
            std::clamp(virtual_pitch + d_pitch, -max_virtual_pitch_rad, max_virtual_pitch_rad);
        const float applied_d_pitch = new_pitch - virtual_pitch;
        virtual_pitch = new_pitch;

        constexpr float two_pi = 2.0f * std::numbers::pi_v<float>;
        const float gyro_x = std::clamp(applied_d_pitch / (two_pi * dt_sec),
                                        -maximum_rotation_speed, maximum_rotation_speed);
        const float gyro_z = std::clamp(d_yaw / (two_pi * dt_sec),
                                        -maximum_rotation_speed, maximum_rotation_speed);

        SetMotion(motion_identifier, 0, BasicMotion{
            .gyro_x = gyro_x,
            .gyro_y = 0.0f,
            .gyro_z = gyro_z,
            .accel_x = 0.0f,
            .accel_y = -std::sin(virtual_pitch),
            .accel_z = -std::cos(virtual_pitch),
            .delta_timestamp = delta_us,
        });
        return;
    }

    const float sensitivity = default_motion_sensitivity;

    const float rotation_velocity = std::sqrt(last_motion_change[0] * last_motion_change[0] +
                                              last_motion_change[1] * last_motion_change[1]);

    // Clamp rotation speed
    if (rotation_velocity > maximum_rotation_speed / sensitivity) {
        const float multiplier = maximum_rotation_speed / rotation_velocity / sensitivity;
        last_motion_change[0] = last_motion_change[0] * multiplier;
        last_motion_change[1] = last_motion_change[1] * multiplier;
    }

    last_motion_change[2] = 0;

    SetMotion(motion_identifier, 0, BasicMotion{
        .gyro_x = last_motion_change[0] * sensitivity,
        .gyro_y = last_motion_change[1] * sensitivity,
        .gyro_z = last_motion_change[2] * sensitivity,
        .accel_x = 0,
        .accel_y = 0,
        .accel_z = 0,
        .delta_timestamp = u64(raw_delta_us),
    });
}

void Mouse::MoveRelative(float dx, float dy) {
    if (!IsMousePanningEnabled()) {
        return;
    }
    auto const x_sensitivity =
        Settings::values.mouse_panning_x_sensitivity.GetValue() * default_panning_sensitivity;
    auto const y_sensitivity =
        Settings::values.mouse_panning_y_sensitivity.GetValue() * default_panning_sensitivity;
    auto const deadzone_cw = Settings::values.mouse_panning_deadzone_counterweight.GetValue() *
                             default_deadzone_counterweight;
    pending_motion_delta[0] += dx;
    pending_motion_delta[1] += dy;
    last_motion_change += {-dy * x_sensitivity, -dx * y_sensitivity, 0};
    last_mouse_change[0] += dx * x_sensitivity;
    last_mouse_change[1] += dy * y_sensitivity;
    // Bind the mouse change to [0 <= deadzone_cw <= 1.0]
    const float length = last_mouse_change.Length();
    if (length < deadzone_cw && length != 0.0f) {
        last_mouse_change /= length;
        last_mouse_change *= deadzone_cw;
    }
}

void Mouse::ResetPanning() {
    last_mouse_change = {};
    last_motion_change = {};
    pending_motion_delta = {};
    virtual_pitch = 0.0f;
    SetAxis(identifier, mouse_axis_x, 0.0f);
    SetAxis(identifier, mouse_axis_y, 0.0f);
    SetMotion(motion_identifier, 0, BasicMotion{
        .gyro_x = 0.0f,
        .gyro_y = 0.0f,
        .gyro_z = 0.0f,
        .accel_x = 0.0f,
        .accel_y = 0.0f,
        .accel_z = -1.0f,
        .delta_timestamp = 15000,
    });
}

void Mouse::Move(int x, int y, int center_x, int center_y) {
    if (IsMousePanningEnabled()) {
        MoveRelative(static_cast<float>(x - center_x), static_cast<float>(y - center_y));
    } else {
        if (button_pressed) {
            const auto mouse_move = Common::Vec<int, 2>(x, y) - mouse_origin;
            const float x_sensitivity = Settings::values.mouse_panning_x_sensitivity.GetValue() * default_stick_sensitivity;
            const float y_sensitivity = Settings::values.mouse_panning_y_sensitivity.GetValue() * default_stick_sensitivity;
            SetAxis(identifier, mouse_axis_x, float(mouse_move[0]) * x_sensitivity);
            SetAxis(identifier, mouse_axis_y, float(-mouse_move[1]) * y_sensitivity);
            last_motion_change = {
                float(-mouse_move[1]) * x_sensitivity,
                float(-mouse_move[0]) * y_sensitivity,
                last_motion_change[2],
            };
        }
    }
}

void Mouse::NotifyChanged() {
    auto const timestamp = Common::SteadyClock::Now();
    UpdateStickInput(timestamp);
    UpdateMotionInput(timestamp);
    last_notify_timestamp = timestamp;
}

void Mouse::MouseMove(f32 touch_x, f32 touch_y) {
    SetAxis(real_mouse_identifier, mouse_axis_x, touch_x);
    SetAxis(real_mouse_identifier, mouse_axis_y, touch_y);
}

void Mouse::TouchMove(f32 touch_x, f32 touch_y) {
    SetAxis(touch_identifier, mouse_axis_x, touch_x);
    SetAxis(touch_identifier, mouse_axis_y, touch_y);
}

void Mouse::PressButton(int x, int y, MouseButton button) {
    SetButton(identifier, static_cast<int>(button), true);

    // Set initial analog parameters
    mouse_origin = {x, y};
    last_mouse_position = {x, y};
    button_pressed = true;
}

void Mouse::PressMouseButton(MouseButton button) {
    SetButton(real_mouse_identifier, static_cast<int>(button), true);
}

void Mouse::PressTouchButton(f32 touch_x, f32 touch_y, MouseButton button) {
    SetAxis(touch_identifier, mouse_axis_x, touch_x);
    SetAxis(touch_identifier, mouse_axis_y, touch_y);
    SetButton(touch_identifier, static_cast<int>(button), true);
}

void Mouse::ReleaseButton(MouseButton button) {
    SetButton(identifier, static_cast<int>(button), false);
    SetButton(real_mouse_identifier, static_cast<int>(button), false);
    SetButton(touch_identifier, static_cast<int>(button), false);

    if (!IsMousePanningEnabled()) {
        SetAxis(identifier, mouse_axis_x, 0);
        SetAxis(identifier, mouse_axis_y, 0);
    }

    last_motion_change[0] = 0;
    last_motion_change[1] = 0;

    button_pressed = false;
}

void Mouse::MouseWheelChange(int x, int y) {
    wheel_position[0] += x;
    wheel_position[1] += y;
    last_motion_change[2] += static_cast<f32>(y);
    SetAxis(identifier, wheel_axis_x, f32(wheel_position[0]));
    SetAxis(identifier, wheel_axis_y, f32(wheel_position[1]));
}

void Mouse::ReleaseAllButtons() {
    ResetButtonState();
    button_pressed = false;
}

bool Mouse::IsMousePanningEnabled() {
    // Disable mouse panning when a real mouse is connected
    return Settings::values.mouse_panning && !Settings::values.mouse_enabled;
}

std::vector<Common::ParamPackage> Mouse::GetInputDevices() const {
    std::vector<Common::ParamPackage> devices;
    devices.emplace_back(Common::ParamPackage{
        {"engine", GetEngineName()},
        {"display", "Keyboard/Mouse"},
    });
    return devices;
}

AnalogMapping Mouse::GetAnalogMappingForDevice(
    [[maybe_unused]] const Common::ParamPackage& params) {
    // Only overwrite different buttons from default
    AnalogMapping mapping = {};
    Common::ParamPackage right_analog_params;
    right_analog_params.Set("engine", GetEngineName());
    right_analog_params.Set("axis_x", 0);
    right_analog_params.Set("axis_y", 1);
    right_analog_params.Set("threshold", 0.5f);
    right_analog_params.Set("range", 1.0f);
    right_analog_params.Set("deadzone", 0.0f);
    mapping.insert_or_assign(Settings::NativeAnalog::RStick, std::move(right_analog_params));
    return mapping;
}

Common::Input::ButtonNames Mouse::GetUIButtonName(const Common::ParamPackage& params) const {
    const auto button = static_cast<MouseButton>(params.Get("button", 0));
    switch (button) {
    case MouseButton::Left:
        return Common::Input::ButtonNames::ButtonLeft;
    case MouseButton::Right:
        return Common::Input::ButtonNames::ButtonRight;
    case MouseButton::Wheel:
        return Common::Input::ButtonNames::ButtonMouseWheel;
    case MouseButton::Backward:
        return Common::Input::ButtonNames::ButtonBackward;
    case MouseButton::Forward:
        return Common::Input::ButtonNames::ButtonForward;
    case MouseButton::Task:
        return Common::Input::ButtonNames::ButtonTask;
    case MouseButton::Extra:
        return Common::Input::ButtonNames::ButtonExtra;
    case MouseButton::Undefined:
    default:
        return Common::Input::ButtonNames::Undefined;
    }
}

Common::Input::ButtonNames Mouse::GetUIName(const Common::ParamPackage& params) const {
    if (params.Has("button")) {
        return GetUIButtonName(params);
    }
    if (params.Has("axis")) {
        return Common::Input::ButtonNames::Value;
    }
    if (params.Has("axis_x") && params.Has("axis_y") && params.Has("axis_z")) {
        return Common::Input::ButtonNames::Engine;
    }
    if (params.Has("motion")) {
        return Common::Input::ButtonNames::Engine;
    }

    return Common::Input::ButtonNames::Invalid;
}

} // namespace InputCommon
