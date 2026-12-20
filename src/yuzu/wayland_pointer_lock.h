// SPDX-FileCopyrightText: Copyright 2026 OpenPak Harbor
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <functional>
#include <memory>

class QWindow;

class WaylandPointerLock final {
public:
    using MotionCallback = std::function<void(double dx, double dy)>;

    WaylandPointerLock();
    ~WaylandPointerLock();

    WaylandPointerLock(const WaylandPointerLock&) = delete;
    WaylandPointerLock& operator=(const WaylandPointerLock&) = delete;

    /// Attempts to lock the pointer to `window` via Wayland pointer-constraints + relative-pointer
    /// protocols, invoking `on_motion(dx, dy)` with raw unaccelerated deltas.
    /// Returns true if Wayland pointer lock is active, false otherwise (non-Wayland or unsupported).
    bool Lock(QWindow* window, MotionCallback on_motion);

    /// Releases any active Wayland pointer lock and relative pointer listener.
    void Unlock();

    [[nodiscard]] bool IsLocked() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl;
};
