// SPDX-FileCopyrightText: Copyright 2026 OpenPak Harbor
// SPDX-License-Identifier: GPL-3.0-or-later

#include "yuzu/wayland_pointer_lock.h"

#ifdef HARBOR_HAS_WAYLAND_POINTER_LOCK

#include <cstring>
#include <QWindow>
#include <wayland-client.h>

#include "common/logging.h"
#include "qt_common/qt_common.h"
#include "pointer-constraints-unstable-v1-client-protocol.h"
#include "relative-pointer-unstable-v1-client-protocol.h"

struct WaylandPointerLock::Impl {
    wl_display* display = nullptr;
    wl_registry* registry = nullptr;
    wl_seat* seat = nullptr;
    wl_pointer* pointer = nullptr;
    zwp_pointer_constraints_v1* constraints = nullptr;
    zwp_relative_pointer_manager_v1* relative_manager = nullptr;
    zwp_locked_pointer_v1* locked_pointer = nullptr;
    zwp_relative_pointer_v1* relative_pointer = nullptr;
    MotionCallback on_motion;
    bool locked = false;

    static void RegistryGlobal(void* data, wl_registry* reg, uint32_t name, const char* interface,
                               uint32_t version) {
        auto* self = static_cast<Impl*>(data);
        if (std::strcmp(interface, wl_seat_interface.name) == 0 && !self->seat) {
            self->seat = static_cast<wl_seat*>(
                wl_registry_bind(reg, name, &wl_seat_interface, 1));
        } else if (std::strcmp(interface, zwp_pointer_constraints_v1_interface.name) == 0 &&
                   !self->constraints) {
            self->constraints = static_cast<zwp_pointer_constraints_v1*>(
                wl_registry_bind(reg, name, &zwp_pointer_constraints_v1_interface, 1));
        } else if (std::strcmp(interface, zwp_relative_pointer_manager_v1_interface.name) == 0 &&
                   !self->relative_manager) {
            self->relative_manager = static_cast<zwp_relative_pointer_manager_v1*>(
                wl_registry_bind(reg, name, &zwp_relative_pointer_manager_v1_interface, 1));
        }
    }

    static void RegistryGlobalRemove(void*, wl_registry*, uint32_t) {}

    static void RelativeMotion(void* data, zwp_relative_pointer_v1*, uint32_t, uint32_t,
                               wl_fixed_t dx, wl_fixed_t dy, wl_fixed_t dx_unaccel,
                               wl_fixed_t dy_unaccel) {
        auto* self = static_cast<Impl*>(data);
        if (!self->locked || !self->on_motion) {
            return;
        }
        const double mx = wl_fixed_to_double(dx_unaccel != 0 ? dx_unaccel : dx);
        const double my = wl_fixed_to_double(dy_unaccel != 0 ? dy_unaccel : dy);
        self->on_motion(mx, my);
    }

    static void LockedCallback(void* data, zwp_locked_pointer_v1*) {
        auto* self = static_cast<Impl*>(data);
        self->locked = true;
    }

    static void UnlockedCallback(void* data, zwp_locked_pointer_v1*) {
        auto* self = static_cast<Impl*>(data);
        self->locked = false;
    }

    static constexpr wl_registry_listener kRegistryListener = {
        .global = RegistryGlobal,
        .global_remove = RegistryGlobalRemove,
    };

    static constexpr zwp_relative_pointer_v1_listener kRelativeListener = {
        .relative_motion = RelativeMotion,
    };

    static constexpr zwp_locked_pointer_v1_listener kLockedListener = {
        .locked = LockedCallback,
        .unlocked = UnlockedCallback,
    };

    bool EnsureGlobals(wl_display* dpy) {
        if (display == dpy && seat && constraints && relative_manager) {
            return true;
        }
        CleanupGlobals();
        display = dpy;
        if (!display) {
            return false;
        }
        registry = wl_display_get_registry(display);
        if (!registry) {
            return false;
        }
        wl_registry_add_listener(registry, &kRegistryListener, this);
        wl_display_roundtrip(display);
        return seat != nullptr && constraints != nullptr && relative_manager != nullptr;
    }

    void Unlock() {
        locked = false;
        on_motion = nullptr;
        if (locked_pointer) {
            zwp_locked_pointer_v1_destroy(locked_pointer);
            locked_pointer = nullptr;
        }
        if (relative_pointer) {
            zwp_relative_pointer_v1_destroy(relative_pointer);
            relative_pointer = nullptr;
        }
        if (pointer) {
            wl_pointer_destroy(pointer);
            pointer = nullptr;
        }
        if (display) {
            wl_display_flush(display);
        }
    }

    void CleanupGlobals() {
        Unlock();
        if (constraints) {
            zwp_pointer_constraints_v1_destroy(constraints);
            constraints = nullptr;
        }
        if (relative_manager) {
            zwp_relative_pointer_manager_v1_destroy(relative_manager);
            relative_manager = nullptr;
        }
        if (seat) {
            wl_seat_destroy(seat);
            seat = nullptr;
        }
        if (registry) {
            wl_registry_destroy(registry);
            registry = nullptr;
        }
        display = nullptr;
    }

    ~Impl() {
        CleanupGlobals();
    }
};

WaylandPointerLock::WaylandPointerLock() : impl(std::make_unique<Impl>()) {}

WaylandPointerLock::~WaylandPointerLock() = default;

bool WaylandPointerLock::Lock(QWindow* window, MotionCallback on_motion) {
    if (!window || QtCommon::GetWindowSystemType() != Core::Frontend::WindowSystemType::Wayland) {
        return false;
    }
    const auto wsi = QtCommon::GetWindowSystemInfo(window);
    auto* dpy = static_cast<wl_display*>(wsi.display_connection);
    auto* surface = static_cast<wl_surface*>(wsi.render_surface);
    if (!dpy || !surface) {
        return false;
    }

    impl->Unlock();
    if (!impl->EnsureGlobals(dpy)) {
        LOG_WARNING(Frontend, "Wayland compositor does not expose pointer constraints / relative pointer");
        return false;
    }

    impl->pointer = wl_seat_get_pointer(impl->seat);
    if (!impl->pointer) {
        return false;
    }

    impl->on_motion = std::move(on_motion);
    impl->relative_pointer =
        zwp_relative_pointer_manager_v1_get_relative_pointer(impl->relative_manager, impl->pointer);
    zwp_relative_pointer_v1_add_listener(impl->relative_pointer, &Impl::kRelativeListener,
                                         impl.get());

    impl->locked_pointer = zwp_pointer_constraints_v1_lock_pointer(
        impl->constraints, surface, impl->pointer, nullptr,
        ZWP_POINTER_CONSTRAINTS_V1_LIFETIME_ONESHOT);
    zwp_locked_pointer_v1_add_listener(impl->locked_pointer, &Impl::kLockedListener, impl.get());

    // Mark active immediately so relative motion works even before the async locked callback.
    impl->locked = true;
    wl_display_flush(dpy);
    LOG_INFO(Frontend, "Wayland pointer lock enabled for mouse-to-right-stick panning");
    return true;
}

void WaylandPointerLock::Unlock() {
    impl->Unlock();
}

bool WaylandPointerLock::IsLocked() const noexcept {
    return impl->locked && impl->locked_pointer != nullptr;
}

#else

struct WaylandPointerLock::Impl {};

WaylandPointerLock::WaylandPointerLock() : impl(std::make_unique<Impl>()) {}
WaylandPointerLock::~WaylandPointerLock() = default;
bool WaylandPointerLock::Lock(QWindow*, MotionCallback) { return false; }
void WaylandPointerLock::Unlock() {}
bool WaylandPointerLock::IsLocked() const noexcept { return false; }

#endif
