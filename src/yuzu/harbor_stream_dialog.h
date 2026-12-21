// SPDX-FileCopyrightText: 2026 tobagin
// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <QDialog>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;
class QTimer;

namespace Core::Stream {
class LanStreamer;
}

/// Qt desktop dialog for configuring and monitoring Harbor's 720p30 OPST v1 LAN streamer.
class HarborStreamDialog final : public QDialog {
public:
    explicit HarborStreamDialog(QWidget* parent, Core::Stream::LanStreamer& streamer);
    ~HarborStreamDialog() override;

    /// Loads persisted LAN streaming settings (PIN, device ID, port, auto-enable) from harbor.ini.
    static void LoadSavedConfig(Core::Stream::LanStreamer& streamer);

private:
    void SaveConfig() const;
    void RefreshStatus();
    void RefreshAddresses();

    Core::Stream::LanStreamer& streamer;
    QCheckBox* enable_checkbox = nullptr;
    QLineEdit* pin_edit = nullptr;
    QPushButton* copy_pin_button = nullptr;
    QPushButton* regenerate_pin_button = nullptr;
    QSpinBox* port_spin = nullptr;
    QLabel* address_label = nullptr;
    QLabel* status_label = nullptr;
    QPushButton* disconnect_button = nullptr;
    QTimer* status_timer = nullptr;
};
