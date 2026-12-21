// SPDX-FileCopyrightText: 2026 tobagin
// SPDX-License-Identifier: AGPL-3.0-only

#include "yuzu/harbor_stream_dialog.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QDialogButtonBox>
#include <QFont>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSettings>
#include <QSpinBox>
#include <QStringList>
#include <QTimer>
#include <QVBoxLayout>

#include "common/fs/path_util.h"
#include "core/stream/lan_streamer.h"

namespace {

QString HarborStreamIniPath() {
    return QString::fromStdString(
        (Common::FS::GetEdenPath(Common::FS::EdenPath::ConfigDir) / "harbor.ini").string());
}

} // namespace

void HarborStreamDialog::LoadSavedConfig(Core::Stream::LanStreamer& streamer) {
    QSettings ini(HarborStreamIniPath(), QSettings::IniFormat);

    const QString saved_device_id =
        ini.value(QStringLiteral("lan_stream/device_id")).toString().trimmed();
    if (!saved_device_id.isEmpty()) {
        streamer.SetDeviceId(saved_device_id.toStdString());
    } else {
        ini.setValue(QStringLiteral("lan_stream/device_id"),
                     QString::fromStdString(streamer.DeviceId()));
    }

    const QString saved_pin = ini.value(QStringLiteral("lan_stream/pin")).toString().trimmed();
    if (saved_pin.size() == 6) {
        streamer.SetPin(saved_pin.toStdString());
    } else {
        ini.setValue(QStringLiteral("lan_stream/pin"), QString::fromStdString(streamer.Pin()));
    }

    const int saved_port = ini.value(QStringLiteral("lan_stream/tcp_port"),
                                     static_cast<int>(Core::Stream::OPST_DEFAULT_TCP_PORT))
                               .toInt();
    if (saved_port >= 1024 && saved_port <= 65535) {
        streamer.SetTcpPort(static_cast<u16>(saved_port));
    }

    const bool auto_enable = ini.value(QStringLiteral("lan_stream/enabled"), false).toBool();
    if (auto_enable) {
        streamer.Start();
    }
}

HarborStreamDialog::HarborStreamDialog(QWidget* parent, Core::Stream::LanStreamer& streamer_)
    : QDialog(parent), streamer{streamer_} {
    setWindowTitle(tr("Stream to Community App"));
    setMinimumWidth(460);

    auto* root = new QVBoxLayout(this);
    root->setSpacing(12);

    auto* intro = new QLabel(
        tr("Stream Harbor gameplay (720p30) over your local network directly to the OpenPak "
           "Community App. Enter this PIN when connecting."),
        this);
    intro->setWordWrap(true);
    root->addWidget(intro);

    enable_checkbox = new QCheckBox(tr("Enable LAN Streaming (720p30)"), this);
    enable_checkbox->setChecked(streamer.IsEnabled());
    root->addWidget(enable_checkbox);

    auto* form = new QFormLayout();
    form->setSpacing(10);

    // PIN row
    auto* pin_row = new QHBoxLayout();
    pin_edit = new QLineEdit(QString::fromStdString(streamer.Pin()), this);
    pin_edit->setReadOnly(true);
    pin_edit->setAlignment(Qt::AlignCenter);
    pin_edit->setMaximumWidth(140);
    QFont pin_font = pin_edit->font();
    pin_font.setFamily(QStringLiteral("monospace"));
    pin_font.setPointSize(pin_font.pointSize() + 5);
    pin_font.setBold(true);
    pin_edit->setFont(pin_font);

    copy_pin_button = new QPushButton(tr("Copy"), this);
    regenerate_pin_button = new QPushButton(tr("Regenerate PIN"), this);
    pin_row->addWidget(pin_edit);
    pin_row->addWidget(copy_pin_button);
    pin_row->addWidget(regenerate_pin_button);
    pin_row->addStretch();
    form->addRow(tr("6-Digit PIN:"), pin_row);

    // Port row
    port_spin = new QSpinBox(this);
    port_spin->setRange(1024, 65535);
    port_spin->setValue(static_cast<int>(streamer.TcpPort()));
    port_spin->setEnabled(!streamer.IsEnabled());
    form->addRow(tr("TCP Port:"), port_spin);

    // LAN IP address(es)
    address_label = new QLabel(this);
    address_label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    address_label->setWordWrap(true);
    form->addRow(tr("LAN Address:"), address_label);

    // Status row
    auto* status_row = new QHBoxLayout();
    status_label = new QLabel(this);
    QFont status_font = status_label->font();
    status_font.setBold(true);
    status_label->setFont(status_font);
    disconnect_button = new QPushButton(tr("Disconnect"), this);
    status_row->addWidget(status_label);
    status_row->addStretch();
    status_row->addWidget(disconnect_button);
    form->addRow(tr("Status:"), status_row);

    root->addLayout(form);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::accept);
    root->addWidget(buttons);

    connect(enable_checkbox, &QCheckBox::toggled, this, [this](bool checked) {
        if (checked) {
            streamer.SetTcpPort(static_cast<u16>(port_spin->value()));
            if (!streamer.Start()) {
                enable_checkbox->blockSignals(true);
                enable_checkbox->setChecked(false);
                enable_checkbox->blockSignals(false);
                QMessageBox::warning(
                    this, tr("Stream to Community App"),
                    tr("Could not start LAN streaming on TCP port %1. Check whether another "
                       "application is using that port.")
                        .arg(port_spin->value()));
                return;
            }
        } else {
            streamer.Stop();
        }
        port_spin->setEnabled(!streamer.IsEnabled());
        SaveConfig();
        RefreshAddresses();
        RefreshStatus();
    });

    connect(copy_pin_button, &QPushButton::clicked, this, [this] {
        if (auto* clipboard = QApplication::clipboard()) {
            clipboard->setText(pin_edit->text());
        }
    });

    connect(regenerate_pin_button, &QPushButton::clicked, this, [this] {
        const std::string next_pin = streamer.RegeneratePin();
        pin_edit->setText(QString::fromStdString(next_pin));
        SaveConfig();
    });

    connect(port_spin, qOverload<int>(&QSpinBox::valueChanged), this, [this](int value) {
        if (!streamer.IsEnabled()) {
            streamer.SetTcpPort(static_cast<u16>(value));
            SaveConfig();
            RefreshAddresses();
        }
    });

    connect(disconnect_button, &QPushButton::clicked, this, [this] {
        streamer.DisconnectClient();
        RefreshStatus();
    });

    status_timer = new QTimer(this);
    connect(status_timer, &QTimer::timeout, this, [this] { RefreshStatus(); });
    status_timer->start(500);

    RefreshAddresses();
    RefreshStatus();
}

HarborStreamDialog::~HarborStreamDialog() = default;

void HarborStreamDialog::SaveConfig() const {
    QSettings ini(HarborStreamIniPath(), QSettings::IniFormat);
    ini.setValue(QStringLiteral("lan_stream/enabled"), streamer.IsEnabled());
    ini.setValue(QStringLiteral("lan_stream/pin"), QString::fromStdString(streamer.Pin()));
    ini.setValue(QStringLiteral("lan_stream/tcp_port"), static_cast<int>(streamer.TcpPort()));
    ini.setValue(QStringLiteral("lan_stream/device_id"),
                 QString::fromStdString(streamer.DeviceId()));
}

void HarborStreamDialog::RefreshAddresses() {
    const u16 port = streamer.IsEnabled() && streamer.BoundTcpPort() != 0 ? streamer.BoundTcpPort()
                                                                          : streamer.TcpPort();
    const auto ips = streamer.LocalAddresses();
    QStringList formatted;
    for (const auto& ip : ips) {
        formatted.push_back(QStringLiteral("%1:%2").arg(QString::fromStdString(ip)).arg(port));
    }
    if (formatted.isEmpty()) {
        formatted.push_back(QStringLiteral("127.0.0.1:%1").arg(port));
    }
    address_label->setText(formatted.join(QStringLiteral("\n")));
}

void HarborStreamDialog::RefreshStatus() {
    switch (streamer.Status()) {
    case Core::Stream::StreamStatus::Off:
        status_label->setText(tr("Off"));
        disconnect_button->setEnabled(false);
        break;
    case Core::Stream::StreamStatus::Ready:
        status_label->setText(tr("Ready — waiting for Community App"));
        disconnect_button->setEnabled(false);
        break;
    case Core::Stream::StreamStatus::Streaming: {
        const std::string peer = streamer.ConnectedPeerAddress();
        if (!peer.empty()) {
            status_label->setText(
                tr("Live (720p30) — %1").arg(QString::fromStdString(peer)));
        } else {
            status_label->setText(tr("Live (720p30)"));
        }
        disconnect_button->setEnabled(true);
        break;
    }
    }
}
