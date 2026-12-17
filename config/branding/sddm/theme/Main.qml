// NEXORIS OS login screen (SDDM greeter theme, Qt 6).
// Original work for NEXORIS OS. Licence: GPL-3.0-or-later.
//
// Accounts are not listed (privacy): the user types a user name. SDDM provides
// the context objects used here: sddm, sessionModel, userModel, keyboard, config.

import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

Rectangle {
    id: root
    width: 1280
    height: 800
    color: config.backgroundColor || "#07090D"

    readonly property color accent: config.accent || "#00D4FF"
    readonly property color text: "#E6EDF5"
    readonly property color muted: "#8A97AA"
    readonly property color panel: "#D90C1016"
    readonly property color field: "#1A2230"
    readonly property color border: "#2A3546"
    readonly property color bad: "#F04452"
    property int sessionIndex: sessionModel.lastIndex >= 0 ? sessionModel.lastIndex : 0

    function doLogin() {
        if (userField.text.length === 0) { userField.forceActiveFocus(); return }
        message.text = ""
        busy.running = true
        sddm.login(userField.text, passwordField.text, root.sessionIndex)
    }

    Connections {
        target: sddm
        function onLoginFailed() {
            busy.running = false
            message.text = "Login failed. Check the user name and password."
            passwordField.text = ""
            passwordField.forceActiveFocus()
        }
        function onLoginSucceeded() { busy.running = false }
    }

    Image {
        anchors.fill: parent
        source: config.background
        fillMode: Image.PreserveAspectCrop
        asynchronous: false
        smooth: true
    }

    // Clock, top left.
    Column {
        anchors { left: parent.left; top: parent.top; margins: 48 }
        spacing: 2
        Text {
            id: clock
            color: root.text
            font { pixelSize: 64; weight: Font.Light; family: "Inter" }
            text: Qt.formatTime(new Date(), "hh:mm")
        }
        Text {
            id: date
            color: root.muted
            font { pixelSize: 18; family: "Inter" }
            text: Qt.formatDate(new Date(), "dddd d MMMM yyyy")
        }
        Timer {
            interval: 1000; running: true; repeat: true
            onTriggered: { clock.text = Qt.formatTime(new Date(), "hh:mm"); date.text = Qt.formatDate(new Date(), "dddd d MMMM yyyy") }
        }
    }

    // Login card.
    Rectangle {
        id: card
        width: 420
        height: form.implicitHeight + 64
        anchors.centerIn: parent
        radius: 14
        color: root.panel
        border { color: root.border; width: 1 }

        ColumnLayout {
            id: form
            anchors { left: parent.left; right: parent.right; top: parent.top; margins: 32 }
            spacing: 14

            Image {
                Layout.alignment: Qt.AlignHCenter
                source: "nexoris-mark.svg"
                sourceSize { width: 72; height: 72 }
            }
            Text {
                Layout.alignment: Qt.AlignHCenter
                text: "NEXORIS"
                color: root.text
                font { pixelSize: 26; weight: Font.DemiBold; letterSpacing: 6; family: "Inter" }
            }
            Text {
                Layout.alignment: Qt.AlignHCenter
                text: sddm.hostName
                color: root.muted
                font { pixelSize: 13; letterSpacing: 1; family: "Inter" }
            }

            TextField {
                id: userField
                objectName: "userField"
                Layout.fillWidth: true
                Layout.topMargin: 8
                placeholderText: "User name"
                text: userModel.lastUser
                color: root.text
                placeholderTextColor: root.muted
                font { pixelSize: 15; family: "Inter" }
                leftPadding: 14
                background: Rectangle {
                    implicitHeight: 44; radius: 8; color: root.field
                    border { width: 1; color: userField.activeFocus ? root.accent : root.border }
                }
                KeyNavigation.tab: passwordField
                onAccepted: passwordField.forceActiveFocus()
            }
            TextField {
                id: passwordField
                objectName: "passwordField"
                Layout.fillWidth: true
                placeholderText: "Password"
                echoMode: TextInput.Password
                color: root.text
                placeholderTextColor: root.muted
                font { pixelSize: 15; family: "Inter" }
                leftPadding: 14
                background: Rectangle {
                    implicitHeight: 44; radius: 8; color: root.field
                    border { width: 1; color: passwordField.activeFocus ? root.accent : root.border }
                }
                KeyNavigation.tab: loginButton
                onAccepted: root.doLogin()
            }
            Text {
                visible: keyboard.capsLock
                text: "Caps Lock is on"
                color: "#F5A524"
                font { pixelSize: 12; family: "Inter" }
            }
            Button {
                id: loginButton
                Layout.fillWidth: true
                text: busy.running ? "Signing in…" : "Sign in"
                onClicked: root.doLogin()
                Keys.onReturnPressed: root.doLogin()
                contentItem: Text {
                    text: loginButton.text
                    color: "#07090D"
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                    font { pixelSize: 15; weight: Font.DemiBold; family: "Inter" }
                }
                background: Rectangle {
                    implicitHeight: 44; radius: 8
                    gradient: Gradient {
                        orientation: Gradient.Horizontal
                        GradientStop { position: 0.0; color: loginButton.down ? "#00A8CC" : "#00D4FF" }
                        GradientStop { position: 1.0; color: loginButton.down ? "#2560CC" : "#2F7BFF" }
                    }
                    border { width: loginButton.activeFocus ? 2 : 0; color: root.text }
                }
            }
            BusyIndicator { id: busy; running: false; visible: running; Layout.alignment: Qt.AlignHCenter; implicitHeight: 28; implicitWidth: 28 }
            Text {
                id: message
                objectName: "message"
                Layout.fillWidth: true
                visible: text.length > 0
                color: root.bad
                wrapMode: Text.WordWrap
                horizontalAlignment: Text.AlignHCenter
                font { pixelSize: 13; family: "Inter" }
            }
        }
    }

    // Bottom bar: session, notice, power.
    RowLayout {
        anchors { left: parent.left; right: parent.right; bottom: parent.bottom; margins: 32 }
        spacing: 16

        ComboBox {
            id: session
            objectName: "session"
            model: sessionModel
            textRole: "name"
            currentIndex: root.sessionIndex
            onActivated: root.sessionIndex = currentIndex
            implicitWidth: 230
            font { pixelSize: 13; family: "Inter" }
            contentItem: Text {
                leftPadding: 12
                text: "Session: " + session.displayText
                color: root.text
                verticalAlignment: Text.AlignVCenter
                font: session.font
                elide: Text.ElideRight
            }
            background: Rectangle { implicitHeight: 36; radius: 8; color: root.panel; border { color: root.border; width: 1 } }
        }
        Text {
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            text: config.notice || ""
            color: root.muted
            font { pixelSize: 13; family: "Inter" }
            elide: Text.ElideRight
        }
        Repeater {
            model: [
                { label: "Restart", enabled: sddm.canReboot, act: function() { sddm.reboot() } },
                { label: "Shut down", enabled: sddm.canPowerOff, act: function() { sddm.powerOff() } }
            ]
            delegate: Button {
                required property var modelData
                visible: modelData.enabled
                text: modelData.label
                onClicked: modelData.act()
                contentItem: Text { text: parent.text; color: root.text; font { pixelSize: 13; family: "Inter" }
                                    horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter }
                background: Rectangle { implicitHeight: 36; implicitWidth: 110; radius: 8; color: parent.hovered ? root.field : root.panel
                                        border { color: root.border; width: 1 } }
            }
        }
    }

    Component.onCompleted: {
        if (userField.text.length > 0) passwordField.forceActiveFocus()
        else userField.forceActiveFocus()
    }
}
