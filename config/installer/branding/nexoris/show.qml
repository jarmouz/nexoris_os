/* NEXORIS OS installer slideshow (Calamares slideshow API 2). CC-BY-SA-4.0 artwork, GPL-3.0 code. */
import QtQuick 2.0;
import calamares.slideshow 1.0;

Presentation
{
    id: presentation

    Timer {
        interval: 15000
        running: presentation.activatedInCalamares
        repeat: true
        onTriggered: presentation.goToNextSlide()
    }

    function onActivate() { }
    function onLeave() { }

    Rectangle { anchors.fill: parent; color: "#07090D"; z: -1 }

    Slide {
        Image {
            id: art1
            source: "slide-lattice.png"
            width: 640; height: 360
            fillMode: Image.PreserveAspectFit
            anchors.horizontalCenter: parent.horizontalCenter
            anchors.top: parent.top
        }
        Text {
            anchors.horizontalCenter: parent.horizontalCenter
            anchors.top: art1.bottom; anchors.topMargin: 16
            width: 600; wrapMode: Text.WordWrap; horizontalAlignment: Text.AlignHCenter
            color: "#E6EDF5"; font.pixelSize: 16
            text: qsTr("<b>Installing NEXORIS OS.</b><br/>"
                     + "The rest of the installation is automatic and takes a few minutes.")
        }
    }

    Slide {
        Text {
            anchors.centerIn: parent
            width: 620; wrapMode: Text.WordWrap; horizontalAlignment: Text.AlignHCenter
            color: "#E6EDF5"; font.pixelSize: 16
            text: qsTr("<b style='color:#00D4FF'>Secure by default.</b><br/><br/>"
                     + "Inbound traffic is dropped by the nftables firewall, AppArmor and audit logging are on, "
                     + "no SSH server is installed, and security updates install automatically.")
        }
    }

    Slide {
        Text {
            anchors.centerIn: parent
            width: 620; wrapMode: Text.WordWrap; horizontalAlignment: Text.AlignHCenter
            color: "#E6EDF5"; font.pixelSize: 16
            text: qsTr("<b style='color:#00D4FF'>NEXORIS Control Center.</b><br/><br/>"
                     + "Install security tools on demand, keep every assessment inside an authorised scope, "
                     + "and track evidence with a verifiable chain of custody.")
        }
    }

    Slide {
        Text {
            anchors.centerIn: parent
            width: 620; wrapMode: Text.WordWrap; horizontalAlignment: Text.AlignHCenter
            color: "#E6EDF5"; font.pixelSize: 16
            text: qsTr("<b style='color:#8B5CF6'>Authorised use only.</b><br/><br/>"
                     + "Offensive tools are for systems you own or are explicitly permitted to test, "
                     + "and for isolated labs.")
        }
    }
}
