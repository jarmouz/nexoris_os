// NEXORIS OS first-login desktop layout (Plasma scripting API).
// Same panel as Breeze; the wallpaper is set explicitly as well as through the
// global theme's [Wallpaper] default, so the desktop is branded either way.
loadTemplate("org.kde.plasma.desktop.defaultPanel")

var desktopsArray = desktopsForActivity(currentActivity());
for (var j = 0; j < desktopsArray.length; j++) {
    desktopsArray[j].wallpaperPlugin = "org.kde.image";
    desktopsArray[j].currentConfigGroup = ["Wallpaper", "org.kde.image", "General"];
    desktopsArray[j].writeConfig("Image", "file:///usr/share/wallpapers/Nexoris/");
}
