# ClamUI v0.6.2 AppStream release description

```xml
<description>
  <p>ClamUI 0.6.2 fixes a blank Flatpak window on hosts with WOFF fonts and polishes the interface.</p>
  <ul>
    <li>Fix a blank window caused by WOFF fonts on the host by hiding them from fontconfig in the Flatpak.</li>
    <li>Draw window controls in the header bar, add a Restart Now button and show scans and updates in the tray.</li>
    <li>Explain unreadable databases, failing custom signature sources and stalled freshclam updates.</li>
    <li>New Network page layouts and fixes for daemon scans of files with unusual names.</li>
  </ul>
</description>
```

This description is prepared for Flathub submission; it does not state that the store has published v0.6.2. The Flatpak uses host ClamAV and targets GNOME Platform 51. Protected host settings require a trusted protocol-v4 helper and graphical Polkit authorization.
