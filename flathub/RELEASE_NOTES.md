# ClamUI v0.7.0 AppStream release description

```xml
<description>
  <p>ClamUI 0.7.0 adds an optional second scan engine and themes, and fixes scheduled scans, the keyring and quarantine.</p>
  <ul>
    <li>Scan with YARA-X rules from YARA Forge in addition to ClamAV (off by default).</li>
    <li>Choose a theme or use your own CSS, start ClamUI at login, and shut down the computer after a scan.</li>
    <li>Confirm VirusTotal uploads, cancel running lookups, and set request limits.</li>
    <li>Fix the keyring on Debian 12, scheduled scans skipped because of wireless mice, and folder exclusions that hid scan targets.</li>
    <li>New Swedish, Japanese and Turkish translations.</li>
  </ul>
</description>
```

This description is prepared for Flathub submission; it does not state that the store has published v0.7.0. The Flatpak uses host ClamAV and targets GNOME Platform 51. New in this version is `--system-talk-name=org.freedesktop.login1`, used only for the optional shutdown after a scan. Protected host settings require a trusted protocol-v4 helper and graphical Polkit authorization.
