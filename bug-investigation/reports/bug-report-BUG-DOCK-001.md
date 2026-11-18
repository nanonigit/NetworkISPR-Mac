# BUG-DOCK-001: Dock icon appears white

Status: resolved; user confirmed the colored Dock logo. Date: 2026-11-18.

The user reports a white NetworkISPR Dock icon after the new colored icon was packaged. Expected: navy tile, cyan network, silver magnifier.

Observed: the running executable points to the packaged app; its ICNS exists and Finder/About show the colored asset. macOS icon style is Default. Dock AX/screenshot acquisition timed out, so direct Dock reproduction is not established.

The app was rebuilt as0.1.0(2) and relaunched. The user confirmed that the Dock now shows the navy/cyan logo. This is user-observed visual verification, not an automated Dock screenshot.
