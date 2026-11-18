# Prevention: application icon verification

Verify Finder, About, and the running Dock tile separately. Record an automation limitation instead of extending a successful Finder check to Dock.

Keep the packaged ICNS, explicit non-template runtime image, and refreshed bundle metadata in the build path. Increment the bundle build version for icon revisions. Preserve system-wide appearance preferences.

For BUG-DOCK-001, require the user's Dock observation before marking the visual symptom resolved. Review assets at small sizes and validate the packaged ICNS before release.

BUG-DOCK-001 visual closure criterion is satisfied by the user confirmation on2026-11-18.
