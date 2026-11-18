# Fix log: BUG-DOCK-001

The main-actor launch delegate loads bundled AppIcon.icns, sets isTemplate=false, assigns NSApp.applicationIconImage, and requests a Dock tile redraw. Missing assets log a fixed diagnostic rather than silently skipping it.

CFBundleVersion increases to2. Packaging touches the completed app directory after signature/plist validation to expose a new bundle modification time. Global icon caches, Dock settings, and network settings are unchanged.

Build and strict signing checks passed. The rebuilt app was launched; the user confirmed the corrected navy/cyan Dock logo. Automated Core tests are a separate regression check, not proof of Dock appearance.
