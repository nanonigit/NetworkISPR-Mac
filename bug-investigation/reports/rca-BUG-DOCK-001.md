# RCA: BUG-DOCK-001

## Timeline

1. c752251 packaged the colored ICNS; Finder verification passed, Dock acquisition failed.
2. User reported a white Dock icon.
3. Correct executable, valid bundled icon, colored About panel, and Default icon appearance were verified.
4. Explicit runtime Dock image and bundle refresh were implemented; build2 was launched.
5. The user confirmed the navy/cyan Dock logo. The exact platform caching mechanism remains unproven.

## 5 Whys and uncertainty

1. Why revisit completion? The user observed Dock output different from the verified Finder output.
2. Why was that possible? Finder/About verification did not prove Dock presentation.
3. Why was no explicit Dock refresh used? The first implementation relied only on CFBundleIconFile.
4. Why could registration metadata stay unchanged? Nested files were replaced while the bundle directory and build number remained stable.
5. Why was the gap missed? A Dock automation timeout left the Dock requirement unverified.

Confirmed process cause: verification scope was narrower than the user's expected display. The platform-level cause (Dock/LaunchServices presentation caching) remains a hypothesis; the observations do not uniquely prove it.

Apple's applicationIconImage API explicitly targets the Dock tile: https://developer.apple.com/documentation/appkit/nsapplication/applicationiconimage . Lazyweb macOS Dock research returned an adjacent Signal download screen with weak0.392 coverage; it was not used as evidence of Dock behavior.
