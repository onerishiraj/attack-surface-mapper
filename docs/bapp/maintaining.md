# Maintaining the BApp Store version

After acceptance, PortSwigger keeps a fork of this repository and builds the BApp from it.

To publish an update:
1. Bump `version` in `gradle.properties` and add a CHANGELOG entry.
2. Run `./gradlew clean test jar`, then `./gradlew test -Pgui` on a machine with a display.
3. Commit, tag `vX.Y.Z` and push.
4. Open a pull request from this repository to PortSwigger's fork with the changes.
5. Open an issue in `PortSwigger/extension-portal` with the **Update for existing extension** template. Link the pull
   request and summarise the changes.

Keep the extension name, the package (`io.attacksurfacemapper`) and the export format ids stable, so existing users' projects
and exports keep working. Schema changes go through a new forward-only migration in `Schema.java`.
