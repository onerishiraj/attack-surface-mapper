# Pre-submission checklist

- [ ] `./gradlew clean test jar` passes on a clean checkout with JDK 21.
- [ ] `./gradlew test -Pgui` passes on a machine with a display.
- [ ] Two clean builds produce the same SHA-256 for `build/libs/Attack-Surface-Mapper-<version>.jar`.
- [ ] **Burp Community** on the bundled JRE:
  - [ ] the extension loads and the tab appears;
  - [ ] browsing an in-scope site fills the map;
  - [ ] import of Proxy history works;
  - [ ] the Security tab and Threat model show ideas;
  - [ ] AI entries are disabled and their tooltip says why;
  - [ ] export to HTML report works;
  - [ ] unload, then reload: no errors in Extensions → Errors;
  - [ ] quitting Burp produces no error.
- [ ] **Burp Professional**, with AI enabled for the extension:
  - [ ] Analyze with AI shows the redacted preview;
  - [ ] Send returns an answer that is stored under Security → AI analyses.
- [ ] Ideally, a check on Windows or Linux as well as macOS.
- [ ] README build instructions work verbatim.
- [ ] LICENSE and THIRD_PARTY_NOTICES are present; the version in `gradle.properties` matches the CHANGELOG.
