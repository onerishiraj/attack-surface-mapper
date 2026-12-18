# Release steps (done by the author)

1. Create a **public** GitHub repository `attack-surface-mapper` under your account. Do not fork anything.
2. Push this repository to it:
   ```
   git remote add github https://github.com/onerishiraj/attack-surface-mapper.git
   git push -u github main
   ```
3. Build and record the hash:
   ```
   export JAVA_HOME=/path/to/jdk-21
   ./gradlew clean test jar
   shasum -a 256 build/libs/Surface-Atlas-<version>.jar
   ```
4. Tag and release:
   ```
   git tag -a v<version> -m "Surface Atlas – Attack Surface Mapper <version>"
   git push github v<version>
   ```
   Then create a GitHub release for `v<version>` and attach `Surface-Atlas-<version>.jar` and its `.sha256`.
5. Run `pre-submit-checklist.md`.
6. File the submission issue as described in `submission.md`.
