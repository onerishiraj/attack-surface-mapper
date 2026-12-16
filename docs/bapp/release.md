# Release steps (done by the author)

1. Create a **public** GitHub repository `surface-atlas` under your account. Do not fork anything.
2. Push this repository to it:
   ```
   git remote add github https://github.com/onerishiraj/surface-atlas.git
   git push -u github main
   ```
3. Build and record the hash:
   ```
   export JAVA_HOME=/path/to/jdk-21
   ./gradlew clean test jar
   shasum -a 256 build/libs/Surface-Atlas-1.1.0.jar
   ```
4. Tag and release:
   ```
   git tag -a v1.1.0 -m "Surface Atlas 1.1.0"
   git push github v1.1.0
   ```
   Then create a GitHub release for `v1.1.0` and attach `Surface-Atlas-1.1.0.jar` and its `.sha256`.
5. Run `pre-submit-checklist.md`.
6. File the submission issue as described in `submission.md`.
