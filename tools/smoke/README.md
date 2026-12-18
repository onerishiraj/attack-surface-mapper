# Local smoke test harness (synthetic data only)

`fixture_app.py` is a tiny localhost application with fake routes and values. It is only for exercising Surface Atlas – Attack Surface Mapper through
Burp; it never leaves 127.0.0.1.

```sh
./gradlew jar
SCRATCH=$(mktemp -d)
sed "s#__ATLAS_JAR__#$(ls $PWD/build/libs/*.jar | head -1)#" tools/smoke/burp-user-config.template.json > $SCRATCH/user.json
python3 -I tools/smoke/fixture_app.py 8765 &          # synthetic app
BURP="/Applications/Burp Suite Community Edition.app/Contents/Resources"
"$BURP/jre.bundle/Contents/Home/bin/java" -Xmx2g -Dsurface-atlas.home=$SCRATCH/surface-atlas-home \
  -jar "$BURP/app/burpsuite_community.jar" \
  --user-config-file=$SCRATCH/user.json --config-file=$PWD/tools/smoke/burp-project-scope.json --disable-auto-update &
# then: curl -x http://127.0.0.1:8080 http://127.0.0.1:8765/home   (and other routes)
sqlite3 -readonly $SCRATCH/surface-atlas-home/projects/*/project.db "select method,url,status,state from records"
```

`--user-config-file` replaces Burp's user options for that run only; your normal Burp configuration file is not modified.
`-Dsurface-atlas.home` keeps the test project away from `~/.surface-atlas`.
