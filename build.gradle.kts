plugins {
    java
}

group = "io.attacksurfacemapper"

java {
    toolchain { languageVersion = JavaLanguageVersion.of(21) }
}

repositories { mavenCentral() }

val montoyaVersion = "2025.11"   // matches installed Burp 2025.11.x; newer API methods would fail at runtime
val sqliteVersion = "3.55.0.0"
val jacksonVersion = "2.23.1"

dependencies {
    compileOnly("net.portswigger.burp.extensions:montoya-api:$montoyaVersion")
    implementation("org.xerial:sqlite-jdbc:$sqliteVersion")
    implementation("com.fasterxml.jackson.core:jackson-databind:$jacksonVersion")
    implementation("com.fasterxml.jackson.dataformat:jackson-dataformat-yaml:$jacksonVersion")

    testImplementation("net.portswigger.burp.extensions:montoya-api:$montoyaVersion")
    testImplementation(platform("org.junit:junit-bom:6.1.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 21
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all,-serial,-processing", "-parameters"))
}

tasks.test {
    useJUnitPlatform()
    // -Pgui runs the window tests (pop-out, full screen) against the real display
    systemProperty("java.awt.headless", if (project.hasProperty("gui")) "false" else "true")
    maxHeapSize = "2g"
    // -Pbench runs the end-to-end benchmarks (build/benchmark.txt)
    if (project.hasProperty("bench")) systemProperty("bench", "true")
    testLogging { events("failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}

tasks.jar {
    archiveFileName = "${project.property("jarBase")}-${project.version}.jar"
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    manifest {
        attributes(
            "Implementation-Title" to project.property("productName").toString(),
            "Implementation-Version" to project.version,
        )
    }
    from(configurations.runtimeClasspath.get().map { if (it.isDirectory) it else zipTree(it) }) {
        exclude("META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA", "META-INF/*.EC", "module-info.class",
                "META-INF/versions/*/module-info.class", "META-INF/MANIFEST.MF",
                // Burp ships for macOS, Windows and Linux on x86_64/aarch64 only: drop other SQLite natives (~10 MB)
                "org/sqlite/native/FreeBSD/**", "org/sqlite/native/Linux/arm*/**", "org/sqlite/native/Linux/ppc64/**",
                "org/sqlite/native/Linux/riscv64/**", "org/sqlite/native/Linux/x86/**", "org/sqlite/native/Linux-Musl/x86/**",
                "org/sqlite/native/Windows/armv7/**", "org/sqlite/native/Windows/x86/**")
    }
    from(files("LICENSE", "THIRD_PARTY_NOTICES")) { into("META-INF") }
}
