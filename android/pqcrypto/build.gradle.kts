// Pure Kotlin/JVM library: the hybrid post-quantum envelope, wire-compatible
// with the Python `pp_crypto` package on the server side.  No Android deps,
// so `./gradlew :pqcrypto:test` runs on any JDK.
plugins {
    kotlin("jvm") version "2.0.21"
}

repositories {
    mavenCentral()
}

dependencies {
    // BouncyCastle supplies X25519, ML-KEM-768 (FIPS 203), HKDF and the
    // PQC primitives.  1.78+ is required for the final ML-KEM (org.bouncycastle.pqc.crypto.mlkem).
    implementation("org.bouncycastle:bcprov-jdk18on:1.79")
    // Minimal JSON for the envelope wire format.
    implementation("org.json:json:20240303")

    testImplementation(kotlin("test"))
}

tasks.test {
    useJUnitPlatform()
}

kotlin {
    jvmToolchain(17)
}
