// PurePrivacy Android client (v0.2 scaffold).
//
// `:pqcrypto` is a pure Kotlin/JVM module so the hybrid post-quantum
// envelope can be unit-tested on any JDK (`./gradlew :pqcrypto:test`) with
// NO Android SDK, emulator or device.  The `:app` module (the actual Matrix
// client UI) is the part that needs the full Android toolchain + a device,
// and is deliberately left as a documented stub in this scaffold.
rootProject.name = "pureprivacy-android"

include(":pqcrypto")
// include(":app")   // enable once the Android SDK + a Matrix client lib are wired in
