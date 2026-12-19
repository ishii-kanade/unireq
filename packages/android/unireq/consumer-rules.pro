# Keep JNA native bridge, UniFFI generated bindings, and Android platform verifier JNI bridge
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class uniffi.unireq.** { *; }
-keep class io.github.ishiikanade.unireq.UnireqAndroid { *; }
-keep class io.github.ishiikanade.unireq.UnireqInitProvider { *; }
-keep class org.rustls.platformverifier.** { *; }
