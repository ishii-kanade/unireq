# Keep JNA native bridge and UniFFI generated bindings for consumers using R8/ProGuard
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class uniffi.unireq.** { *; }
