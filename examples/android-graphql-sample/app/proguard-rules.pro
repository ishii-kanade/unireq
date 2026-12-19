# Keep JNA native bridge and UniFFI generated bindings when R8/ProGuard is enabled
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class uniffi.secure_http.** { *; }
