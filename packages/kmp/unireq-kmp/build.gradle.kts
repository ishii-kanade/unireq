import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget

plugins {
    id("org.jetbrains.kotlin.multiplatform")
    id("com.android.library")
    `maven-publish`
    signing
}

val libVersion = providers.gradleProperty("unireqVersion").getOrElse("0.4.0")
val androidDepVersion = providers.gradleProperty("unireqAndroidVersion").getOrElse(libVersion)
val simDevice = providers.gradleProperty("unireqIosSimDevice").orNull
val rustTargetDir = providers.gradleProperty("unireqRustTargetDir")
    .orNull
    ?.let { file(it) }
    ?: rootProject.projectDir.resolve("../../target")

group = "io.github.ishiikanade"
version = libVersion

fun KotlinNativeTarget.configureUnireqCinterop(rustTriple: String) {
    compilations.getByName("main") {
        cinterops {
            val unireqKmp by creating {
                defFile(project.file("src/nativeInterop/cinterop/unireq_kmp.def"))
                includeDirs(project.file("src/nativeInterop/cinterop/include"))
                val libDir = rustTargetDir.resolve("$rustTriple/release")
                if (libDir.resolve("libunireq.a").exists()) {
                    extraOpts(
                        "-libraryPath",
                        libDir.absolutePath,
                        "-staticLibrary",
                        "libunireq.a",
                    )
                }
            }
        }
    }
}

kotlin {
    applyDefaultHierarchyTemplate()

    androidTarget {
        publishLibraryVariants("release")
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }
    }

    iosArm64 {
        configureUnireqCinterop("aarch64-apple-ios")
    }

    iosSimulatorArm64 {
        configureUnireqCinterop("aarch64-apple-ios-sim")
        if (!simDevice.isNullOrBlank()) {
            testRuns.named("test") {
                deviceId = simDevice
            }
        }
    }

    iosX64 {
        configureUnireqCinterop("x86_64-apple-ios")
    }

    sourceSets {
        commonMain.dependencies {
            implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
        }
        androidMain.dependencies {
            api("io.github.ishiikanade:unireq:$androidDepVersion")
        }
    }
}

android {
    namespace = "io.github.ishiikanade.unireq.kmp"
    compileSdk = 34

    defaultConfig {
        minSdk = 26
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        abortOnError = false
    }
}

publishing {
    publications.withType<MavenPublication>().configureEach {
        pom {
            name.set("unireq-kmp")
            description.set("First-party Kotlin Multiplatform (commonMain) wrapper for unireq — TLS 1.3-only unified HTTP/1.1, HTTP/2, HTTP/3 (QUIC) & SSE streaming client core built with Rust + UniFFI")
            url.set("https://github.com/ishii-kanade/unireq")
            licenses {
                license {
                    name.set("MIT OR Apache-2.0")
                    url.set("https://github.com/ishii-kanade/unireq")
                }
            }
            developers {
                developer {
                    id.set("ishii-kanade")
                    name.set("Kanade Ishii")
                    url.set("https://github.com/ishii-kanade")
                }
            }
            scm {
                url.set("https://github.com/ishii-kanade/unireq")
                connection.set("scm:git:https://github.com/ishii-kanade/unireq.git")
                developerConnection.set("scm:git:ssh://git@github.com:ishii-kanade/unireq.git")
            }
        }
    }
    repositories {
        maven {
            name = "Staging"
            url = uri(layout.buildDirectory.dir("staging-maven"))
        }
        maven {
            name = "GitHubPackages"
            url = uri("https://maven.pkg.github.com/ishii-kanade/unireq")
            credentials {
                username = System.getenv("GITHUB_ACTOR") ?: "ishii-kanade"
                password = System.getenv("GITHUB_TOKEN") ?: ""
            }
        }
    }
}

val signingKey = System.getenv("SIGNING_KEY")
val signingPassword = System.getenv("SIGNING_PASSWORD")
if (!signingKey.isNullOrBlank() && !signingPassword.isNullOrBlank()) {
    signing {
        useInMemoryPgpKeys(signingKey, signingPassword)
        sign(publishing.publications)
    }
}
