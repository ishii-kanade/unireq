plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
    `maven-publish`
    signing
}

val libVersion = providers.gradleProperty("unireqVersion").getOrElse("0.4.0")

android {
    namespace = "io.github.ishiikanade.unireq"
    compileSdk = 34

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    lint {
        abortOnError = false
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

dependencies {
    api("net.java.dev.jna:jna:5.17.0@aar")
    implementation(files("libs/rustls-platform-verifier-0.2.0.jar"))
}

afterEvaluate {
    publishing {
        publications {
            create<MavenPublication>("release") {
                from(components["release"])
                groupId = "io.github.ishiikanade"
                artifactId = "unireq"
                version = libVersion

                pom {
                    name.set("unireq")
                    description.set("TLS 1.3-only unified HTTP/1.1, HTTP/2, HTTP/3 (QUIC) & SSE streaming client core for Android, iOS, and KMP built with Rust + UniFFI")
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
            sign(publishing.publications["release"])
        }
    }
}
