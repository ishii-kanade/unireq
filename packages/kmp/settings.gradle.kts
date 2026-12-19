pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.PREFER_SETTINGS)
    repositories {
        google()
        mavenCentral()

        val localAndroidMaven = providers.gradleProperty("unireqAndroidMavenDir")
            .orNull
            ?.let { file(it) }
            ?: file("../android/unireq/build/staging-maven")
        if (localAndroidMaven.exists()) {
            maven {
                name = "LocalUnireqAndroidStaging"
                url = uri(localAndroidMaven)
            }
        }

        maven {
            name = "UnireqPublicMaven"
            url = uri("https://raw.githubusercontent.com/ishii-kanade/unireq/maven-repo")
        }
    }
}

rootProject.name = "unireq-kmp-root"
include(":unireq-kmp")
