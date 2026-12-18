pluginManagement {
    repositories {
        google()
        maven { url = uri("https://maven-central.storage-download.googleapis.com/maven2/") }
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories {
        google()
        maven { url = uri("https://maven-central.storage-download.googleapis.com/maven2/") }
        mavenCentral()
        // Tesseract4Android (machine readable zone OCR) is published only on JitPack; nothing else is taken from it.
        maven {
            url = uri("https://jitpack.io")
            content { includeGroup("cz.adaptech.tesseract4android") }
        }
    }
}
rootProject.name = "diw-wallet"
include(":core", ":test-servers", ":app", ":zk-prover-server", ":bb5", ":facenet", ":zk-native-ios")
project(":bb5").projectDir = file("features/bb5")
project(":facenet").projectDir = file("features/facenet")
project(":zk-prover-server").projectDir = file("tools/zk-prover-server")
