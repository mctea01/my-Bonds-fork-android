import org.jetbrains.compose.desktop.application.dsl.TargetFormat
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import java.nio.file.FileSystems
import java.nio.file.Files
import java.security.KeyStore
import java.security.MessageDigest
import java.util.Locale

plugins {
    kotlin("multiplatform")
    id("com.android.application")
    kotlin("plugin.compose")
    id("org.jetbrains.compose")
    kotlin("plugin.serialization")
}

/** The pinned NDK, also used by native/build.sh. */
val zkNdkVersion = "28.2.13676358"

/** Same modes as core's buildZkDesktop: auto (build when the tools are installed), require, skip, prebuilt. */
val zkNativeMode = providers.gradleProperty("diw.zkNative").orElse(providers.environmentVariable("DIW_ZK_NATIVE"))
    .getOrElse("auto").also { require(it in setOf("auto", "require", "skip", "prebuilt")) { "diw.zkNative must be auto, require, skip or prebuilt" } }

/** Optional native proof backends passed to native/build.sh: empty (runtime only) or a comma list of openac, tlsn, zkpdf, oprf and bb5 (Barretenberg 5 for old zkPassport circuits, needs zkpdf). Set with -Pdiw.zkFeatures or DIW_ZK_FEATURES. */
val zkFeatures = providers.gradleProperty("diw.zkFeatures").orElse(providers.environmentVariable("DIW_ZK_FEATURES"))
    .getOrElse("").also { f ->
        require(f.isEmpty() || f.split(',').let { l -> l.all { it in setOf("openac", "tlsn", "zkpdf", "oprf", "bb5") } && l.toSet().size == l.size }) {
            "diw.zkFeatures must be empty or a comma list of openac, tlsn, zkpdf, oprf and bb5"
        }
    }

/** Git for Windows' bash: a plain "bash" on Windows starts WSL, which usually has no distribution installed. */
val zkBash: String? = if (!System.getProperty("os.name").startsWith("Windows")) "bash" else
    listOfNotNull(System.getenv("ProgramFiles"), System.getenv("ProgramW6432"))
        .map { File(it, "Git/bin/bash.exe") }.firstOrNull { it.isFile }?.path

fun zkCommandOutput(vararg command: String): String? = runCatching {
    val process = ProcessBuilder(*command).directory(rootDir).redirectErrorStream(true).start()
    val output = process.inputStream.readBytes().decodeToString().trim()
    output.takeIf { process.waitFor() == 0 }
}.getOrNull()

/** With diw.zkNative=prebuilt, fails unless both ABIs that native/build.sh android writes are already in native/dist. */
val checkZkAndroidPrebuilt = tasks.register("checkZkAndroidPrebuilt") {
    val libraries = listOf("arm64-v8a", "x86_64").flatMap { abi ->
        listOfNotNull(
            rootProject.file("native/dist/android/$abi/libdiw_zk.so"),
            rootProject.file("native/dist/android-bb5/$abi/libdiw_bb5.so").takeIf { "bb5" in zkFeatures.split(',') },
        )
    }
    onlyIf("diw.zkNative=prebuilt") { zkNativeMode == "prebuilt" }
    doLast {
        val missing = libraries.filterNot { it.isFile }
        if (missing.isNotEmpty()) throw GradleException("diw.zkNative=prebuilt: missing ${missing.joinToString()} (run native/build.sh android, or use another diw.zkNative mode)")
    }
}

val buildZkAndroid = tasks.register<Exec>("buildZkAndroid") {
    workingDir(rootProject.projectDir)
    commandLine(zkBash ?: "bash", "native/build.sh", "android")
    environment("DIW_ZK_FEATURES", zkFeatures)
    inputs.property("zkFeatures", zkFeatures)
    inputs.files(rootProject.fileTree("native") { exclude("target/**", "dist/**") })
    outputs.dir(rootProject.layout.projectDirectory.dir("native/dist/android"))
    // The Barretenberg 5 library of the on-demand module (features/bb5), when DIW_ZK_FEATURES has bb5.
    outputs.dir(rootProject.layout.projectDirectory.dir("native/dist/android-bb5"))
    dependsOn(checkZkAndroidPrebuilt)
    onlyIf("the Rust toolchain, cargo-ndk and the pinned NDK are installed, or diw.zkNative=require") {
        when (zkNativeMode) {
            "require" -> true
            "skip", "prebuilt" -> false
            else -> {
                val ndk = System.getenv("ANDROID_HOME")?.let { File(it, "ndk/$zkNdkVersion/source.properties") }
                (zkBash != null && ndk?.isFile == true && zkCommandOutput("cargo", "ndk", "--version") == "cargo-ndk 4.1.2").also {
                    if (!it) logger.warn("ZK native library not packaged: cargo-ndk 4.1.2 or NDK $zkNdkVersion under ANDROID_HOME not found (-Pdiw.zkNative=require fails instead)")
                }
            }
        }
    }
}

/**
 * The mobile citizen certificate SP account built into this build, from the environment or Gradle properties
 * (DIW_MOICA_SP_SERVICE_ID, DIW_MOICA_SP_AES_KEY, DIW_MOICA_SP_ENV = UAT or PRODUCTION; CI can pass them as secrets, see docs/release.md).
 * The generated source stays in the build directory and is never committed; without the values the app has no
 * built-in account and only the developer setting can supply one.
 */
abstract class GenerateBuiltInSp : DefaultTask() {
    @get:Input @get:Optional abstract val serviceId: Property<String>
    @get:Input @get:Optional abstract val aesKey: Property<String>
    @get:Input @get:Optional abstract val environment: Property<String>
    @get:OutputDirectory abstract val outputDir: DirectoryProperty

    @TaskAction
    fun generate() {
        val id = serviceId.orNull?.trim()?.takeIf { it.isNotEmpty() }
        val key = aesKey.orNull?.trim()?.takeIf { it.isNotEmpty() }
        val env = environment.orNull?.trim()?.uppercase()?.takeIf { it.isNotEmpty() } ?: "UAT"
        if ((id == null) != (key == null)) throw GradleException("DIW_MOICA_SP_SERVICE_ID and DIW_MOICA_SP_AES_KEY must be set together")
        if (id != null && !Regex("[A-Za-z0-9_.-]{1,64}").matches(id)) throw GradleException("DIW_MOICA_SP_SERVICE_ID has unexpected characters")
        if (key != null && !Regex("[A-Za-z0-9+/=_-]{16,128}").matches(key)) throw GradleException("DIW_MOICA_SP_AES_KEY is not base64")
        if (env !in setOf("UAT", "PRODUCTION")) throw GradleException("DIW_MOICA_SP_ENV must be UAT or PRODUCTION")
        fun lit(v: String?) = if (v == null) "null" else "\"" + v + "\""
        val dir = outputDir.get().asFile.resolve("diw/wallet/app").apply { mkdirs() }
        dir.resolve("BuiltInSp.kt").writeText(
            """
            |package diw.wallet.app
            |
            |/** Generated by the build from DIW_MOICA_SP_*; not committed. */
            |internal object BuiltInSp {
            |    const val ENVIRONMENT: String = "$env"
            |    val serviceId: String? = ${lit(id)}
            |    val aesKeyBase64: String? = ${lit(key)}
            |}
            |""".trimMargin()
        )
    }
}

val generateBuiltInSp = tasks.register<GenerateBuiltInSp>("generateBuiltInSp") {
    fun setting(name: String) = providers.environmentVariable(name).orElse(providers.gradleProperty(name))
    serviceId.set(setting("DIW_MOICA_SP_SERVICE_ID"))
    aesKey.set(setting("DIW_MOICA_SP_AES_KEY"))
    environment.set(setting("DIW_MOICA_SP_ENV"))
    outputDir.set(layout.buildDirectory.dir("generated/builtInSp/kotlin"))
}

/** Provision a separate P-256 application key, using secrets or a stable local pair until clean. */
val twdiwApplicationKeySources = layout.buildDirectory.dir("generated/twdiwApplicationKey/kotlin")
val generateTwdiwApplicationKey = tasks.register<Exec>("generateTwdiwApplicationKey") {
    val generator = rootProject.file("tools/twdiw/GenerateApplicationKey.java")
    val java = File(System.getProperty("java.home"), "bin/" + if (System.getProperty("os.name").startsWith("Windows")) "java.exe" else "java")
    commandLine(java, generator, twdiwApplicationKeySources.get().asFile, layout.buildDirectory.dir("twdiwApplicationKeyState").get().asFile)
    inputs.file(generator)
    outputs.dir(twdiwApplicationKeySources)
    // Secrets are inherited by the child process, never command-line arguments or Gradle task inputs/history.
    outputs.upToDateWhen { false }
    outputs.doNotCacheIf("Generated sources contain application signing key material") { true }
}

/**
 * One version for every output. version.properties holds the release line (major.minor), changed by hand for a new
 * stage or release. The patch is the number of commits since the commit that last changed that line: it restarts at 0
 * with each release line, is the same for a commit on every machine and grows with every merge to main. The Android
 * versionCode is major * 1,000,000 + minor * 10,000 + patch. A pull request build is marked -pr<N>, a build outside
 * CI -dev. tools/app-version.sh applies the same rule for the CI file names. -Pdiw.versionName, -Pdiw.versionCode
 * and -Pdiw.desktopVersion still override.
 */
val releaseLine: List<Int> = rootProject.file("version.properties").readLines()
    .firstNotNullOfOrNull { Regex("""\s*version\s*=\s*(\d+)\.(\d+)\s*""").matchEntire(it)?.destructured }
    ?.let { (major, minor) -> listOf(major.toInt(), minor.toInt()) }
    ?: throw GradleException("version.properties needs a line version=<major>.<minor>")
fun git(vararg args: String): String? = try {
    val run = providers.exec {
        commandLine("git", *args)
        workingDir = rootDir
        isIgnoreExitValue = true
    }
    if (run.result.get().exitValue == 0) run.standardOutput.asText.get().trim().ifEmpty { null } else null
} catch (e: Exception) {
    null
}
val inCi: Boolean = providers.environmentVariable("GITHUB_ACTIONS").orNull == "true"
val patch: Int = run {
    val counted = if (git("rev-parse", "--is-shallow-repository") != "false") null
    else git("log", "-G^version=", "-1", "--format=%H", "--", "version.properties")
        ?.let { base -> git("rev-list", "--count", "$base..HEAD") }?.toIntOrNull()
    // tools/app-version.sh fails the CI jobs that publish files when the history is missing; tests only warn.
    if (counted == null && inCi) logger.warn("Version: no full git history, patch 0 (check out with fetch-depth: 0)")
    (counted ?: 0).also { if (it >= 10_000) throw GradleException("Start a new release line in version.properties") }
}
val pullRequest: String? = providers.environmentVariable("GITHUB_REF").orNull
    ?.let { Regex("refs/pull/(\\d+)/.*").matchEntire(it)?.groupValues?.get(1) }
val versionNumber: String = "${releaseLine[0]}.${releaseLine[1]}.$patch"
/** Numeric, as MSI and deb require. */
val desktopVersion: String = (findProperty("diw.desktopVersion") as String?) ?: versionNumber
val appVersionName: String = (findProperty("diw.versionName") as String?)
    ?: (versionNumber + when { !inCi -> "-dev"; pullRequest != null -> "-pr$pullRequest"; else -> "" })
val appVersionCode: Int = (findProperty("diw.versionCode") as String?)?.toInt()
    ?: (releaseLine[0] * 1_000_000 + releaseLine[1] * 10_000 + patch)

tasks.register("printVersion") {
    val name = appVersionName
    doLast { println(name) }
}

/** Version and commit shown on the About page; GitHub sets GITHUB_SHA. */
abstract class GenerateAppBuild : DefaultTask() {
    @get:Input @get:Optional abstract val version: Property<String>
    @get:Input @get:Optional abstract val commit: Property<String>
    @get:OutputDirectory abstract val outputDir: DirectoryProperty

    @TaskAction
    fun generate() {
        val v = version.orNull?.trim()?.takeIf { Regex("[A-Za-z0-9._+-]{1,40}").matches(it) }
        val c = commit.orNull?.trim()?.takeIf { Regex("[0-9a-fA-F]{7,40}").matches(it) }?.take(7)?.lowercase()
        fun lit(x: String?) = if (x == null) "null" else "\"" + x + "\""
        val dir = outputDir.get().asFile.resolve("diw/wallet/app").apply { mkdirs() }
        dir.resolve("AppBuild.kt").writeText(
            """
            |package diw.wallet.app
            |
            |/** Generated by the build; not committed. */
            |internal object AppBuild {
            |    val version: String? = ${lit(v)}
            |    val commit: String? = ${lit(c)}
            |}
            |""".trimMargin()
        )
    }
}

val generateAppBuild = tasks.register<GenerateAppBuild>("generateAppBuild") {
    version.set(appVersionName)
    commit.set(providers.environmentVariable("GITHUB_SHA"))
    outputDir.set(layout.buildDirectory.dir("generated/appBuild/kotlin"))
}

/**
 * The interface languages, read from the translation files: every composeResources values directory with a
 * strings.xml is offered, so a new language needs only its strings.xml (docs/guides/translation.md). Its language is
 * language_tag (BCP 47) when the file has one, else the directory's qualifier (values-ja, values-pt-rBR,
 * values-b+sr+Latn), as files from translation platforms such as Weblate have it; its name is language_self, else the
 * language's own name for itself. Writes AppLanguages.kt and Android's locales_config.xml (per-app language).
 */
abstract class GenerateAppLanguages : DefaultTask() {
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE) abstract val resources: ConfigurableFileCollection
    @get:OutputDirectory abstract val kotlinDir: DirectoryProperty
    @get:OutputDirectory abstract val resDir: DirectoryProperty

    @TaskAction
    fun generate() {
        fun value(xml: String, name: String): String? =
            Regex("<string name=\"" + name + "\"[^>]*>([^<]*)</string>").find(xml)?.groupValues?.get(1)?.trim()?.takeIf { it.isNotEmpty() }
        fun qualifierTag(dir: String): String? {
            val q = dir.removePrefix("values").removePrefix("-").takeIf { it.isNotEmpty() } ?: return null
            if (q.startsWith("b+")) return q.removePrefix("b+").replace('+', '-')
            val parts = q.split('-')
            if (!Regex("[a-z]{2,3}").matches(parts[0])) return null
            return if (parts.size > 1 && Regex("r[A-Z]{2}").matches(parts[1])) parts[0] + "-" + parts[1].drop(1) else parts[0]
        }
        val found = resources.files.filter { it.name == "strings.xml" && it.parentFile.name.startsWith("values") }
            .sortedBy { it.parentFile.name }
            .mapNotNull { f ->
                val xml = f.readText(Charsets.UTF_8)
                val dir = f.parentFile.name
                val tag = value(xml, "language_tag") ?: qualifierTag(dir) ?: return@mapNotNull null
                if (!Regex("[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*").matches(tag)) throw GradleException("Bad language_tag \"$tag\" in $dir")
                val locale = Locale.forLanguageTag(tag)
                val self = value(xml, "language_self")?.replace("&amp;", "&")
                    ?: locale.getDisplayName(locale).replaceFirstChar { it.titlecase(locale) }.takeIf { it.isNotBlank() && it != tag }
                    ?: throw GradleException("$dir/strings.xml: no language_self and no known name for $tag")
                tag to self
            }
        if (found.isEmpty()) throw GradleException("No strings.xml names its language_tag")
        if (found.map { it.first.lowercase() }.toSet().size != found.size) throw GradleException("Two translation files name the same language_tag")
        fun lit(x: String) = "\"" + x.replace("\\", "\\\\").replace("\"", "\\\"").replace("$", "\\$") + "\""
        val dir = kotlinDir.get().asFile.resolve("diw/wallet/app").apply { mkdirs() }
        dir.resolve("AppLanguages.kt").writeText(
            "package diw.wallet.app\n\n/** Generated from the translation files (language_tag, language_self); not committed. */\n" +
                "internal object AppLanguages {\n    val all: List<AppLanguage> = listOf(\n" +
                found.joinToString("") { (tag, self) -> "        AppLanguage(${lit(tag)}, ${lit(self)}),\n" } +
                "    )\n}\n",
            Charsets.UTF_8,
        )
        val xmlDir = resDir.get().asFile.resolve("xml").apply { mkdirs() }
        xmlDir.resolve("locales_config.xml").writeText(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!-- Generated from the translation files: languages offered in the system per-app language settings. -->\n" +
                "<locale-config xmlns:android=\"http://schemas.android.com/apk/res/android\">\n" +
                found.joinToString("") { "    <locale android:name=\"${it.first}\" />\n" } + "</locale-config>\n",
            Charsets.UTF_8,
        )
    }
}

val generateAppLanguages = tasks.register<GenerateAppLanguages>("generateAppLanguages") {
    resources.from(fileTree("src/commonMain/composeResources") { include("values*/strings.xml") })
    kotlinDir.set(layout.buildDirectory.dir("generated/appLanguages/kotlin"))
    resDir.set(layout.buildDirectory.dir("generated/appLanguages/res"))
}


/**
 * iOS (P6): the Rust library's Kotlin/Native bindings (zk-native-ios) need a cinterop, which Kotlin/Native processes
 * only on macOS; elsewhere the iOS code still compiles without them and BBS reports itself unavailable.
 */
val iosNativeBindings = System.getProperty("os.name").startsWith("Mac")
kotlin {
    androidTarget { compilerOptions { jvmTarget.set(JvmTarget.JVM_17) } }
    jvm("desktop") {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_21)
            // PC/SC readers (javax.smartcardio) are outside the java.se module set resolved by default.
            freeCompilerArgs.add("-Xadd-modules=java.smartcardio")
        }
    }
    // iOS (P6): a static framework that the Xcode project in iosApp links (iosApp/README.md). Its name differs from
    // the app's (DiwWallet), which is the Swift module name of the app target.
    listOf(iosArm64(), iosSimulatorArm64()).forEach { target ->
        target.binaries.framework {
            baseName = "DiwShared"
            isStatic = true
            // The Swift app installs the Rust library's bindings at start (IosZkNative.install).
            if (iosNativeBindings) export(project(":zk-native-ios"))
        }
    }
    compilerOptions {
        optIn.add("kotlin.time.ExperimentalTime")
        optIn.add("androidx.compose.material3.ExperimentalMaterial3Api")
    }
    sourceSets {
        commonMain.get().kotlin.srcDir(generateBuiltInSp.map { it.outputDir })
        commonMain.get().kotlin.srcDir(generateAppBuild.map { it.outputDir })
        commonMain.get().kotlin.srcDir(generateAppLanguages.map { it.kotlinDir })
        commonMain.get().kotlin.srcDir(generateTwdiwApplicationKey.map { twdiwApplicationKeySources.get() })
        commonMain.dependencies {
            implementation(project(":core"))
            implementation(libs.compose.runtime)
            implementation(libs.compose.foundation)
            implementation(libs.compose.material3)
            implementation(libs.material.color.utilities)
            implementation(libs.compose.ui)
            implementation(libs.compose.components.resources)
            implementation(libs.coroutines.core)
            implementation(libs.serialization.json)
            implementation(libs.multipaz.doctypes)
        }
        androidMain.dependencies {
            implementation(libs.multipaz.compose)
            // Face comparison for zkPassport FaceMatch answers (docs/design/zkpassport.md 5.6).
            implementation(libs.multipaz.facenet)
            implementation(libs.litert)
            implementation(libs.multipaz.dcapi)
            implementation(libs.tesseract4android)
            implementation(libs.androidx.camera.core)
            implementation(libs.androidx.activity.compose)
            implementation(libs.androidx.fragment)
            implementation(libs.androidx.browser)
            implementation(libs.androidx.credentials)
            implementation(libs.androidx.credentials.registry)
            implementation(libs.play.services.identity.credentials)
            implementation(libs.play.feature.delivery)
            implementation(libs.play.integrity)
            implementation(libs.ktor.client.okhttp)
            implementation(libs.coroutines.android)
            implementation(libs.bcprov)
        }
        iosMain.dependencies {
            implementation(libs.ktor.client.darwin)
            // The camera, its permission and the QR Code detector for scanning (AVFoundation underneath).
            implementation(libs.multipaz.compose)
            if (iosNativeBindings) api(project(":zk-native-ios"))
        }
        getByName("desktopMain") {
            dependencies {
                implementation(compose.desktop.currentOs)
                implementation(libs.ktor.client.java)
                implementation(libs.coroutines.swing)
                implementation(libs.sqlite.jdbc)
                implementation(libs.bcprov)
                // Page previews of PDFs (Android uses the platform's PdfRenderer).
                implementation("org.apache.pdfbox:pdfbox:3.0.8")
            }
        }
        getByName("desktopTest") {
            dependencies {
                implementation(kotlin("test"))
                implementation(project(":test-servers"))
                implementation(libs.ktor.server.netty)
                implementation(project.dependencies.platform(libs.netty.bom))
                implementation(libs.ktor.client.java)
                implementation(libs.ktor.client.mock)
                implementation(libs.bcpkix)
            }
        }
    }
}

// Release key from the environment (CI secrets); see docs/release.md. Blank values count as unset, because GitHub
// Actions passes a missing secret as an empty string. The key is opened here so a wrong secret fails with a clear
// message instead of a padding error at packaging time.
class ReleaseKey(val file: File, val storePassword: String, val alias: String, val keyPassword: String)

/** SHA-256 of the signing certificate, as keytool -list -v prints it, to compare builds in the CI log. */
fun KeyStore.fingerprint(alias: String): String =
    MessageDigest.getInstance("SHA-256").digest(getCertificate(alias).encoded).joinToString(":") { "%02X".format(it) }

val releaseKey: Result<ReleaseKey?> = runCatching {
    fun env(name: String) = System.getenv(name)?.takeIf { it.isNotBlank() }
    val path = env("DIW_KEYSTORE_FILE") ?: return@runCatching null
    val store = file(path)
    if (!store.isFile || store.length() == 0L) {
        throw GradleException("Release keystore $path is missing or empty: check ANDROID_KEYSTORE_BASE64")
    }
    val storePassword = env("DIW_KEYSTORE_PASSWORD")
        ?: throw GradleException("DIW_KEYSTORE_PASSWORD (secret ANDROID_KEYSTORE_PASSWORD) is not set")
    val alias = env("DIW_KEY_ALIAS") ?: throw GradleException("DIW_KEY_ALIAS (secret ANDROID_KEY_ALIAS) is not set")
    val keyStore = try {
        KeyStore.getInstance(store, storePassword.toCharArray())
    } catch (e: Exception) {
        throw GradleException("Cannot open the release keystore: wrong ANDROID_KEYSTORE_PASSWORD or damaged ANDROID_KEYSTORE_BASE64 (${e.message})")
    }
    if (!keyStore.isKeyEntry(alias)) {
        throw GradleException("No key \"$alias\" in the release keystore (ANDROID_KEY_ALIAS); its entries: ${keyStore.aliases().toList()}")
    }
    // keytool saves PKCS12 keys under the store password, so that one is tried when the key password does not work.
    val passwords = listOfNotNull(env("DIW_KEY_PASSWORD"), storePassword).distinct()
    val keyPassword = passwords.firstOrNull { runCatching { keyStore.getKey(alias, it.toCharArray()) }.isSuccess }
        ?: throw GradleException("Key \"$alias\" opens with neither ANDROID_KEY_PASSWORD nor ANDROID_KEYSTORE_PASSWORD")
    if (keyPassword != passwords.first()) logger.warn("ANDROID_KEY_PASSWORD does not open the release key; using the keystore password")
    logger.lifecycle("Release APK signed with key \"$alias\" from $path, SHA-256 ${keyStore.fingerprint(alias)}")
    ReleaseKey(store, storePassword, alias, keyPassword)
}

/**
 * Debug key from DIW_DEBUG_KEYSTORE_FILE (CI writes the DEBUG_KEYSTORE_BASE64 secret there), so every debug APK has
 * the same signature instead of the build machine's own debug key. The Android Studio defaults (password android,
 * alias androiddebugkey) are tried unless DIW_DEBUG_KEYSTORE_PASSWORD or DIW_DEBUG_KEY_ALIAS say otherwise; a
 * keystore with a single key uses that key.
 */
val debugKey: Result<ReleaseKey?> = runCatching {
    fun env(name: String) = System.getenv(name)?.takeIf { it.isNotBlank() }
    val path = env("DIW_DEBUG_KEYSTORE_FILE") ?: return@runCatching null
    val store = file(path)
    if (!store.isFile || store.length() == 0L) throw GradleException("Debug keystore $path is missing or empty: check DEBUG_KEYSTORE_BASE64")
    val storePasswords = listOfNotNull(env("DIW_DEBUG_KEYSTORE_PASSWORD"), "android").distinct()
    val (keyStore, storePassword) = storePasswords.firstNotNullOfOrNull { p ->
        runCatching { KeyStore.getInstance(store, p.toCharArray()) to p }.getOrNull()
    } ?: throw GradleException("Cannot open the debug keystore with password \"android\": set the secret DEBUG_KEYSTORE_PASSWORD")
    val keys = keyStore.aliases().toList().filter { keyStore.isKeyEntry(it) }
    val alias = env("DIW_DEBUG_KEY_ALIAS") ?: keys.singleOrNull() ?: keys.firstOrNull { it.equals("androiddebugkey", ignoreCase = true) }
        ?: throw GradleException("The debug keystore has several keys $keys: set the secret DEBUG_KEY_ALIAS")
    if (alias !in keys) throw GradleException("No key \"$alias\" in the debug keystore; its keys: $keys")
    val keyPassword = listOf(storePassword, "android").distinct().firstOrNull { runCatching { keyStore.getKey(alias, it.toCharArray()) }.isSuccess }
        ?: throw GradleException("The debug key \"$alias\" does not open with the keystore password")
    logger.lifecycle("Debug APK signed with key \"$alias\" from $path, SHA-256 ${keyStore.fingerprint(alias)}")
    ReleaseKey(store, storePassword, alias, keyPassword)
}

android {
    namespace = "diw.wallet.app"
    compileSdk {
        // Compose 1.13 (androidx 1.13) needs the Android 37.1 APIs to compile against.
        version = release(37) { minorApiLevel = 1 }
    }
    ndkVersion = zkNdkVersion
    sourceSets.getByName("main").jniLibs.srcDir(rootProject.file("native/dist/android"))
    defaultConfig {
        applicationId = "diw.wallet.app"
        minSdk = 29
        targetSdk = 37
        versionCode = appVersionCode
        versionName = appVersionName
    }
    signingConfigs {
        debugKey.getOrNull()?.let { key ->
            getByName("debug") {
                storeFile = key.file
                storePassword = key.storePassword
                keyAlias = key.alias
                keyPassword = key.keyPassword
            }
        }
        releaseKey.getOrNull()?.let { key ->
            create("release") {
                storeFile = key.file
                storePassword = key.storePassword
                keyAlias = key.alias
                keyPassword = key.keyPassword
            }
        }
    }
    // Every language stays in the base APK: switching the language in the app must not lose the Android resources
    // (app name, NFC service names) that a Play language split would leave out.
    bundle { language { enableSplit = false } }
    // On-demand components (ZkComponent: Barretenberg 5, the FaceNet-512 model); every package not from Google Play
    // includes them.
    dynamicFeatures += setOf(":bb5", ":facenet")
    androidResources { generateLocaleConfig = false }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    packaging {
        // JNA's AAR also carries ABIs that Android no longer supports.
        jniLibs.excludes += setOf("lib/armeabi/**", "lib/mips/**", "lib/mips64/**")
        resources {
            excludes += setOf(
                "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
                "META-INF/{AL2.0,LGPL2.1}",
                "META-INF/INDEX.LIST",
                "META-INF/DEPENDENCIES",
                "META-INF/io.netty.versions.properties",
                "META-INF/LICENSE.md",
                "META-INF/NOTICE.md",
                "META-INF/*.kotlin_module",
            )
        }
    }
    buildTypes {
        getByName("release") {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            proguardFiles(rootProject.file("native/zk.pro"))
            // Without a release key the optimized APK is signed with the debug key, so it still installs for testing.
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
        }
    }
}

tasks.matching { it.name.startsWith("merge") && it.name.endsWith("JniLibFolders") }.configureEach {
    dependsOn(buildZkAndroid)
}

// A key that is set but does not open stops the builds it signs at once; the other builds and tests still run.
releaseKey.exceptionOrNull()?.message?.let { problem ->
    tasks.matching { it.name == "preReleaseBuild" }.configureEach { doFirst { throw GradleException(problem) } }
}
debugKey.exceptionOrNull()?.message?.let { problem ->
    tasks.matching { it.name == "preDebugBuild" }.configureEach { doFirst { throw GradleException(problem) } }
}

configurations.all {
    resolutionStrategy {
        force("org.bouncycastle:bcprov-jdk18on:1.87", "org.bouncycastle:bcpkix-jdk18on:1.87", "org.bouncycastle:bcpg-jdk18on:1.87")
    }
}

// The About page's third-party list for each platform (third-party/README.md): generateThirdPartyAndroid,
// generateThirdPartyDesktop and generateThirdPartyIos write files/third-party.json, NOTICE.txt and LICENSE.txt as
// platform Compose resources.
apply(from = "third-party.gradle.kts")
fun thirdPartyOutput(task: String): Provider<Directory> =
    tasks.named(task).flatMap { @Suppress("UNCHECKED_CAST") (it.property("outputDir") as DirectoryProperty) }

// Interface strings: composeResources/values (English), values-zh (Traditional Chinese) and values-zh-rCN (Simplified
// Chinese), see docs/design/i18n.md and docs/guides/translation.md.
compose.resources {
    packageOfResClass = "diw.wallet.app.res"
    generateResClass = always
    customDirectory(sourceSetName = "androidMain", directoryProvider = thirdPartyOutput("generateThirdPartyAndroid"))
    customDirectory(sourceSetName = "desktopMain", directoryProvider = thirdPartyOutput("generateThirdPartyDesktop"))
    customDirectory(sourceSetName = "iosMain", directoryProvider = thirdPartyOutput("generateThirdPartyIos"))
}

compose.desktop {
    application {
        mainClass = "diw.wallet.app.desktop.MainKt"
        // PC/SC: the module is not resolved by default from the class path, and the reader list re-establishes the
        // smart card context after Windows restarts the service.
        jvmArgs += listOf("--add-modules=java.smartcardio", "--add-opens=java.smartcardio/sun.security.smartcardio=ALL-UNNAMED")
        // The JVM caps its heap at a quarter of RAM by default; document parsing and large imports get half. Proving
        // runs in the native library, whose memory is outside the heap and not limited by this.
        jvmArgs += listOf("-XX:MaxRAMPercentage=50", "-Dfile.encoding=UTF-8")
        nativeDistributions {
            // Linux is released as an AppImage built from createReleaseDistributable (tools/linux-appimage.sh); the
            // other Linux formats can still be built locally.
            targetFormats(TargetFormat.Msi, TargetFormat.Exe, TargetFormat.Deb, TargetFormat.Rpm, TargetFormat.AppImage)
            packageName = "DIW-MY-WALLET"
            // Each installer upgrades the previous one, as the patch number grows.
            packageVersion = desktopVersion
            description = "DIW MY WALLET"
            vendor = "DIW MY WALLET"
            modules("java.instrument", "java.logging", "java.management", "java.naming", "java.net.http", "java.smartcardio", "java.sql", "jdk.crypto.ec", "jdk.httpserver", "jdk.unsupported")
            // Memory figures for the zero-knowledge capability check (com.sun.management).
            modules("jdk.management")
            // Signing with PKCS#11 tokens (SunPKCS11), and on Windows with keys in the certificate store (SunMSCAPI),
            // which only the Windows JDK has.
            modules("jdk.crypto.cryptoki")
            if (System.getProperty("os.name").startsWith("Windows")) modules("jdk.crypto.mscapi")
            windows {
                menuGroup = "DIW MY WALLET"
                upgradeUuid = "5d0f4a52-8a3e-4b8e-9f0c-6c1d2b7e3a41"
                perUserInstall = true
                shortcut = true
                iconFile.set(project.file("icons/app-icon.ico"))
            }
            linux {
                shortcut = true
                iconFile.set(project.file("icons/app-icon.png"))
            }
        }
        buildTypes.release.proguard {
            configurationFiles.from(rootProject.file("native/zk.pro"))
            configurationFiles.from(project.file("compose-desktop.pro"))
            obfuscate.set(false)
        }
    }
}

// Bouncy Castle ships as a signed jar. ProGuard rewrites its classes and the uber jar replaces its manifest, so the
// signature no longer matches and the JVM refuses to start; both outputs drop the signature files.
val jarSignatures = listOf("META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA", "META-INF/*.EC")
tasks.withType<Jar>().matching { it.name.contains("UberJar") }.configureEach { exclude(jarSignatures) }
val proguardOutput = layout.buildDirectory.dir("compose/tmp/main-release/proguard")
tasks.matching { it.name == "proguardReleaseJars" }.configureEach {
    doLast {
        val signature = Regex(".*\\.(SF|RSA|DSA|EC)", RegexOption.IGNORE_CASE)
        proguardOutput.get().asFile.listFiles { f -> f.extension == "jar" }?.forEach { jar ->
            FileSystems.newFileSystem(jar.toPath()).use { fs ->
                val meta = fs.getPath("META-INF")
                if (Files.isDirectory(meta)) {
                    Files.list(meta).use { s -> s.toList() }
                        .filter { signature.matches(it.fileName.toString()) }
                        .forEach { Files.delete(it) }
                }
            }
        }
    }
}

tasks.named<Test>("desktopTest") {
    useJUnitPlatform()
    jvmArgs("-Dfile.encoding=UTF-8", "-Duser.language=zh", "-Duser.country=TW", "-Xmx3g", "--add-modules=java.smartcardio")
    // -Pdiw.nativeAgent=<dir> (tools/desktop-native.sh): the tests run on GraalVM ($GRAALVM_HOME) under the tracing
    // agent, which merges the reflection, JNI and resources they reach into <dir> for the native executable.
    (findProperty("diw.nativeAgent") as String?)?.let { dir ->
        val graal = System.getenv("GRAALVM_HOME") ?: throw GradleException("diw.nativeAgent needs GRAALVM_HOME")
        executable = File(graal, if (System.getProperty("os.name").startsWith("Windows")) "bin/java.exe" else "bin/java").path
        jvmArgs("-agentlib:native-image-agent=config-merge-dir=${File(dir).absolutePath}")
        outputs.upToDateWhen { false }
    }
    testLogging {
        events("passed", "failed", "skipped")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

androidComponents {
    onVariants { variant ->
        variant.sources.res?.addGeneratedSourceDirectory(generateAppLanguages, GenerateAppLanguages::resDir)
    }
}
