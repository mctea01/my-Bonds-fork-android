package diw.wallet.app

import diw.wallet.app.res.*
import diw.wallet.app.res.Res
import org.jetbrains.compose.resources.StringResource
import diw.wallet.core.zk.ZkAsset
import diw.wallet.core.zk.ZkAssetStatus
import diw.wallet.core.zk.ZkBackend
import diw.wallet.core.zk.ZkCapabilities
import diw.wallet.core.zk.ZkCapability
import diw.wallet.core.zk.ZkEnvironment
import diw.wallet.core.zk.ZkErrors
import diw.wallet.core.zk.ZkNativeStatus
import diw.wallet.core.zk.ZkPdfEngine
import diw.wallet.core.zk.OpenAcAgeCheck
import diw.wallet.core.zk.OpenAcAgeVerifier
import diw.wallet.core.zk.OpenAcProfile
import diw.wallet.core.zk.ZkPlatformInfo
import diw.wallet.core.zk.ZkResult
import diw.wallet.core.zktls.ZkTlsEngine
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * The proofs the wallet produces, with the engine each needs, its default time limit, the limit when the user chose
 * to produce it here anyway, and its measured memory peak (whole process, the zkPDF figure from a phone).
 */
enum class ZkProofKind(
    val backend: ZkBackend,
    private val labelRes: StringResource,
    val timeout: Duration,
    val peakMemoryMb: Long?,
    val extendedTimeout: Duration = 30.minutes,
) {
    PDF(ZkBackend.NOIR_ULTRAHONK, Res.string.zk_kind_pdf, 10.minutes, 2600, 60.minutes),
    AGE(ZkBackend.OPENAC_SPARTAN2, Res.string.agev_age_proof, 5.minutes, 2325),
    TLS(ZkBackend.TLSN, Res.string.zk_kind_tls, 2.minutes, null),
    MDOC_AGE(ZkBackend.LONGFELLOW, Res.string.zk_kind_mdoc_age, 3.minutes, null);

    val label: String get() = tr(labelRes)

    /** Answers a verifier's request, so it cannot be produced elsewhere and imported later. */
    val answersVerifier: Boolean get() = this == AGE || this == MDOC_AGE
}

/** Whether a proof can be produced here and what it still needs; the low-compute choice screen is built from it. */
data class ZkReadiness(
    val kind: ZkProofKind,
    /** False only when the engine cannot run on this device at all (no library, unsupported architecture, not in this build). */
    val canRunHere: Boolean,
    /** Why producing the proof here is not recommended, or impossible; null when nothing stands against it. */
    val advice: String?,
    /** Prover assets that are not installed yet. */
    val missing: List<ZkAsset>,
    val platform: ZkPlatformInfo?,
) {
    val downloadBytes: Long get() = missing.sumOf { it.gzipBytes }
    val installedBytes: Long get() = missing.sumOf { it.installedBytes }
    val recommended: Boolean get() = canRunHere && advice == null
}

enum class ZkJobPhase { QUEUED, RUNNING, DONE, FAILED, CANCELLED, TIMED_OUT }

/** A proof in the background; [message] is what the user is told, never backend detail (it may hold private input). */
data class ZkJob(
    val id: String,
    val kind: ZkProofKind,
    val phase: ZkJobPhase,
    val step: String? = null,
    val message: String? = null,
    val retryable: Boolean = false,
    val startedAt: Instant? = null,
    val timeout: Duration,
) {
    val active: Boolean get() = phase == ZkJobPhase.QUEUED || phase == ZkJobPhase.RUNNING
}

/**
 * How long a finished proof took and the most resident memory seen while it ran, kept for this session so the
 * device thresholds can be tuned from real devices. It holds no proof input; [note] names the circuit composition.
 */
data class ZkMeasurement(
    val kind: ZkProofKind,
    val phase: ZkJobPhase,
    val seconds: Long,
    val peakMemoryMb: Long?,
    val note: String?,
    /** The last progress step shown (e.g. which segment of how many), so a stopped proof still says how far it got. */
    val lastStep: String? = null,
    val platform: ZkPlatformInfo?,
    val at: Instant,
)

data class ZkDownload(val id: String, val received: Long, val total: Long, val error: String? = null)

/**
 * Zero-knowledge state for the screens: what this device can prove ([capability]), which circuit assets are
 * installed, downloads with progress, and proofs running in the background one at a time (each holds gigabytes of
 * native memory), with a time limit, cancellation and a retryable state when they stop. Nothing is loaded or hashed
 * until [refresh] or a proof asks, since checking installed keys reads hundreds of megabytes.
 */
class ZkModel(
    private val scope: CoroutineScope,
    private val environment: ZkEnvironment?,
    /** Long native calls block their thread, so they stay off the shared default pool. */
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(2),
    private val timeoutFor: (ZkProofKind, Boolean) -> Duration = { kind, extended -> if (extended) kind.extendedTimeout else kind.timeout },
    private val clock: Clock = Clock.System,
) {
    val capability = MutableStateFlow<ZkCapability?>(null)
    val native = MutableStateFlow<ZkNativeStatus?>(null)
    /** Why the native library is not available; null when it loaded or has not been tried. */
    val nativeProblem = MutableStateFlow<String?>(if (environment == null) NO_RUNTIME else null)
    val platformInfo = MutableStateFlow<ZkPlatformInfo?>(null)
    val assetStatus = MutableStateFlow<Map<String, ZkAssetStatus>>(emptyMap())
    val downloads = MutableStateFlow<Map<String, ZkDownload>>(emptyMap())
    private val _jobs = MutableStateFlow<Map<String, ZkJob>>(emptyMap())
    val jobs: StateFlow<Map<String, ZkJob>> = _jobs
    val refreshing = MutableStateFlow(false)
    /** The latest finished proofs, newest first, at most [MEASUREMENTS]. */
    val measurements = MutableStateFlow<List<ZkMeasurement>>(emptyList())

    private val nativeLock = Mutex()
    private var nativeTried = false
    private val proving = Mutex()
    private val running = MutableStateFlow<Map<String, Job>>(emptyMap())
    private var downloadJob: Job? = null
    /** The last step of each running proof; proofs run one at a time, so the map stays small. */
    private val lastStep = MutableStateFlow<Map<String, String>>(emptyMap())

    val catalog: List<ZkAsset> get() = environment?.catalog.orEmpty()

    /** Evaluates the device and loads the library if needed, without checking assets; cheap enough for a summary. */
    fun probe(): Job = scope.launch(dispatcher) { evaluate() }

    /** Re-reads resources, loads the library if it has not been, and re-checks every installed asset. */
    fun refresh(): Job = scope.launch(dispatcher) {
        refreshing.value = true
        try {
            evaluate()
            val store = environment?.assets ?: return@launch
            assetStatus.value = catalog.associate { it.id to runCatching { store.status(it.id) }.getOrDefault(ZkAssetStatus.CORRUPT) }
        } finally {
            refreshing.value = false
        }
    }

    private suspend fun evaluate(): ZkCapability {
        val loaded = loadNative()
        val info = environment?.let { runCatching { it.platformInfo() }.getOrNull() }
        platformInfo.value = info
        val result = ZkCapabilities.evaluate(info ?: UNKNOWN_PLATFORM, loaded)
        capability.value = result
        return result
    }

    private suspend fun loadNative(): ZkNativeStatus? = nativeLock.withLock {
        if (nativeTried) return native.value
        nativeTried = true
        val env = environment ?: return null
        when (val result = runCatching { env.loadNative() }.getOrElse { ZkErrors.internal }) {
            is ZkResult.Ok -> native.value = result.value
            is ZkResult.Failed -> nativeProblem.value = result.reason
            ZkResult.Cancelled -> nativeTried = false
        }
        native.value
    }

    private fun proverAssets(backend: ZkBackend) = catalog.filter { it.backend == backend && "prover" in it.role }

    /**
     * What producing [kind] here needs; evaluates the device first if that has not been done. [only] limits the
     * prover assets to those identifiers (a zkPDF composition needs only its own circuits, a Bonds-compatible age proof
     * the optional zkID v5 files); without it optional files are left out.
     */
    suspend fun readiness(kind: ZkProofKind, only: Collection<String>? = null): ZkReadiness = withContext(dispatcher) {
        val capable = capability.value ?: evaluate()
        val store = environment?.assets
        val missing = proverAssets(kind.backend).filter { if (only == null) !it.optional else it.id in only }.filter { asset ->
            val status = assetStatus.value[asset.id] ?: store?.status(asset.id)?.also { s -> assetStatus.update { it + (asset.id to s) } }
            status != ZkAssetStatus.READY
        }
        val info = platformInfo.value
        val canRun = kind.backend in capable.backends
        val advice = when {
            !canRun -> nativeProblem.value ?: capable.reasons[kind.backend] ?: tr(Res.string.zk_engine_missing)
            capable.reasons[kind.backend] != null -> capable.reasons[kind.backend]
            info != null && kind.peakMemoryMb != null && info.availableRamMb < kind.peakMemoryMb ->
                tr(Res.string.zk_low_memory, info.availableRamMb, kind.peakMemoryMb)
            info != null && missing.sumOf { it.installedBytes } / MIB > info.freeDiskMb ->
                tr(Res.string.zk_low_storage)
            else -> null
        }
        ZkReadiness(kind, canRun, advice, missing, info)
    }

    /** The prover files of an age proof [profile], for [readiness]'s only. */
    fun ageAssets(profile: OpenAcProfile): List<String> =
        catalog.filter { it.group == profile.group && "prover" in it.role }.map { it.id }

    /** Verifying assets for [backend] (only [group]'s when given; optional groups count only then) that are not installed. */
    suspend fun missingVerifierAssets(backend: ZkBackend, group: String? = null): List<ZkAsset> = withContext(dispatcher) {
        val store = environment?.assets
        catalog.filter { it.backend == backend && "verifier" in it.role && (if (group == null) !it.optional else it.group == group) }.filter { asset ->
            val status = assetStatus.value[asset.id] ?: store?.status(asset.id)?.also { s -> assetStatus.update { it + (asset.id to s) } }
            status != ZkAssetStatus.READY
        }
    }

    /**
     * The OpenAC age verifier, or why this device cannot check age proofs. Each check waits for any running proof and
     * stops after [VERIFY_TIMEOUT], since both load hundreds of megabytes of keys. It is offered when either profile's
     * verifying keys are installed; a package of a profile whose keys are missing then fails with that reason.
     */
    suspend fun ageVerifier(): ZkResult<OpenAcAgeVerifier> {
        val capable = withContext(dispatcher) { capability.value ?: evaluate() }
        if (ZkBackend.OPENAC_SPARTAN2 !in capable.backends) {
            return ZkResult.Failed(nativeProblem.value ?: capable.reasons[ZkBackend.OPENAC_SPARTAN2] ?: tr(Res.string.zk_no_age_engine), false)
        }
        val installed = OpenAcProfile.entries.filter { missingVerifierAssets(ZkBackend.OPENAC_SPARTAN2, it.group).isEmpty() }
        if (installed.isEmpty()) return ZkResult.Failed(tr(Res.string.zk_age_circuit_needed), false)
        val engine = environment?.ageVerifier ?: return ZkErrors.unsupported
        return ZkResult.Ok(object : OpenAcAgeVerifier {
            // With only the Bonds keys, requests must not ask for proofs this device cannot check.
            override val maxPackageVersion = installed.maxOf { it.packageVersion }

            override suspend fun verify(check: OpenAcAgeCheck): ZkResult<Boolean> = withContext(dispatcher) {
                proving.withLock { withTimeoutOrNull(VERIFY_TIMEOUT) { engine.verify(check) } ?: ZkResult.Failed(TIMED_OUT, true) }
            }
        })
    }

    /** The zkTLS engine, or why this device has none. It needs the native library only (no circuit assets). */
    suspend fun tls(): ZkResult<ZkTlsEngine> {
        val capable = withContext(dispatcher) { capability.value ?: evaluate() }
        if (ZkBackend.TLSN !in capable.backends) {
            return ZkResult.Failed(nativeProblem.value ?: capable.reasons[ZkBackend.TLSN] ?: tr(Res.string.zk_no_tls_engine), false)
        }
        return environment?.tls?.let { ZkResult.Ok(it) } ?: ZkErrors.unsupported
    }

    /**
     * The zkPDF engine, or null when this build or device has none. Verifying needs only the small verification keys
     * and the CRS; [ZkPdfEngine.ready] says whether they are installed.
     */
    suspend fun pdf(): ZkPdfEngine? {
        val capable = withContext(dispatcher) { capability.value ?: evaluate() }
        if (ZkBackend.NOIR_ULTRAHONK !in capable.backends) return null
        return environment?.pdf
    }

    /** Downloads [ids] one after another with progress; stops at the first failure, which stays in [downloads]. */
    fun download(ids: List<String>): Job {
        downloadJob?.cancel()
        return scope.launch(dispatcher) {
            val store = environment?.assets ?: return@launch
            for (id in ids) {
                val asset = catalog.firstOrNull { it.id == id } ?: continue
                downloads.update { it + (id to ZkDownload(id, 0, asset.gzipBytes)) }
                val result = try {
                    store.download(id) { received, total -> downloads.update { it + (id to ZkDownload(id, received, total)) } }
                } catch (e: CancellationException) {
                    downloads.update { it - id }
                    assetStatus.update { it + (id to ZkAssetStatus.MISSING) }
                    throw e
                } catch (_: Exception) {
                    ZkResult.Failed(tr(Res.string.zk_download_failed), true)
                }
                assetStatus.update { it + (id to runCatching { store.status(id) }.getOrDefault(ZkAssetStatus.CORRUPT)) }
                if (result is ZkResult.Failed) {
                    downloads.update { it + (id to ZkDownload(id, 0, asset.gzipBytes, result.reason)) }
                    return@launch
                }
                downloads.update { it - id }
            }
        }.also { downloadJob = it }
    }

    fun cancelDownload() {
        downloadJob?.cancel()
    }

    /**
     * Barretenberg 5 for zkPassport proofs of circuits before 0.22.0: null when the platform has none, else whether it
     * is here, whether the app can fetch it (Google Play), install progress and the last install error.
     */
    data class LegacyComponent(val present: Boolean, val installable: Boolean, val progress: Float? = null, val error: String? = null)

    val legacy = MutableStateFlow<LegacyComponent?>(null)

    /** Reads whether the component is here; cheap, so screens call it when shown. */
    fun checkLegacy(): Job = scope.launch(dispatcher) {
        val c = environment?.zkPassportLegacy ?: return@launch
        val present = runCatching { c.present() }.getOrDefault(false)
        legacy.update { LegacyComponent(present, c.installable, it?.progress, it?.error) }
    }

    /** Installs the component through the platform (a Play on-demand module); the result lands in [legacy]. */
    fun installLegacy(): Job = scope.launch(dispatcher) {
        val c = environment?.zkPassportLegacy ?: return@launch
        if (legacy.value?.progress != null) return@launch
        legacy.value = LegacyComponent(false, c.installable, progress = 0f)
        val error = try {
            c.install { f -> legacy.update { it?.copy(progress = f) } }
        } catch (e: CancellationException) {
            legacy.value = LegacyComponent(false, c.installable)
            throw e
        } catch (e: Exception) {
            "install_failed"
        }
        legacy.value = LegacyComponent(error == null && runCatching { c.present() }.getOrDefault(false), c.installable, null, error)
    }

    suspend fun delete(id: String) = withContext(dispatcher) {
        val store = environment?.assets ?: return@withContext
        store.delete(id)
        if (catalog.firstOrNull { it.id == id }?.backend == ZkBackend.OPENAC_SPARTAN2) environment?.ageProver?.clearCache()
        assetStatus.update { it + (id to ZkAssetStatus.MISSING) }
    }

    /**
     * Runs [prove] in the background after any proof already running. [extended] is the user's choice to produce it
     * here anyway, which lengthens the limit. [prove] reports steps through its argument and must verify its own
     * proof before returning it. Exceptions become a generic failure so no backend text reaches the screen.
     */
    fun <T> prove(
        id: String,
        kind: ZkProofKind,
        extended: Boolean = false,
        note: String? = null,
        prove: suspend (step: (String) -> Unit) -> ZkResult<T>,
    ): Deferred<ZkResult<T>> {
        val limit = timeoutFor(kind, extended)
        set(ZkJob(id, kind, ZkJobPhase.QUEUED, timeout = limit))
        val task = scope.async(dispatcher, start = CoroutineStart.LAZY) {
            try {
                proving.withLock {
                    val capable = capability.value ?: evaluate()
                    if (kind.backend !in capable.backends) return@withLock finish(id, ZkErrors.unsupported)
                    val started = clock.now()
                    set(ZkJob(id, kind, ZkJobPhase.RUNNING, startedAt = started, timeout = limit))
                    val meter = Meter(id, started, kind, note)
                    try {
                        val result = withTimeoutOrNull(limit) {
                            try {
                                prove { step ->
                                    lastStep.update { it + (id to step) }
                                    _jobs.update { jobs -> jobs[id]?.let { jobs + (id to it.copy(step = step)) } ?: jobs }
                                }
                            } catch (e: CancellationException) {
                                throw e
                            } catch (_: Exception) {
                                ZkErrors.internal
                            }
                        }
                        if (result == null) {
                            set(ZkJob(id, kind, ZkJobPhase.TIMED_OUT, message = TIMED_OUT, retryable = true, timeout = limit))
                            meter.stop(ZkJobPhase.TIMED_OUT)
                            ZkResult.Failed(TIMED_OUT, true)
                        } else finish(id, result).also { r ->
                            meter.stop(when (r) {
                                is ZkResult.Ok -> ZkJobPhase.DONE
                                is ZkResult.Failed -> ZkJobPhase.FAILED
                                ZkResult.Cancelled -> ZkJobPhase.CANCELLED
                            })
                        }
                    } finally {
                        meter.stop(ZkJobPhase.CANCELLED)
                    }
                }
            } catch (e: CancellationException) {
                set(ZkJob(id, kind, ZkJobPhase.CANCELLED, message = tr(Res.string.zk_cancelled), retryable = true, timeout = limit))
                throw e
            } finally {
                running.update { it - id }
            }
        }
        // A proof cancelled before its body starts never reaches the catch above, so its queued state is closed here.
        task.invokeOnCompletion { cause ->
            if (cause is CancellationException) _jobs.update { jobs ->
                val job = jobs[id]
                if (job != null && job.active) jobs + (id to job.copy(phase = ZkJobPhase.CANCELLED, step = null, message = tr(Res.string.zk_cancelled), retryable = true)) else jobs
            }
            running.update { it - id }
        }
        running.update { it + (id to task) }
        task.start()
        return task
    }

    private fun <T> finish(id: String, result: ZkResult<T>): ZkResult<T> {
        _jobs.update { jobs ->
            val job = jobs[id] ?: return@update jobs
            jobs + (id to when (result) {
                is ZkResult.Ok -> job.copy(phase = ZkJobPhase.DONE, step = null, message = null)
                is ZkResult.Failed -> job.copy(phase = ZkJobPhase.FAILED, step = null, message = result.reason, retryable = result.retryable)
                ZkResult.Cancelled -> job.copy(phase = ZkJobPhase.CANCELLED, step = null, message = tr(Res.string.zk_cancelled), retryable = true)
            })
        }
        return result
    }

    /** Samples resident memory while one proof runs and records the measurement once, when it stops. */
    private inner class Meter(private val id: String, private val started: Instant, private val kind: ZkProofKind, private val note: String?) {
        private val peak = MutableStateFlow<Long?>(null)
        private var recorded = false
        private val sampler: Job? = environment?.let { env ->
            scope.launch(Dispatchers.Default) {
                while (true) {
                    sample(env)
                    delay(SAMPLE_INTERVAL)
                }
            }
        }

        private fun sample(env: ZkEnvironment) {
            val now = runCatching { env.residentMemoryMb() }.getOrNull() ?: return
            peak.update { maxOf(it ?: 0, now) }
        }

        fun stop(phase: ZkJobPhase) {
            if (recorded) return
            recorded = true
            sampler?.cancel()
            environment?.let { sample(it) }
            val entry = ZkMeasurement(kind, phase, (clock.now() - started).inWholeSeconds, peak.value, note,
                lastStep.value[id], platformInfo.value, clock.now())
            lastStep.update { it - id }
            measurements.update { (listOf(entry) + it).take(MEASUREMENTS) }
        }
    }

    private fun set(job: ZkJob) = _jobs.update { it + (job.id to job) }

    /** Stops a queued or running proof; the native call sees the cancellation through its token. */
    fun cancel(id: String) {
        running.value[id]?.cancel()
    }

    /** Forgets a finished proof's state. */
    fun clear(id: String) = _jobs.update { jobs -> if (jobs[id]?.active == true) jobs else jobs - id }

    companion object {
        val VERIFY_TIMEOUT = 2.minutes
        private val SAMPLE_INTERVAL = 500.milliseconds
        const val MEASUREMENTS = 10
        val TIMED_OUT: String get() = tr(Res.string.zk_timed_out)
        val NO_RUNTIME: String get() = tr(Res.string.zk_no_runtime)
        private const val MIB = 1024L * 1024L
        private val UNKNOWN_PLATFORM = ZkPlatformInfo("unknown", 0, 0, 0, false)
    }
}
