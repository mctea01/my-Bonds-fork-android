

@file:Suppress("RemoveRedundantBackticks")
@file:OptIn(ExperimentalForeignApi::class)

package diw.wallet.zknative.bindings

// Common helper code.
//
// Ideally this would live in a separate .kt file where it can be unittested etc
// in isolation, and perhaps even published as a re-useable package.
//
// However, it's important that the details of how this helper code works (e.g. the
// way that different builtin types are passed across the FFI) exactly match what's
// expected by the Rust code on the other side of the interface. In practice right
// now that means coming from the exact some version of `uniffi` that was used to
// compile the Rust component. The easiest way to ensure this is to bundle the Kotlin
// helpers directly inline like we're doing here.

import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.COpaquePointerVar
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.CValue
import kotlinx.cinterop.DoubleVar
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.FloatVar
import kotlinx.cinterop.IntVar
import kotlinx.cinterop.LongVar
import kotlinx.cinterop.ShortVar
import kotlinx.cinterop.get
import kotlinx.cinterop.pointed
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.set
import kotlinx.cinterop.staticCFunction
import kotlinx.cinterop.useContents
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.cValue
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.plus
import kotlinx.cinterop.ptr
import kotlinx.cinterop.readValue
import kotlinx.cinterop.toCPointer
import kotlinx.cinterop.usePinned
import kotlin.experimental.ExperimentalNativeApi
import kotlinx.cinterop.nativeHeap
import kotlinx.cinterop.value
import kotlinx.cinterop.CFunction
import kotlinx.cinterop.write
import kotlin.coroutines.resume
import platform.posix.memcpy
import kotlin.native.ref.createCleaner
import kotlinx.atomicfu.AtomicBoolean
import kotlinx.atomicfu.atomic
import kotlinx.cinterop.invoke


internal typealias Pointer = CPointer<out kotlinx.cinterop.CPointed>
internal val NullPointer: Pointer? = null
internal fun Pointer.toLong(): Long = rawValue.toLong()
internal fun kotlin.Long.toPointer(): Pointer = requireNotNull(this.toCPointer())


public class ByteBuffer(
    internal val pointer: CPointer<kotlinx.cinterop.ByteVar>,
    internal val capacity: Int,
    internal var position: Int = 0,
) {
    public fun position(): Int = position

    public fun hasRemaining(): Boolean = capacity != position

    private fun checkRemaining(bytes: Int) {
        val remaining = capacity - position
        require(bytes <= remaining) { 
            "buffer is exhausted: required: $bytes, remaining: $remaining, capacity: $capacity, position: $position" 
        }
    }

    public fun get(): Byte {
        checkRemaining(1)
        return pointer[position++]
    }

    public fun get(bytesToRead: Int): ByteArray {
        checkRemaining(bytesToRead)
        val result = ByteArray(bytesToRead)
        if (result.isNotEmpty()) {
            result.usePinned { pinned ->
                memcpy(pinned.addressOf(0), pointer + position, bytesToRead.convert())
            }
            position += bytesToRead
        }
        return result
    }

    public fun getShort(): Short {
        checkRemaining(2)
        return (((pointer[position++].toInt() and 0xff) shl 8)
                or (pointer[position++].toInt() and 0xff)).toShort()
    }

    public fun getInt(): Int {
        checkRemaining(4)
        return (((pointer[position++].toInt() and 0xff) shl 24)
                or ((pointer[position++].toInt() and 0xff) shl 16)
                or ((pointer[position++].toInt() and 0xff) shl 8)
                or (pointer[position++].toInt() and 0xff))
    }

    public fun getLong(): Long {
        checkRemaining(8)
        return (((pointer[position++].toLong() and 0xffL) shl 56)
                or ((pointer[position++].toLong() and 0xffL) shl 48)
                or ((pointer[position++].toLong() and 0xffL) shl 40)
                or ((pointer[position++].toLong() and 0xffL) shl 32)
                or ((pointer[position++].toLong() and 0xffL) shl 24)
                or ((pointer[position++].toLong() and 0xffL) shl 16)
                or ((pointer[position++].toLong() and 0xffL) shl 8)
                or (pointer[position++].toLong() and 0xffL))
    }

    public fun getFloat(): Float = Float.fromBits(getInt())

    public fun getDouble(): Double = Double.fromBits(getLong())

    public fun put(value: Byte) {
        checkRemaining(1)
        pointer[position++] = value
    }

    public fun put(src: ByteArray) {
        checkRemaining(src.size)
        if (src.isNotEmpty()) {
            src.usePinned { pinned ->
                memcpy(pointer + position, pinned.addressOf(0), src.size.convert())
            }
            position += src.size
        }
    }

    public fun putShort(value: Short) {
        checkRemaining(2)
        pointer[position++] = (value.toInt() ushr 8 and 0xff).toByte()
        pointer[position++] = (value.toInt() and 0xff).toByte()
    }

    public fun putInt(value: Int) {
        checkRemaining(4)
        pointer[position++] = (value ushr 24 and 0xff).toByte()
        pointer[position++] = (value ushr 16 and 0xff).toByte()
        pointer[position++] = (value ushr 8 and 0xff).toByte()
        pointer[position++] = (value and 0xff).toByte()
    }

    public fun putLong(value: Long) {
        checkRemaining(8)
        pointer[position++] = (value ushr 56 and 0xffL).toByte()
        pointer[position++] = (value ushr 48 and 0xffL).toByte()
        pointer[position++] = (value ushr 40 and 0xffL).toByte()
        pointer[position++] = (value ushr 32 and 0xffL).toByte()
        pointer[position++] = (value ushr 24 and 0xffL).toByte()
        pointer[position++] = (value ushr 16 and 0xffL).toByte()
        pointer[position++] = (value ushr 8 and 0xffL).toByte()
        pointer[position++] = (value and 0xffL).toByte()
    }

    public fun putFloat(value: Float): Unit = putInt(value.toRawBits())

    public fun putDouble(value: Double): Unit = putLong(value.toRawBits())
}
public fun RustBuffer.setValue(array: RustBufferByValue) {
    this.data = array.data
    this.len = array.len
    this.capacity = array.capacity
}

internal object RustBufferHelper {
    internal fun allocValue(size: ULong = 0UL): RustBufferByValue = uniffiRustCall { status ->
        // Note: need to convert the size to a `Long` value to make this work with JVM.
        UniffiLib.ffi_diw_zk_rustbuffer_alloc(size.toLong(), status)
    }.also {
        if(it.data == null) {
            throw RuntimeException("RustBuffer.alloc() returned null data pointer (size=${size})")
        }
    }

    internal fun free(buf: RustBufferByValue) = uniffiRustCall { status ->
        UniffiLib.ffi_diw_zk_rustbuffer_free(buf, status)
    }
}

public typealias RustBuffer = CPointer<diw_zk.cinterop.RustBuffer>

public var RustBuffer.capacity: Long
    get() = pointed.capacity
    set(value) { pointed.capacity = value }
public var RustBuffer.len: Long
    get() = pointed.len
    set(value) { pointed.len = value }
public var RustBuffer.data: Pointer?
    get() = pointed.data
    set(value) { pointed.data = value?.reinterpret() }
public fun RustBuffer.asByteBuffer(): ByteBuffer? {
    require(pointed.len <= Int.MAX_VALUE) {
        val length = pointed.len
        "cannot handle RustBuffer longer than Int.MAX_VALUE bytes: length is $length"
    }
    return ByteBuffer(
        pointed.data?.reinterpret<kotlinx.cinterop.ByteVar>() ?: return null,
        pointed.len.toInt(),
    )
}

public typealias RustBufferByValue = CValue<diw_zk.cinterop.RustBuffer>
public fun RustBufferByValue(
    capacity: Long,
    len: Long,
    data: Pointer?,
): RustBufferByValue {
    return cValue<diw_zk.cinterop.RustBuffer> {
        this.capacity = capacity
        this.len = len
        this.data = data?.reinterpret()
    }
}
public val RustBufferByValue.capacity: Long
    get() = useContents { capacity }
public val RustBufferByValue.len: Long
    get() = useContents { len }
public val RustBufferByValue.data: Pointer?
    get() = useContents { data }
public fun RustBufferByValue.asByteBuffer(): ByteBuffer? {
    require(len <= Int.MAX_VALUE) {
        val length = len
        "cannot handle RustBuffer longer than Int.MAX_VALUE bytes: length is $length"
    }
    return ByteBuffer(
        data?.reinterpret<kotlinx.cinterop.ByteVar>() ?: return null,
        len.toInt(),
    )
}

internal typealias ForeignBytes = CPointer<diw_zk.cinterop.ForeignBytes>
internal var ForeignBytes.len: Int
    get() = pointed.len
    set(value) { pointed.len = value }
internal var ForeignBytes.data: Pointer?
    get() = pointed.data
    set(value) { pointed.data = value?.reinterpret() }

internal typealias ForeignBytesByValue = CValue<diw_zk.cinterop.ForeignBytes>
internal val ForeignBytesByValue.len: Int
    get() = useContents { len }
internal val ForeignBytesByValue.data: Pointer?
    get() = useContents { data }

public interface FfiConverter<KotlinType, FfiType> {
    // Convert an FFI type to a Kotlin type
    public fun lift(value: FfiType): KotlinType

    // Convert an Kotlin type to an FFI type
    public fun lower(value: KotlinType): FfiType

    // Read a Kotlin type from a `ByteBuffer`
    public fun read(buf: ByteBuffer): KotlinType

    // Calculate bytes to allocate when creating a `RustBuffer`
    //
    // This must return at least as many bytes as the write() function will
    // write. It can return more bytes than needed, for example when writing
    // Strings we can't know the exact bytes needed until we the UTF-8
    // encoding, so we pessimistically allocate the largest size possible (3
    // bytes per codepoint).  Allocating extra bytes is not really a big deal
    // because the `RustBuffer` is short-lived.
    public fun allocationSize(value: KotlinType): ULong

    // Write a Kotlin type to a `ByteBuffer`
    public fun write(value: KotlinType, buf: ByteBuffer)

    // Lower a value into a `RustBuffer`
    //
    // This method lowers a value into a `RustBuffer` rather than the normal
    // FfiType.  It's used by the callback interface code.  Callback interface
    // returns are always serialized into a `RustBuffer` regardless of their
    // normal FFI type.
    public fun lowerIntoRustBuffer(value: KotlinType): RustBufferByValue {
        val rbuf = RustBufferHelper.allocValue(allocationSize(value))
        val bbuf = rbuf.asByteBuffer()!!
        write(value, bbuf)
        return RustBufferByValue(
            capacity = rbuf.capacity,
            len = bbuf.position().toLong(),
            data = rbuf.data,
        )
    }

    // Lift a value from a `RustBuffer`.
    //
    // This here mostly because of the symmetry with `lowerIntoRustBuffer()`.
    // It's currently only used by the `FfiConverterRustBuffer` class below.
    public fun liftFromRustBuffer(rbuf: RustBufferByValue): KotlinType {
        val byteBuf = rbuf.asByteBuffer()!!
        try {
           val item = read(byteBuf)
           if (byteBuf.hasRemaining()) {
               throw RuntimeException("junk remaining in buffer after lifting, something is very wrong!!")
           }
           return item
        } finally {
            RustBufferHelper.free(rbuf)
        }
    }
}

// FfiConverter that uses `RustBuffer` as the FfiType
public interface FfiConverterRustBuffer<KotlinType>: FfiConverter<KotlinType, RustBufferByValue> {
    override fun lift(value: RustBufferByValue): KotlinType = liftFromRustBuffer(value)
    override fun lower(value: KotlinType): RustBufferByValue = lowerIntoRustBuffer(value)
}

internal const val UNIFFI_CALL_SUCCESS = 0.toByte()
internal const val UNIFFI_CALL_ERROR = 1.toByte()
internal const val UNIFFI_CALL_UNEXPECTED_ERROR = 2.toByte()

// Default Implementations
internal fun UniffiRustCallStatus.isSuccess(): Boolean
    = code == UNIFFI_CALL_SUCCESS

internal fun UniffiRustCallStatus.isError(): Boolean
    = code == UNIFFI_CALL_ERROR

internal fun UniffiRustCallStatus.isPanic(): Boolean
    = code == UNIFFI_CALL_UNEXPECTED_ERROR

internal fun UniffiRustCallStatusByValue.isSuccess(): Boolean
    = code == UNIFFI_CALL_SUCCESS

internal fun UniffiRustCallStatusByValue.isError(): Boolean
    = code == UNIFFI_CALL_ERROR

internal fun UniffiRustCallStatusByValue.isPanic(): Boolean
    = code == UNIFFI_CALL_UNEXPECTED_ERROR

// Each top-level error class has a companion object that can lift the error from the call status's rust buffer
public interface UniffiRustCallStatusErrorHandler<E> {
    public fun lift(errorBuf: RustBufferByValue): E
}

// Helpers for calling Rust
// In practice we usually need to be synchronized to call this safely, so it doesn't
// synchronize itself

// Call a rust function that returns a Result<>.  Pass in the Error class companion that corresponds to the Err
internal inline fun <U, E: kotlin.Exception> uniffiRustCallWithError(errorHandler: UniffiRustCallStatusErrorHandler<E>, crossinline callback: (UniffiRustCallStatus) -> U): U {
    return UniffiRustCallStatusHelper.withReference() { status ->
        val returnValue = callback(status)
        uniffiCheckCallStatus(errorHandler, status)
        returnValue
    }
}

// Check `status` and throw an error if the call wasn't successful
internal fun<E: kotlin.Exception> uniffiCheckCallStatus(errorHandler: UniffiRustCallStatusErrorHandler<E>, status: UniffiRustCallStatus) {
    if (status.isSuccess()) {
        return
    } else if (status.isError()) {
        throw errorHandler.lift(status.errorBuf)
    } else if (status.isPanic()) {
        // when the rust code sees a panic, it tries to construct a rustbuffer
        // with the message.  but if that code panics, then it just sends back
        // an empty buffer.
        if (status.errorBuf.len > 0) {
            throw InternalException(FfiConverterString.lift(status.errorBuf))
        } else {
            throw InternalException("Rust panic")
        }
    } else {
        throw InternalException("Unknown rust call status: $status.code")
    }
}

// UniffiRustCallStatusErrorHandler implementation for times when we don't expect a CALL_ERROR
public object UniffiNullRustCallStatusErrorHandler: UniffiRustCallStatusErrorHandler<InternalException> {
    override fun lift(errorBuf: RustBufferByValue): InternalException {
        RustBufferHelper.free(errorBuf)
        return InternalException("Unexpected CALL_ERROR")
    }
}

// Call a rust function that returns a plain value
internal inline fun <U> uniffiRustCall(crossinline callback: (UniffiRustCallStatus) -> U): U {
    return uniffiRustCallWithError(UniffiNullRustCallStatusErrorHandler, callback)
}

internal inline fun<T> uniffiTraitInterfaceCall(
    callStatus: UniffiRustCallStatus,
    makeCall: () -> T,
    writeReturn: (T) -> Unit,
) {
    try {
        writeReturn(makeCall())
    } catch(e: kotlin.Exception) {
        callStatus.code = UNIFFI_CALL_UNEXPECTED_ERROR
        callStatus.errorBuf = FfiConverterString.lower(e.toString())
    }
}

internal inline fun<T, reified E: Throwable> uniffiTraitInterfaceCallWithError(
    callStatus: UniffiRustCallStatus,
    makeCall: () -> T,
    writeReturn: (T) -> Unit,
    lowerError: (E) -> RustBufferByValue
) {
    try {
        writeReturn(makeCall())
    } catch(e: kotlin.Exception) {
        if (e is E) {
            callStatus.code = UNIFFI_CALL_ERROR
            callStatus.errorBuf = lowerError(e)
        } else {
            callStatus.code = UNIFFI_CALL_UNEXPECTED_ERROR
            callStatus.errorBuf = FfiConverterString.lower(e.toString())
        }
    }
}

internal typealias UniffiRustCallStatus = CPointer<diw_zk.cinterop.UniffiRustCallStatus>
internal var UniffiRustCallStatus.code: Byte
    get() = pointed.code
    set(value) { pointed.code = value }
internal var UniffiRustCallStatus.errorBuf: RustBufferByValue
    get() = pointed.errorBuf.readValue()
    set(value) { value.place(pointed.errorBuf.ptr) }

internal typealias UniffiRustCallStatusByValue = CValue<diw_zk.cinterop.UniffiRustCallStatus>
internal fun UniffiRustCallStatusByValue(
    code: Byte,
    errorBuf: RustBufferByValue
): UniffiRustCallStatusByValue {
    return cValue<diw_zk.cinterop.UniffiRustCallStatus> {
        this.code = code
        errorBuf.write(this.errorBuf.rawPtr)
    }
}
internal val UniffiRustCallStatusByValue.code: Byte
    get() = useContents { code }
internal val UniffiRustCallStatusByValue.errorBuf: RustBufferByValue
    get() = useContents { errorBuf.readValue() }

internal object UniffiRustCallStatusHelper {
    fun allocValue() = cValue<diw_zk.cinterop.UniffiRustCallStatus>()
    fun <U> withReference(
        block: (UniffiRustCallStatus) -> U
    ): U {
        return memScoped {
            val status = alloc<diw_zk.cinterop.UniffiRustCallStatus>()
            block(status.ptr)
        }
    }
}

internal class UniffiHandleMap<T: Any> {
    private val mapLock = kotlinx.atomicfu.locks.ReentrantLock()
    private val map = HashMap<Long, T>()

    // We'll start at 1L to prevent "Null Pointers" in native's `interpretCPointer`
    private val counter: kotlinx.atomicfu.AtomicLong = kotlinx.atomicfu.atomic(1L)

    internal val size: Int
        get() = map.size

    // Insert a new object into the handle map and get a handle for it
    internal fun insert(obj: T): Long {
        val handle = counter.getAndAdd(1)
        syncAccess { map.put(handle, obj) }
        return handle
    }

    // Get an object from the handle map
    internal fun get(handle: Long): T {
        return syncAccess { map.get(handle) } ?: throw InternalException("UniffiHandleMap.get: Invalid handle")
    }

    // Remove an entry from the handlemap and get the Kotlin object back
    internal fun remove(handle: Long): T {
        return syncAccess { map.remove(handle) } ?: throw InternalException("UniffiHandleMap.remove: Invalid handle")
    }

    internal fun <T> syncAccess(block: () -> T): T {
        mapLock.lock()
        try {
            return block()
        } finally {
            mapLock.unlock()
        }
    }
}

internal typealias ByteByReference = CPointer<ByteVar>
internal fun ByteByReference.setValue(value: Byte) {
    this.pointed.value = value
}
internal fun ByteByReference.getValue() : Byte {
    return this.pointed.value
}

internal typealias DoubleByReference = CPointer<DoubleVar>
internal fun DoubleByReference.setValue(value: Double) {
    this.pointed.value = value
}
internal fun DoubleByReference.getValue() : Double {
    return this.pointed.value
}

internal typealias FloatByReference = CPointer<FloatVar>
internal fun FloatByReference.setValue(value: Float) {
    this.pointed.value = value
}
internal fun FloatByReference.getValue() : Float {
    return this.pointed.value
}

internal typealias IntByReference = CPointer<IntVar>
internal fun IntByReference.setValue(value: Int) {
    this.pointed.value = value
}
internal fun IntByReference.getValue() : Int {
    return this.pointed.value
}

internal typealias LongByReference = CPointer<LongVar>
internal fun LongByReference.setValue(value: Long) {
    this.pointed.value = value
}
internal fun LongByReference.getValue() : Long {
    return this.pointed.value
}

internal typealias PointerByReference = CPointer<COpaquePointerVar>
internal fun PointerByReference.setValue(value: Pointer?) {
    this.pointed.value = value
}
internal fun PointerByReference.getValue(): Pointer? {
    return this.pointed.value
}

internal typealias ShortByReference = CPointer<ShortVar>
internal fun ShortByReference.setValue(value: Short) {
    this.pointed.value = value
}
internal fun ShortByReference.getValue(): Short {
    return this.pointed.value
}

// Contains loading, initialization code,
// and the FFI Function declarations.

internal typealias UniffiRustFutureContinuationCallback = diw_zk.cinterop.UniffiRustFutureContinuationCallback
internal typealias UniffiForeignFutureFree = diw_zk.cinterop.UniffiForeignFutureFree
internal typealias UniffiCallbackInterfaceFree = diw_zk.cinterop.UniffiCallbackInterfaceFree
internal typealias UniffiForeignFuture = CPointer<diw_zk.cinterop.UniffiForeignFuture>

internal var UniffiForeignFuture.`handle`: Long
    get() = pointed.`handle`
    set(value) {
        pointed.`handle` = value
    }

internal var UniffiForeignFuture.`free`: UniffiForeignFutureFree?
    get() = pointed.`free`
    set(value) {
        pointed.`free` = value
    }


internal fun UniffiForeignFuture.uniffiSetValue(other: UniffiForeignFuture) {
    `handle` = other.`handle`
    `free` = other.`free`
}
internal fun UniffiForeignFuture.uniffiSetValue(other: UniffiForeignFutureUniffiByValue) {
    `handle` = other.`handle`
    `free` = other.`free`
}

internal typealias UniffiForeignFutureUniffiByValue = CValue<diw_zk.cinterop.UniffiForeignFuture>
internal fun UniffiForeignFutureUniffiByValue(
    `handle`: Long,
    `free`: UniffiForeignFutureFree?,
): UniffiForeignFutureUniffiByValue {
    return cValue<diw_zk.cinterop.UniffiForeignFuture> {
        this.`handle` = `handle`
        this.`free` = `free`
    }
}


internal val UniffiForeignFutureUniffiByValue.`handle`: Long
    get() = useContents { `handle` }

internal val UniffiForeignFutureUniffiByValue.`free`: UniffiForeignFutureFree?
    get() = useContents { `free` }

internal typealias UniffiForeignFutureStructU8 = CPointer<diw_zk.cinterop.UniffiForeignFutureStructU8>

internal var UniffiForeignFutureStructU8.`returnValue`: Byte
    get() = pointed.`returnValue`
    set(value) {
        pointed.`returnValue` = value
    }

internal var UniffiForeignFutureStructU8.`callStatus`: UniffiRustCallStatusByValue
    get() = pointed.`callStatus`.readValue()
    set(value) {
        value.write(pointed.`callStatus`.rawPtr)
    }


internal fun UniffiForeignFutureStructU8.uniffiSetValue(other: UniffiForeignFutureStructU8) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}
internal fun UniffiForeignFutureStructU8.uniffiSetValue(other: UniffiForeignFutureStructU8UniffiByValue) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}

internal typealias UniffiForeignFutureStructU8UniffiByValue = CValue<diw_zk.cinterop.UniffiForeignFutureStructU8>
internal fun UniffiForeignFutureStructU8UniffiByValue(
    `returnValue`: Byte,
    `callStatus`: UniffiRustCallStatusByValue,
): UniffiForeignFutureStructU8UniffiByValue {
    return cValue<diw_zk.cinterop.UniffiForeignFutureStructU8> {
        this.`returnValue` = `returnValue`
        `callStatus`.write(this.`callStatus`.rawPtr)
    }
}


internal val UniffiForeignFutureStructU8UniffiByValue.`returnValue`: Byte
    get() = useContents { `returnValue` }

internal val UniffiForeignFutureStructU8UniffiByValue.`callStatus`: UniffiRustCallStatusByValue
    get() = useContents { `callStatus`.readValue() }

internal typealias UniffiForeignFutureCompleteU8 = diw_zk.cinterop.UniffiForeignFutureCompleteU8
internal typealias UniffiForeignFutureStructI8 = CPointer<diw_zk.cinterop.UniffiForeignFutureStructI8>

internal var UniffiForeignFutureStructI8.`returnValue`: Byte
    get() = pointed.`returnValue`
    set(value) {
        pointed.`returnValue` = value
    }

internal var UniffiForeignFutureStructI8.`callStatus`: UniffiRustCallStatusByValue
    get() = pointed.`callStatus`.readValue()
    set(value) {
        value.write(pointed.`callStatus`.rawPtr)
    }


internal fun UniffiForeignFutureStructI8.uniffiSetValue(other: UniffiForeignFutureStructI8) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}
internal fun UniffiForeignFutureStructI8.uniffiSetValue(other: UniffiForeignFutureStructI8UniffiByValue) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}

internal typealias UniffiForeignFutureStructI8UniffiByValue = CValue<diw_zk.cinterop.UniffiForeignFutureStructI8>
internal fun UniffiForeignFutureStructI8UniffiByValue(
    `returnValue`: Byte,
    `callStatus`: UniffiRustCallStatusByValue,
): UniffiForeignFutureStructI8UniffiByValue {
    return cValue<diw_zk.cinterop.UniffiForeignFutureStructI8> {
        this.`returnValue` = `returnValue`
        `callStatus`.write(this.`callStatus`.rawPtr)
    }
}


internal val UniffiForeignFutureStructI8UniffiByValue.`returnValue`: Byte
    get() = useContents { `returnValue` }

internal val UniffiForeignFutureStructI8UniffiByValue.`callStatus`: UniffiRustCallStatusByValue
    get() = useContents { `callStatus`.readValue() }

internal typealias UniffiForeignFutureCompleteI8 = diw_zk.cinterop.UniffiForeignFutureCompleteI8
internal typealias UniffiForeignFutureStructU16 = CPointer<diw_zk.cinterop.UniffiForeignFutureStructU16>

internal var UniffiForeignFutureStructU16.`returnValue`: Short
    get() = pointed.`returnValue`
    set(value) {
        pointed.`returnValue` = value
    }

internal var UniffiForeignFutureStructU16.`callStatus`: UniffiRustCallStatusByValue
    get() = pointed.`callStatus`.readValue()
    set(value) {
        value.write(pointed.`callStatus`.rawPtr)
    }


internal fun UniffiForeignFutureStructU16.uniffiSetValue(other: UniffiForeignFutureStructU16) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}
internal fun UniffiForeignFutureStructU16.uniffiSetValue(other: UniffiForeignFutureStructU16UniffiByValue) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}

internal typealias UniffiForeignFutureStructU16UniffiByValue = CValue<diw_zk.cinterop.UniffiForeignFutureStructU16>
internal fun UniffiForeignFutureStructU16UniffiByValue(
    `returnValue`: Short,
    `callStatus`: UniffiRustCallStatusByValue,
): UniffiForeignFutureStructU16UniffiByValue {
    return cValue<diw_zk.cinterop.UniffiForeignFutureStructU16> {
        this.`returnValue` = `returnValue`
        `callStatus`.write(this.`callStatus`.rawPtr)
    }
}


internal val UniffiForeignFutureStructU16UniffiByValue.`returnValue`: Short
    get() = useContents { `returnValue` }

internal val UniffiForeignFutureStructU16UniffiByValue.`callStatus`: UniffiRustCallStatusByValue
    get() = useContents { `callStatus`.readValue() }

internal typealias UniffiForeignFutureCompleteU16 = diw_zk.cinterop.UniffiForeignFutureCompleteU16
internal typealias UniffiForeignFutureStructI16 = CPointer<diw_zk.cinterop.UniffiForeignFutureStructI16>

internal var UniffiForeignFutureStructI16.`returnValue`: Short
    get() = pointed.`returnValue`
    set(value) {
        pointed.`returnValue` = value
    }

internal var UniffiForeignFutureStructI16.`callStatus`: UniffiRustCallStatusByValue
    get() = pointed.`callStatus`.readValue()
    set(value) {
        value.write(pointed.`callStatus`.rawPtr)
    }


internal fun UniffiForeignFutureStructI16.uniffiSetValue(other: UniffiForeignFutureStructI16) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}
internal fun UniffiForeignFutureStructI16.uniffiSetValue(other: UniffiForeignFutureStructI16UniffiByValue) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}

internal typealias UniffiForeignFutureStructI16UniffiByValue = CValue<diw_zk.cinterop.UniffiForeignFutureStructI16>
internal fun UniffiForeignFutureStructI16UniffiByValue(
    `returnValue`: Short,
    `callStatus`: UniffiRustCallStatusByValue,
): UniffiForeignFutureStructI16UniffiByValue {
    return cValue<diw_zk.cinterop.UniffiForeignFutureStructI16> {
        this.`returnValue` = `returnValue`
        `callStatus`.write(this.`callStatus`.rawPtr)
    }
}


internal val UniffiForeignFutureStructI16UniffiByValue.`returnValue`: Short
    get() = useContents { `returnValue` }

internal val UniffiForeignFutureStructI16UniffiByValue.`callStatus`: UniffiRustCallStatusByValue
    get() = useContents { `callStatus`.readValue() }

internal typealias UniffiForeignFutureCompleteI16 = diw_zk.cinterop.UniffiForeignFutureCompleteI16
internal typealias UniffiForeignFutureStructU32 = CPointer<diw_zk.cinterop.UniffiForeignFutureStructU32>

internal var UniffiForeignFutureStructU32.`returnValue`: Int
    get() = pointed.`returnValue`
    set(value) {
        pointed.`returnValue` = value
    }

internal var UniffiForeignFutureStructU32.`callStatus`: UniffiRustCallStatusByValue
    get() = pointed.`callStatus`.readValue()
    set(value) {
        value.write(pointed.`callStatus`.rawPtr)
    }


internal fun UniffiForeignFutureStructU32.uniffiSetValue(other: UniffiForeignFutureStructU32) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}
internal fun UniffiForeignFutureStructU32.uniffiSetValue(other: UniffiForeignFutureStructU32UniffiByValue) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}

internal typealias UniffiForeignFutureStructU32UniffiByValue = CValue<diw_zk.cinterop.UniffiForeignFutureStructU32>
internal fun UniffiForeignFutureStructU32UniffiByValue(
    `returnValue`: Int,
    `callStatus`: UniffiRustCallStatusByValue,
): UniffiForeignFutureStructU32UniffiByValue {
    return cValue<diw_zk.cinterop.UniffiForeignFutureStructU32> {
        this.`returnValue` = `returnValue`
        `callStatus`.write(this.`callStatus`.rawPtr)
    }
}


internal val UniffiForeignFutureStructU32UniffiByValue.`returnValue`: Int
    get() = useContents { `returnValue` }

internal val UniffiForeignFutureStructU32UniffiByValue.`callStatus`: UniffiRustCallStatusByValue
    get() = useContents { `callStatus`.readValue() }

internal typealias UniffiForeignFutureCompleteU32 = diw_zk.cinterop.UniffiForeignFutureCompleteU32
internal typealias UniffiForeignFutureStructI32 = CPointer<diw_zk.cinterop.UniffiForeignFutureStructI32>

internal var UniffiForeignFutureStructI32.`returnValue`: Int
    get() = pointed.`returnValue`
    set(value) {
        pointed.`returnValue` = value
    }

internal var UniffiForeignFutureStructI32.`callStatus`: UniffiRustCallStatusByValue
    get() = pointed.`callStatus`.readValue()
    set(value) {
        value.write(pointed.`callStatus`.rawPtr)
    }


internal fun UniffiForeignFutureStructI32.uniffiSetValue(other: UniffiForeignFutureStructI32) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}
internal fun UniffiForeignFutureStructI32.uniffiSetValue(other: UniffiForeignFutureStructI32UniffiByValue) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}

internal typealias UniffiForeignFutureStructI32UniffiByValue = CValue<diw_zk.cinterop.UniffiForeignFutureStructI32>
internal fun UniffiForeignFutureStructI32UniffiByValue(
    `returnValue`: Int,
    `callStatus`: UniffiRustCallStatusByValue,
): UniffiForeignFutureStructI32UniffiByValue {
    return cValue<diw_zk.cinterop.UniffiForeignFutureStructI32> {
        this.`returnValue` = `returnValue`
        `callStatus`.write(this.`callStatus`.rawPtr)
    }
}


internal val UniffiForeignFutureStructI32UniffiByValue.`returnValue`: Int
    get() = useContents { `returnValue` }

internal val UniffiForeignFutureStructI32UniffiByValue.`callStatus`: UniffiRustCallStatusByValue
    get() = useContents { `callStatus`.readValue() }

internal typealias UniffiForeignFutureCompleteI32 = diw_zk.cinterop.UniffiForeignFutureCompleteI32
internal typealias UniffiForeignFutureStructU64 = CPointer<diw_zk.cinterop.UniffiForeignFutureStructU64>

internal var UniffiForeignFutureStructU64.`returnValue`: Long
    get() = pointed.`returnValue`
    set(value) {
        pointed.`returnValue` = value
    }

internal var UniffiForeignFutureStructU64.`callStatus`: UniffiRustCallStatusByValue
    get() = pointed.`callStatus`.readValue()
    set(value) {
        value.write(pointed.`callStatus`.rawPtr)
    }


internal fun UniffiForeignFutureStructU64.uniffiSetValue(other: UniffiForeignFutureStructU64) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}
internal fun UniffiForeignFutureStructU64.uniffiSetValue(other: UniffiForeignFutureStructU64UniffiByValue) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}

internal typealias UniffiForeignFutureStructU64UniffiByValue = CValue<diw_zk.cinterop.UniffiForeignFutureStructU64>
internal fun UniffiForeignFutureStructU64UniffiByValue(
    `returnValue`: Long,
    `callStatus`: UniffiRustCallStatusByValue,
): UniffiForeignFutureStructU64UniffiByValue {
    return cValue<diw_zk.cinterop.UniffiForeignFutureStructU64> {
        this.`returnValue` = `returnValue`
        `callStatus`.write(this.`callStatus`.rawPtr)
    }
}


internal val UniffiForeignFutureStructU64UniffiByValue.`returnValue`: Long
    get() = useContents { `returnValue` }

internal val UniffiForeignFutureStructU64UniffiByValue.`callStatus`: UniffiRustCallStatusByValue
    get() = useContents { `callStatus`.readValue() }

internal typealias UniffiForeignFutureCompleteU64 = diw_zk.cinterop.UniffiForeignFutureCompleteU64
internal typealias UniffiForeignFutureStructI64 = CPointer<diw_zk.cinterop.UniffiForeignFutureStructI64>

internal var UniffiForeignFutureStructI64.`returnValue`: Long
    get() = pointed.`returnValue`
    set(value) {
        pointed.`returnValue` = value
    }

internal var UniffiForeignFutureStructI64.`callStatus`: UniffiRustCallStatusByValue
    get() = pointed.`callStatus`.readValue()
    set(value) {
        value.write(pointed.`callStatus`.rawPtr)
    }


internal fun UniffiForeignFutureStructI64.uniffiSetValue(other: UniffiForeignFutureStructI64) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}
internal fun UniffiForeignFutureStructI64.uniffiSetValue(other: UniffiForeignFutureStructI64UniffiByValue) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}

internal typealias UniffiForeignFutureStructI64UniffiByValue = CValue<diw_zk.cinterop.UniffiForeignFutureStructI64>
internal fun UniffiForeignFutureStructI64UniffiByValue(
    `returnValue`: Long,
    `callStatus`: UniffiRustCallStatusByValue,
): UniffiForeignFutureStructI64UniffiByValue {
    return cValue<diw_zk.cinterop.UniffiForeignFutureStructI64> {
        this.`returnValue` = `returnValue`
        `callStatus`.write(this.`callStatus`.rawPtr)
    }
}


internal val UniffiForeignFutureStructI64UniffiByValue.`returnValue`: Long
    get() = useContents { `returnValue` }

internal val UniffiForeignFutureStructI64UniffiByValue.`callStatus`: UniffiRustCallStatusByValue
    get() = useContents { `callStatus`.readValue() }

internal typealias UniffiForeignFutureCompleteI64 = diw_zk.cinterop.UniffiForeignFutureCompleteI64
internal typealias UniffiForeignFutureStructF32 = CPointer<diw_zk.cinterop.UniffiForeignFutureStructF32>

internal var UniffiForeignFutureStructF32.`returnValue`: Float
    get() = pointed.`returnValue`
    set(value) {
        pointed.`returnValue` = value
    }

internal var UniffiForeignFutureStructF32.`callStatus`: UniffiRustCallStatusByValue
    get() = pointed.`callStatus`.readValue()
    set(value) {
        value.write(pointed.`callStatus`.rawPtr)
    }


internal fun UniffiForeignFutureStructF32.uniffiSetValue(other: UniffiForeignFutureStructF32) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}
internal fun UniffiForeignFutureStructF32.uniffiSetValue(other: UniffiForeignFutureStructF32UniffiByValue) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}

internal typealias UniffiForeignFutureStructF32UniffiByValue = CValue<diw_zk.cinterop.UniffiForeignFutureStructF32>
internal fun UniffiForeignFutureStructF32UniffiByValue(
    `returnValue`: Float,
    `callStatus`: UniffiRustCallStatusByValue,
): UniffiForeignFutureStructF32UniffiByValue {
    return cValue<diw_zk.cinterop.UniffiForeignFutureStructF32> {
        this.`returnValue` = `returnValue`
        `callStatus`.write(this.`callStatus`.rawPtr)
    }
}


internal val UniffiForeignFutureStructF32UniffiByValue.`returnValue`: Float
    get() = useContents { `returnValue` }

internal val UniffiForeignFutureStructF32UniffiByValue.`callStatus`: UniffiRustCallStatusByValue
    get() = useContents { `callStatus`.readValue() }

internal typealias UniffiForeignFutureCompleteF32 = diw_zk.cinterop.UniffiForeignFutureCompleteF32
internal typealias UniffiForeignFutureStructF64 = CPointer<diw_zk.cinterop.UniffiForeignFutureStructF64>

internal var UniffiForeignFutureStructF64.`returnValue`: Double
    get() = pointed.`returnValue`
    set(value) {
        pointed.`returnValue` = value
    }

internal var UniffiForeignFutureStructF64.`callStatus`: UniffiRustCallStatusByValue
    get() = pointed.`callStatus`.readValue()
    set(value) {
        value.write(pointed.`callStatus`.rawPtr)
    }


internal fun UniffiForeignFutureStructF64.uniffiSetValue(other: UniffiForeignFutureStructF64) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}
internal fun UniffiForeignFutureStructF64.uniffiSetValue(other: UniffiForeignFutureStructF64UniffiByValue) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}

internal typealias UniffiForeignFutureStructF64UniffiByValue = CValue<diw_zk.cinterop.UniffiForeignFutureStructF64>
internal fun UniffiForeignFutureStructF64UniffiByValue(
    `returnValue`: Double,
    `callStatus`: UniffiRustCallStatusByValue,
): UniffiForeignFutureStructF64UniffiByValue {
    return cValue<diw_zk.cinterop.UniffiForeignFutureStructF64> {
        this.`returnValue` = `returnValue`
        `callStatus`.write(this.`callStatus`.rawPtr)
    }
}


internal val UniffiForeignFutureStructF64UniffiByValue.`returnValue`: Double
    get() = useContents { `returnValue` }

internal val UniffiForeignFutureStructF64UniffiByValue.`callStatus`: UniffiRustCallStatusByValue
    get() = useContents { `callStatus`.readValue() }

internal typealias UniffiForeignFutureCompleteF64 = diw_zk.cinterop.UniffiForeignFutureCompleteF64
internal typealias UniffiForeignFutureStructPointer = CPointer<diw_zk.cinterop.UniffiForeignFutureStructPointer>

internal var UniffiForeignFutureStructPointer.`returnValue`: Pointer?
    get() = pointed.`returnValue`
    set(value) {
        pointed.`returnValue` = value
    }

internal var UniffiForeignFutureStructPointer.`callStatus`: UniffiRustCallStatusByValue
    get() = pointed.`callStatus`.readValue()
    set(value) {
        value.write(pointed.`callStatus`.rawPtr)
    }


internal fun UniffiForeignFutureStructPointer.uniffiSetValue(other: UniffiForeignFutureStructPointer) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}
internal fun UniffiForeignFutureStructPointer.uniffiSetValue(other: UniffiForeignFutureStructPointerUniffiByValue) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}

internal typealias UniffiForeignFutureStructPointerUniffiByValue = CValue<diw_zk.cinterop.UniffiForeignFutureStructPointer>
internal fun UniffiForeignFutureStructPointerUniffiByValue(
    `returnValue`: Pointer?,
    `callStatus`: UniffiRustCallStatusByValue,
): UniffiForeignFutureStructPointerUniffiByValue {
    return cValue<diw_zk.cinterop.UniffiForeignFutureStructPointer> {
        this.`returnValue` = `returnValue`
        `callStatus`.write(this.`callStatus`.rawPtr)
    }
}


internal val UniffiForeignFutureStructPointerUniffiByValue.`returnValue`: Pointer?
    get() = useContents { `returnValue` }

internal val UniffiForeignFutureStructPointerUniffiByValue.`callStatus`: UniffiRustCallStatusByValue
    get() = useContents { `callStatus`.readValue() }

internal typealias UniffiForeignFutureCompletePointer = diw_zk.cinterop.UniffiForeignFutureCompletePointer
internal typealias UniffiForeignFutureStructRustBuffer = CPointer<diw_zk.cinterop.UniffiForeignFutureStructRustBuffer>

internal var UniffiForeignFutureStructRustBuffer.`returnValue`: RustBufferByValue
    get() = pointed.`returnValue`.readValue()
    set(value) {
        value.write(pointed.`returnValue`.rawPtr)
    }

internal var UniffiForeignFutureStructRustBuffer.`callStatus`: UniffiRustCallStatusByValue
    get() = pointed.`callStatus`.readValue()
    set(value) {
        value.write(pointed.`callStatus`.rawPtr)
    }


internal fun UniffiForeignFutureStructRustBuffer.uniffiSetValue(other: UniffiForeignFutureStructRustBuffer) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}
internal fun UniffiForeignFutureStructRustBuffer.uniffiSetValue(other: UniffiForeignFutureStructRustBufferUniffiByValue) {
    `returnValue` = other.`returnValue`
    `callStatus` = other.`callStatus`
}

internal typealias UniffiForeignFutureStructRustBufferUniffiByValue = CValue<diw_zk.cinterop.UniffiForeignFutureStructRustBuffer>
internal fun UniffiForeignFutureStructRustBufferUniffiByValue(
    `returnValue`: RustBufferByValue,
    `callStatus`: UniffiRustCallStatusByValue,
): UniffiForeignFutureStructRustBufferUniffiByValue {
    return cValue<diw_zk.cinterop.UniffiForeignFutureStructRustBuffer> {
        `returnValue`.write(this.`returnValue`.rawPtr)
        `callStatus`.write(this.`callStatus`.rawPtr)
    }
}


internal val UniffiForeignFutureStructRustBufferUniffiByValue.`returnValue`: RustBufferByValue
    get() = useContents { `returnValue`.readValue() }

internal val UniffiForeignFutureStructRustBufferUniffiByValue.`callStatus`: UniffiRustCallStatusByValue
    get() = useContents { `callStatus`.readValue() }

internal typealias UniffiForeignFutureCompleteRustBuffer = diw_zk.cinterop.UniffiForeignFutureCompleteRustBuffer
internal typealias UniffiForeignFutureStructVoid = CPointer<diw_zk.cinterop.UniffiForeignFutureStructVoid>

internal var UniffiForeignFutureStructVoid.`callStatus`: UniffiRustCallStatusByValue
    get() = pointed.`callStatus`.readValue()
    set(value) {
        value.write(pointed.`callStatus`.rawPtr)
    }


internal fun UniffiForeignFutureStructVoid.uniffiSetValue(other: UniffiForeignFutureStructVoid) {
    `callStatus` = other.`callStatus`
}
internal fun UniffiForeignFutureStructVoid.uniffiSetValue(other: UniffiForeignFutureStructVoidUniffiByValue) {
    `callStatus` = other.`callStatus`
}

internal typealias UniffiForeignFutureStructVoidUniffiByValue = CValue<diw_zk.cinterop.UniffiForeignFutureStructVoid>
internal fun UniffiForeignFutureStructVoidUniffiByValue(
    `callStatus`: UniffiRustCallStatusByValue,
): UniffiForeignFutureStructVoidUniffiByValue {
    return cValue<diw_zk.cinterop.UniffiForeignFutureStructVoid> {
        `callStatus`.write(this.`callStatus`.rawPtr)
    }
}


internal val UniffiForeignFutureStructVoidUniffiByValue.`callStatus`: UniffiRustCallStatusByValue
    get() = useContents { `callStatus`.readValue() }

internal typealias UniffiForeignFutureCompleteVoid = diw_zk.cinterop.UniffiForeignFutureCompleteVoid
internal typealias UniffiCallbackInterfaceZkProgressMethod0 = diw_zk.cinterop.UniffiCallbackInterfaceZkProgressMethod0
internal typealias UniffiCallbackInterfaceZkTlsChannelMethod0 = diw_zk.cinterop.UniffiCallbackInterfaceZkTlsChannelMethod0
internal typealias UniffiCallbackInterfaceZkTlsChannelMethod1 = diw_zk.cinterop.UniffiCallbackInterfaceZkTlsChannelMethod1
internal typealias UniffiCallbackInterfaceZkTlsChannelMethod2 = diw_zk.cinterop.UniffiCallbackInterfaceZkTlsChannelMethod2
internal typealias UniffiCallbackInterfaceZkTlsReceiptIssuerMethod0 = diw_zk.cinterop.UniffiCallbackInterfaceZkTlsReceiptIssuerMethod0
internal typealias UniffiCallbackInterfaceZkTlsRevealChooserMethod0 = diw_zk.cinterop.UniffiCallbackInterfaceZkTlsRevealChooserMethod0
internal typealias UniffiVTableCallbackInterfaceZkProgress = CPointer<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkProgress>

internal var UniffiVTableCallbackInterfaceZkProgress.`onProgress`: UniffiCallbackInterfaceZkProgressMethod0?
    get() = pointed.`onProgress`
    set(value) {
        pointed.`onProgress` = value
    }

internal var UniffiVTableCallbackInterfaceZkProgress.`uniffiFree`: UniffiCallbackInterfaceFree?
    get() = pointed.`uniffiFree`
    set(value) {
        pointed.`uniffiFree` = value
    }


internal fun UniffiVTableCallbackInterfaceZkProgress.uniffiSetValue(other: UniffiVTableCallbackInterfaceZkProgress) {
    `onProgress` = other.`onProgress`
    `uniffiFree` = other.`uniffiFree`
}
internal fun UniffiVTableCallbackInterfaceZkProgress.uniffiSetValue(other: UniffiVTableCallbackInterfaceZkProgressUniffiByValue) {
    `onProgress` = other.`onProgress`
    `uniffiFree` = other.`uniffiFree`
}

internal typealias UniffiVTableCallbackInterfaceZkProgressUniffiByValue = CValue<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkProgress>
internal fun UniffiVTableCallbackInterfaceZkProgressUniffiByValue(
    `onProgress`: UniffiCallbackInterfaceZkProgressMethod0?,
    `uniffiFree`: UniffiCallbackInterfaceFree?,
): UniffiVTableCallbackInterfaceZkProgressUniffiByValue {
    return cValue<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkProgress> {
        this.`onProgress` = `onProgress`
        this.`uniffiFree` = `uniffiFree`
    }
}


internal val UniffiVTableCallbackInterfaceZkProgressUniffiByValue.`onProgress`: UniffiCallbackInterfaceZkProgressMethod0?
    get() = useContents { `onProgress` }

internal val UniffiVTableCallbackInterfaceZkProgressUniffiByValue.`uniffiFree`: UniffiCallbackInterfaceFree?
    get() = useContents { `uniffiFree` }

internal typealias UniffiVTableCallbackInterfaceZkTlsChannel = CPointer<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkTlsChannel>

internal var UniffiVTableCallbackInterfaceZkTlsChannel.`send`: UniffiCallbackInterfaceZkTlsChannelMethod0?
    get() = pointed.`send`
    set(value) {
        pointed.`send` = value
    }

internal var UniffiVTableCallbackInterfaceZkTlsChannel.`receive`: UniffiCallbackInterfaceZkTlsChannelMethod1?
    get() = pointed.`receive`
    set(value) {
        pointed.`receive` = value
    }

internal var UniffiVTableCallbackInterfaceZkTlsChannel.`close`: UniffiCallbackInterfaceZkTlsChannelMethod2?
    get() = pointed.`close`
    set(value) {
        pointed.`close` = value
    }

internal var UniffiVTableCallbackInterfaceZkTlsChannel.`uniffiFree`: UniffiCallbackInterfaceFree?
    get() = pointed.`uniffiFree`
    set(value) {
        pointed.`uniffiFree` = value
    }


internal fun UniffiVTableCallbackInterfaceZkTlsChannel.uniffiSetValue(other: UniffiVTableCallbackInterfaceZkTlsChannel) {
    `send` = other.`send`
    `receive` = other.`receive`
    `close` = other.`close`
    `uniffiFree` = other.`uniffiFree`
}
internal fun UniffiVTableCallbackInterfaceZkTlsChannel.uniffiSetValue(other: UniffiVTableCallbackInterfaceZkTlsChannelUniffiByValue) {
    `send` = other.`send`
    `receive` = other.`receive`
    `close` = other.`close`
    `uniffiFree` = other.`uniffiFree`
}

internal typealias UniffiVTableCallbackInterfaceZkTlsChannelUniffiByValue = CValue<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkTlsChannel>
internal fun UniffiVTableCallbackInterfaceZkTlsChannelUniffiByValue(
    `send`: UniffiCallbackInterfaceZkTlsChannelMethod0?,
    `receive`: UniffiCallbackInterfaceZkTlsChannelMethod1?,
    `close`: UniffiCallbackInterfaceZkTlsChannelMethod2?,
    `uniffiFree`: UniffiCallbackInterfaceFree?,
): UniffiVTableCallbackInterfaceZkTlsChannelUniffiByValue {
    return cValue<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkTlsChannel> {
        this.`send` = `send`
        this.`receive` = `receive`
        this.`close` = `close`
        this.`uniffiFree` = `uniffiFree`
    }
}


internal val UniffiVTableCallbackInterfaceZkTlsChannelUniffiByValue.`send`: UniffiCallbackInterfaceZkTlsChannelMethod0?
    get() = useContents { `send` }

internal val UniffiVTableCallbackInterfaceZkTlsChannelUniffiByValue.`receive`: UniffiCallbackInterfaceZkTlsChannelMethod1?
    get() = useContents { `receive` }

internal val UniffiVTableCallbackInterfaceZkTlsChannelUniffiByValue.`close`: UniffiCallbackInterfaceZkTlsChannelMethod2?
    get() = useContents { `close` }

internal val UniffiVTableCallbackInterfaceZkTlsChannelUniffiByValue.`uniffiFree`: UniffiCallbackInterfaceFree?
    get() = useContents { `uniffiFree` }

internal typealias UniffiVTableCallbackInterfaceZkTlsReceiptIssuer = CPointer<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkTlsReceiptIssuer>

internal var UniffiVTableCallbackInterfaceZkTlsReceiptIssuer.`issue`: UniffiCallbackInterfaceZkTlsReceiptIssuerMethod0?
    get() = pointed.`issue`
    set(value) {
        pointed.`issue` = value
    }

internal var UniffiVTableCallbackInterfaceZkTlsReceiptIssuer.`uniffiFree`: UniffiCallbackInterfaceFree?
    get() = pointed.`uniffiFree`
    set(value) {
        pointed.`uniffiFree` = value
    }


internal fun UniffiVTableCallbackInterfaceZkTlsReceiptIssuer.uniffiSetValue(other: UniffiVTableCallbackInterfaceZkTlsReceiptIssuer) {
    `issue` = other.`issue`
    `uniffiFree` = other.`uniffiFree`
}
internal fun UniffiVTableCallbackInterfaceZkTlsReceiptIssuer.uniffiSetValue(other: UniffiVTableCallbackInterfaceZkTlsReceiptIssuerUniffiByValue) {
    `issue` = other.`issue`
    `uniffiFree` = other.`uniffiFree`
}

internal typealias UniffiVTableCallbackInterfaceZkTlsReceiptIssuerUniffiByValue = CValue<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkTlsReceiptIssuer>
internal fun UniffiVTableCallbackInterfaceZkTlsReceiptIssuerUniffiByValue(
    `issue`: UniffiCallbackInterfaceZkTlsReceiptIssuerMethod0?,
    `uniffiFree`: UniffiCallbackInterfaceFree?,
): UniffiVTableCallbackInterfaceZkTlsReceiptIssuerUniffiByValue {
    return cValue<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkTlsReceiptIssuer> {
        this.`issue` = `issue`
        this.`uniffiFree` = `uniffiFree`
    }
}


internal val UniffiVTableCallbackInterfaceZkTlsReceiptIssuerUniffiByValue.`issue`: UniffiCallbackInterfaceZkTlsReceiptIssuerMethod0?
    get() = useContents { `issue` }

internal val UniffiVTableCallbackInterfaceZkTlsReceiptIssuerUniffiByValue.`uniffiFree`: UniffiCallbackInterfaceFree?
    get() = useContents { `uniffiFree` }

internal typealias UniffiVTableCallbackInterfaceZkTlsRevealChooser = CPointer<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkTlsRevealChooser>

internal var UniffiVTableCallbackInterfaceZkTlsRevealChooser.`choose`: UniffiCallbackInterfaceZkTlsRevealChooserMethod0?
    get() = pointed.`choose`
    set(value) {
        pointed.`choose` = value
    }

internal var UniffiVTableCallbackInterfaceZkTlsRevealChooser.`uniffiFree`: UniffiCallbackInterfaceFree?
    get() = pointed.`uniffiFree`
    set(value) {
        pointed.`uniffiFree` = value
    }


internal fun UniffiVTableCallbackInterfaceZkTlsRevealChooser.uniffiSetValue(other: UniffiVTableCallbackInterfaceZkTlsRevealChooser) {
    `choose` = other.`choose`
    `uniffiFree` = other.`uniffiFree`
}
internal fun UniffiVTableCallbackInterfaceZkTlsRevealChooser.uniffiSetValue(other: UniffiVTableCallbackInterfaceZkTlsRevealChooserUniffiByValue) {
    `choose` = other.`choose`
    `uniffiFree` = other.`uniffiFree`
}

internal typealias UniffiVTableCallbackInterfaceZkTlsRevealChooserUniffiByValue = CValue<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkTlsRevealChooser>
internal fun UniffiVTableCallbackInterfaceZkTlsRevealChooserUniffiByValue(
    `choose`: UniffiCallbackInterfaceZkTlsRevealChooserMethod0?,
    `uniffiFree`: UniffiCallbackInterfaceFree?,
): UniffiVTableCallbackInterfaceZkTlsRevealChooserUniffiByValue {
    return cValue<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkTlsRevealChooser> {
        this.`choose` = `choose`
        this.`uniffiFree` = `uniffiFree`
    }
}


internal val UniffiVTableCallbackInterfaceZkTlsRevealChooserUniffiByValue.`choose`: UniffiCallbackInterfaceZkTlsRevealChooserMethod0?
    get() = useContents { `choose` }

internal val UniffiVTableCallbackInterfaceZkTlsRevealChooserUniffiByValue.`uniffiFree`: UniffiCallbackInterfaceFree?
    get() = useContents { `uniffiFree` }









































































































































































































































































































internal object UniffiLib {
    init {
            uniffiCallbackInterfaceZkProgress.register(this)
            uniffiCallbackInterfaceZkTlsChannel.register(this)
            uniffiCallbackInterfaceZkTlsReceiptIssuer.register(this)
            uniffiCallbackInterfaceZkTlsRevealChooser.register(this)
    }
    // The Cleaner for the whole library
    internal val CLEANER: UniffiCleaner by lazy {
        UniffiCleaner.create()
    }

    fun uniffi_diw_zk_fn_clone_blecentral(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Pointer? = diw_zk.cinterop.uniffi_diw_zk_fn_clone_blecentral(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_free_blecentral(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_free_blecentral(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_blecentral_connect(
        `ptr`: Pointer?,
        `timeoutMs`: Int,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_method_blecentral_connect(
        `ptr`,
        `timeoutMs`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_blecentral_disconnect(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_method_blecentral_disconnect(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_blecentral_discover(
        `ptr`: Pointer?,
        `timeoutMs`: Int,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_method_blecentral_discover(
        `ptr`,
        `timeoutMs`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_blecentral_is_connected(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_method_blecentral_is_connected(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_blecentral_mtu(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Short = diw_zk.cinterop.uniffi_diw_zk_fn_method_blecentral_mtu(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_blecentral_next_event(
        `ptr`: Pointer?,
        `timeoutMs`: Int,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_method_blecentral_next_event(
        `ptr`,
        `timeoutMs`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_blecentral_read(
        `ptr`: Pointer?,
        `service`: RustBufferByValue,
        `characteristic`: RustBufferByValue,
        `timeoutMs`: Int,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_method_blecentral_read(
        `ptr`,
        `service`,
        `characteristic`,
        `timeoutMs`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_blecentral_scan(
        `ptr`: Pointer?,
        `service`: RustBufferByValue,
        `timeoutMs`: Int,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_method_blecentral_scan(
        `ptr`,
        `service`,
        `timeoutMs`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_blecentral_state(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_method_blecentral_state(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_blecentral_stop_scan(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_method_blecentral_stop_scan(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_blecentral_subscribe(
        `ptr`: Pointer?,
        `service`: RustBufferByValue,
        `characteristic`: RustBufferByValue,
        `timeoutMs`: Int,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_method_blecentral_subscribe(
        `ptr`,
        `service`,
        `characteristic`,
        `timeoutMs`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_blecentral_write(
        `ptr`: Pointer?,
        `service`: RustBufferByValue,
        `characteristic`: RustBufferByValue,
        `value`: RustBufferByValue,
        `withResponse`: Byte,
        `timeoutMs`: Int,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_method_blecentral_write(
        `ptr`,
        `service`,
        `characteristic`,
        `value`,
        `withResponse`,
        `timeoutMs`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_clone_camerastream(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Pointer? = diw_zk.cinterop.uniffi_diw_zk_fn_clone_camerastream(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_free_camerastream(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_free_camerastream(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_camerastream_frame(
        `ptr`: Pointer?,
        `timeoutMs`: Int,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_method_camerastream_frame(
        `ptr`,
        `timeoutMs`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_camerastream_stop(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_method_camerastream_stop(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_clone_zkcanceltoken(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Pointer? = diw_zk.cinterop.uniffi_diw_zk_fn_clone_zkcanceltoken(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_free_zkcanceltoken(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_free_zkcanceltoken(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_constructor_zkcanceltoken_new(
        uniffiCallStatus: UniffiRustCallStatus,
    ): Pointer? = diw_zk.cinterop.uniffi_diw_zk_fn_constructor_zkcanceltoken_new(
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_zkcanceltoken_cancel(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_method_zkcanceltoken_cancel(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_clone_zkpassportproofsession(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Pointer? = diw_zk.cinterop.uniffi_diw_zk_fn_clone_zkpassportproofsession(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_free_zkpassportproofsession(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_free_zkpassportproofsession(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_constructor_zkpassportproofsession_new(
        `configJson`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Pointer? = diw_zk.cinterop.uniffi_diw_zk_fn_constructor_zkpassportproofsession_new(
        `configJson`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_zkpassportproofsession_next(
        `ptr`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_method_zkpassportproofsession_next(
        `ptr`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_method_zkpassportproofsession_provide(
        `ptr`: Pointer?,
        `id`: RustBufferByValue,
        `data`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_method_zkpassportproofsession_provide(
        `ptr`,
        `id`,
        `data`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_init_callback_vtable_zkprogress(
        `vtable`: UniffiVTableCallbackInterfaceZkProgress,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_init_callback_vtable_zkprogress(
        `vtable`,
    )
    fun uniffi_diw_zk_fn_init_callback_vtable_zktlschannel(
        `vtable`: UniffiVTableCallbackInterfaceZkTlsChannel,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_init_callback_vtable_zktlschannel(
        `vtable`,
    )
    fun uniffi_diw_zk_fn_init_callback_vtable_zktlsreceiptissuer(
        `vtable`: UniffiVTableCallbackInterfaceZkTlsReceiptIssuer,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_init_callback_vtable_zktlsreceiptissuer(
        `vtable`,
    )
    fun uniffi_diw_zk_fn_init_callback_vtable_zktlsrevealchooser(
        `vtable`: UniffiVTableCallbackInterfaceZkTlsRevealChooser,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_init_callback_vtable_zktlsrevealchooser(
        `vtable`,
    )
    fun uniffi_diw_zk_fn_func_bbs_blind_proof_gen(
        `publicKeyBytes`: RustBufferByValue,
        `signature`: RustBufferByValue,
        `header`: RustBufferByValue,
        `presentationHeader`: RustBufferByValue,
        `messages`: RustBufferByValue,
        `committedMessages`: RustBufferByValue,
        `disclosedIndexes`: RustBufferByValue,
        `secretProverBlind`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_blind_proof_gen(
        `publicKeyBytes`,
        `signature`,
        `header`,
        `presentationHeader`,
        `messages`,
        `committedMessages`,
        `disclosedIndexes`,
        `secretProverBlind`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_blind_proof_verify(
        `publicKeyBytes`: RustBufferByValue,
        `proofBytes`: RustBufferByValue,
        `header`: RustBufferByValue,
        `presentationHeader`: RustBufferByValue,
        `lengthMessages`: Long,
        `disclosedMessages`: RustBufferByValue,
        `disclosedIndexes`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_blind_proof_verify(
        `publicKeyBytes`,
        `proofBytes`,
        `header`,
        `presentationHeader`,
        `lengthMessages`,
        `disclosedMessages`,
        `disclosedIndexes`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_blind_sign(
        `secretKeyBytes`: RustBufferByValue,
        `publicKeyBytes`: RustBufferByValue,
        `commitmentWithProof`: RustBufferByValue,
        `header`: RustBufferByValue,
        `messages`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_blind_sign(
        `secretKeyBytes`,
        `publicKeyBytes`,
        `commitmentWithProof`,
        `header`,
        `messages`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_blind_verify(
        `publicKeyBytes`: RustBufferByValue,
        `signature`: RustBufferByValue,
        `header`: RustBufferByValue,
        `messages`: RustBufferByValue,
        `committedMessages`: RustBufferByValue,
        `secretProverBlind`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_blind_verify(
        `publicKeyBytes`,
        `signature`,
        `header`,
        `messages`,
        `committedMessages`,
        `secretProverBlind`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_commit(
        `committedMessages`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_commit(
        `committedMessages`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_generate_key_pair(
        `keyMaterial`: RustBufferByValue,
        `keyInfo`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_generate_key_pair(
        `keyMaterial`,
        `keyInfo`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_nym_commit(
        `committedMessages`: RustBufferByValue,
        `proverNym`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_nym_commit(
        `committedMessages`,
        `proverNym`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_nym_finalize(
        `publicKeyBytes`: RustBufferByValue,
        `signature`: RustBufferByValue,
        `header`: RustBufferByValue,
        `messages`: RustBufferByValue,
        `committedMessages`: RustBufferByValue,
        `proverNym`: RustBufferByValue,
        `signerNymEntropy`: RustBufferByValue,
        `secretProverBlind`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_nym_finalize(
        `publicKeyBytes`,
        `signature`,
        `header`,
        `messages`,
        `committedMessages`,
        `proverNym`,
        `signerNymEntropy`,
        `secretProverBlind`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_nym_proof_gen(
        `publicKeyBytes`: RustBufferByValue,
        `signature`: RustBufferByValue,
        `header`: RustBufferByValue,
        `presentationHeader`: RustBufferByValue,
        `nymSecretBytes`: RustBufferByValue,
        `contextId`: RustBufferByValue,
        `messages`: RustBufferByValue,
        `committedMessages`: RustBufferByValue,
        `disclosedIndexes`: RustBufferByValue,
        `secretProverBlind`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_nym_proof_gen(
        `publicKeyBytes`,
        `signature`,
        `header`,
        `presentationHeader`,
        `nymSecretBytes`,
        `contextId`,
        `messages`,
        `committedMessages`,
        `disclosedIndexes`,
        `secretProverBlind`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_nym_proof_verify(
        `publicKeyBytes`: RustBufferByValue,
        `proofBytes`: RustBufferByValue,
        `header`: RustBufferByValue,
        `presentationHeader`: RustBufferByValue,
        `pseudonym`: RustBufferByValue,
        `contextId`: RustBufferByValue,
        `lengthMessages`: Long,
        `disclosedMessages`: RustBufferByValue,
        `disclosedIndexes`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_nym_proof_verify(
        `publicKeyBytes`,
        `proofBytes`,
        `header`,
        `presentationHeader`,
        `pseudonym`,
        `contextId`,
        `lengthMessages`,
        `disclosedMessages`,
        `disclosedIndexes`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_nym_sign(
        `secretKeyBytes`: RustBufferByValue,
        `publicKeyBytes`: RustBufferByValue,
        `commitmentWithProof`: RustBufferByValue,
        `header`: RustBufferByValue,
        `signerNymEntropy`: RustBufferByValue,
        `messages`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_nym_sign(
        `secretKeyBytes`,
        `publicKeyBytes`,
        `commitmentWithProof`,
        `header`,
        `signerNymEntropy`,
        `messages`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_proof_gen(
        `publicKeyBytes`: RustBufferByValue,
        `signature`: RustBufferByValue,
        `header`: RustBufferByValue,
        `presentationHeader`: RustBufferByValue,
        `messages`: RustBufferByValue,
        `disclosedIndexes`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_proof_gen(
        `publicKeyBytes`,
        `signature`,
        `header`,
        `presentationHeader`,
        `messages`,
        `disclosedIndexes`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_proof_verify(
        `publicKeyBytes`: RustBufferByValue,
        `proofBytes`: RustBufferByValue,
        `header`: RustBufferByValue,
        `presentationHeader`: RustBufferByValue,
        `disclosedMessages`: RustBufferByValue,
        `disclosedIndexes`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_proof_verify(
        `publicKeyBytes`,
        `proofBytes`,
        `header`,
        `presentationHeader`,
        `disclosedMessages`,
        `disclosedIndexes`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_public_key(
        `secretKeyBytes`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_public_key(
        `secretKeyBytes`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_random_scalar(
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_random_scalar(
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_sign(
        `secretKeyBytes`: RustBufferByValue,
        `publicKeyBytes`: RustBufferByValue,
        `header`: RustBufferByValue,
        `messages`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_sign(
        `secretKeyBytes`,
        `publicKeyBytes`,
        `header`,
        `messages`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_bbs_verify(
        `publicKeyBytes`: RustBufferByValue,
        `signature`: RustBufferByValue,
        `header`: RustBufferByValue,
        `messages`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_func_bbs_verify(
        `publicKeyBytes`,
        `signature`,
        `header`,
        `messages`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_ble_central_open(
        uniffiCallStatus: UniffiRustCallStatus,
    ): Pointer? = diw_zk.cinterop.uniffi_diw_zk_fn_func_ble_central_open(
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_brotli_decode(
        `data`: RustBufferByValue,
        `limit`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_brotli_decode(
        `data`,
        `limit`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_c2pa_fetch(
        `url`: RustBufferByValue,
        `options`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_c2pa_fetch(
        `url`,
        `options`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_camera_list(
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_camera_list(
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_camera_open(
        `index`: Int,
        `width`: Int,
        `height`: Int,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Pointer? = diw_zk.cinterop.uniffi_diw_zk_fn_func_camera_open(
        `index`,
        `width`,
        `height`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_create_age_prepare_input(
        `documentsPath`: RustBufferByValue,
        `sdJwt`: RustBufferByValue,
        `issuerKeyX`: RustBufferByValue,
        `issuerKeyY`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_create_age_prepare_input(
        `documentsPath`,
        `sdJwt`,
        `issuerKeyX`,
        `issuerKeyY`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_create_age_show_input(
        `documentsPath`: RustBufferByValue,
        `nonce`: RustBufferByValue,
        `deviceSignature`: RustBufferByValue,
        `claimName`: RustBufferByValue,
        `claimFormat`: Byte,
        `cutoff`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.uniffi_diw_zk_fn_func_create_age_show_input(
        `documentsPath`,
        `nonce`,
        `deviceSignature`,
        `claimName`,
        `claimFormat`,
        `cutoff`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_aes_gcm(
        `encrypt`: Byte,
        `key`: RustBufferByValue,
        `nonce`: RustBufferByValue,
        `aad`: RustBufferByValue,
        `data`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_aes_gcm(
        `encrypt`,
        `key`,
        `nonce`,
        `aad`,
        `data`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_block_cipher(
        `cipher`: RustBufferByValue,
        `mode`: RustBufferByValue,
        `encrypt`: Byte,
        `key`: RustBufferByValue,
        `iv`: RustBufferByValue,
        `data`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_block_cipher(
        `cipher`,
        `mode`,
        `encrypt`,
        `key`,
        `iv`,
        `data`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_digest(
        `algorithm`: RustBufferByValue,
        `data`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_digest(
        `algorithm`,
        `data`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_ec_multiply(
        `curve`: RustBufferByValue,
        `scalar`: RustBufferByValue,
        `point`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_ec_multiply(
        `curve`,
        `scalar`,
        `point`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_ec_public_key(
        `curve`: RustBufferByValue,
        `scalar`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_ec_public_key(
        `curve`,
        `scalar`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_ec_uncompress(
        `curve`: RustBufferByValue,
        `point`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_ec_uncompress(
        `curve`,
        `point`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_ecdsa_sign(
        `curve`: RustBufferByValue,
        `scalar`: RustBufferByValue,
        `hash`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_ecdsa_sign(
        `curve`,
        `scalar`,
        `hash`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_ecdsa_verify(
        `curve`: RustBufferByValue,
        `point`: RustBufferByValue,
        `hash`: RustBufferByValue,
        `signature`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_ecdsa_verify(
        `curve`,
        `point`,
        `hash`,
        `signature`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_ed25519_verify(
        `publicKey`: RustBufferByValue,
        `message`: RustBufferByValue,
        `signature`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_ed25519_verify(
        `publicKey`,
        `message`,
        `signature`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_ml_dsa_sign(
        `level`: Int,
        `seed`: RustBufferByValue,
        `message`: RustBufferByValue,
        `sign`: Byte,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_ml_dsa_sign(
        `level`,
        `seed`,
        `message`,
        `sign`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_ml_dsa_verify(
        `level`: Int,
        `publicKey`: RustBufferByValue,
        `message`: RustBufferByValue,
        `signature`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_ml_dsa_verify(
        `level`,
        `publicKey`,
        `message`,
        `signature`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_rsa_pkcs1_verify(
        `modulus`: RustBufferByValue,
        `exponent`: RustBufferByValue,
        `digest`: RustBufferByValue,
        `hash`: RustBufferByValue,
        `signature`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_rsa_pkcs1_verify(
        `modulus`,
        `exponent`,
        `digest`,
        `hash`,
        `signature`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_rsa_pss_verify(
        `modulus`: RustBufferByValue,
        `exponent`: RustBufferByValue,
        `digest`: RustBufferByValue,
        `mgfDigest`: RustBufferByValue,
        `saltLength`: Int,
        `hash`: RustBufferByValue,
        `signature`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_rsa_pss_verify(
        `modulus`,
        `exponent`,
        `digest`,
        `mgfDigest`,
        `saltLength`,
        `hash`,
        `signature`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_secp256k1_recover(
        `hash`: RustBufferByValue,
        `signature`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_secp256k1_recover(
        `hash`,
        `signature`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_sm2_sign(
        `scalar`: RustBufferByValue,
        `id`: RustBufferByValue,
        `message`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_sm2_sign(
        `scalar`,
        `id`,
        `message`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_crypto_sm2_verify(
        `point`: RustBufferByValue,
        `id`: RustBufferByValue,
        `message`: RustBufferByValue,
        `signature`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_func_crypto_sm2_verify(
        `point`,
        `id`,
        `message`,
        `signature`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_file_gunzip(
        `source`: RustBufferByValue,
        `target`: RustBufferByValue,
        `limit`: Long,
        `cancel`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_file_gunzip(
        `source`,
        `target`,
        `limit`,
        `cancel`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_file_sha256(
        `path`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_file_sha256(
        `path`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_generate_shared_blinds(
        `documentsPath`: RustBufferByValue,
        `cancel`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_generate_shared_blinds(
        `documentsPath`,
        `cancel`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_jpeg2000_decode(
        `data`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_jpeg2000_decode(
        `data`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_native_info(
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_native_info(
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_oprf_blind(
        `query`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_oprf_blind(
        `query`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_oprf_evaluate(
        `secret`: RustBufferByValue,
        `requestJson`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_oprf_evaluate(
        `secret`,
        `requestJson`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_oprf_finalize(
        `requestJson`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_oprf_finalize(
        `requestJson`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_oprf_public_key(
        `secret`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_oprf_public_key(
        `secret`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_oprf_public_key_hash(
        `pkJson`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_oprf_public_key_hash(
        `pkJson`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_pgp_certificates(
        `data`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_pgp_certificates(
        `data`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_pgp_certifications(
        `certificate`: RustBufferByValue,
        `issuer`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_pgp_certifications(
        `certificate`,
        `issuer`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_pgp_decrypt(
        `message`: RustBufferByValue,
        `algorithm`: Byte,
        `key`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_pgp_decrypt(
        `message`,
        `algorithm`,
        `key`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_pgp_encrypt(
        `data`: RustBufferByValue,
        `fileName`: RustBufferByValue,
        `recipients`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_pgp_encrypt(
        `data`,
        `fileName`,
        `recipients`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_pgp_first_packet(
        `data`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_pgp_first_packet(
        `data`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_pgp_literal(
        `message`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_pgp_literal(
        `message`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_pgp_merge(
        `old`: RustBufferByValue,
        `update`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_pgp_merge(
        `old`,
        `update`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_pgp_read(
        `data`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_pgp_read(
        `data`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_pgp_verify(
        `certificate`: RustBufferByValue,
        `fingerprint`: RustBufferByValue,
        `signature`: RustBufferByValue,
        `content`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_pgp_verify(
        `certificate`,
        `fingerprint`,
        `signature`,
        `content`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_pgp_verify_key_body(
        `keyBody`: RustBufferByValue,
        `data`: RustBufferByValue,
        `signature`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_pgp_verify_key_body(
        `keyBody`,
        `data`,
        `signature`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_prove_jwt(
        `documentsPath`: RustBufferByValue,
        `cancel`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_prove_jwt(
        `documentsPath`,
        `cancel`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_prove_show(
        `documentsPath`: RustBufferByValue,
        `cancel`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_prove_show(
        `documentsPath`,
        `cancel`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_read_public_signals(
        `documentsPath`: RustBufferByValue,
        `cancel`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_read_public_signals(
        `documentsPath`,
        `cancel`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_reblind_jwt(
        `documentsPath`: RustBufferByValue,
        `cancel`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_reblind_jwt(
        `documentsPath`,
        `cancel`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_reblind_show(
        `documentsPath`: RustBufferByValue,
        `cancel`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_reblind_show(
        `documentsPath`,
        `cancel`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_self_test(
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_func_self_test(
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_tls_fetch(
        `host`: RustBufferByValue,
        `port`: Short,
        `request`: RustBufferByValue,
        `maxRecv`: Long,
        `extraRoots`: RustBufferByValue,
        `timeoutMillis`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_tls_fetch(
        `host`,
        `port`,
        `request`,
        `maxRecv`,
        `extraRoots`,
        `timeoutMillis`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_ultrahonk_verify(
        `legacy`: Byte,
        `vk`: RustBufferByValue,
        `proof`: RustBufferByValue,
        `publicInputs`: RustBufferByValue,
        `crsDir`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_func_ultrahonk_verify(
        `legacy`,
        `vk`,
        `proof`,
        `publicInputs`,
        `crsDir`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_verify_age_presentation(
        `documentsPath`: RustBufferByValue,
        `nonce`: RustBufferByValue,
        `claimName`: RustBufferByValue,
        `claimFormat`: Byte,
        `cutoff`: Long,
        `expectedIssuerKeyX`: RustBufferByValue,
        `expectedIssuerKeyY`: RustBufferByValue,
        `cancel`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.uniffi_diw_zk_fn_func_verify_age_presentation(
        `documentsPath`,
        `nonce`,
        `claimName`,
        `claimFormat`,
        `cutoff`,
        `expectedIssuerKeyX`,
        `expectedIssuerKeyY`,
        `cancel`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_xml_parse(
        `text`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_xml_parse(
        `text`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpassport_certificates(
        `packageJson`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpassport_certificates(
        `packageJson`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpassport_circuit_root(
        `manifestJson`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpassport_circuit_root(
        `manifestJson`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpassport_facematch_circuits(
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpassport_facematch_circuits(
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpassport_facematch_inputs(
        `requestJson`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpassport_facematch_inputs(
        `requestJson`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpassport_facematch_nonce(
        `requestJson`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpassport_facematch_nonce(
        `requestJson`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpassport_facematch_statement(
        `requestJson`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpassport_facematch_statement(
        `requestJson`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpassport_inspect(
        `proofsJson`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpassport_inspect(
        `proofsJson`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpassport_integrity_key_hash(
        `key`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpassport_integrity_key_hash(
        `key`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpassport_legacy_backend(
        `library`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpassport_legacy_backend(
        `library`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpassport_plan(
        `requestJson`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpassport_plan(
        `requestJson`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpassport_prove(
        `commandJson`: RustBufferByValue,
        `vkeyHash`: RustBufferByValue,
        `crsDir`: RustBufferByValue,
        `cancel`: Pointer?,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpassport_prove(
        `commandJson`,
        `vkeyHash`,
        `crsDir`,
        `cancel`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpassport_verify(
        `requestJson`: RustBufferByValue,
        `crsDir`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpassport_verify(
        `requestJson`,
        `crsDir`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpassport_verify_legacy(
        `requestJson`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpassport_verify_legacy(
        `requestJson`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpdf_check(
        `input`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpdf_check(
        `input`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpdf_policy(
        `spec`: RustBufferByValue,
        `bundle`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpdf_policy(
        `spec`,
        `bundle`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpdf_prove(
        `input`: RustBufferByValue,
        `cancel`: Pointer?,
        `progress`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpdf_prove(
        `input`,
        `cancel`,
        `progress`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zkpdf_verify(
        `spec`: RustBufferByValue,
        `bundle`: RustBufferByValue,
        `assetsDir`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zkpdf_verify(
        `spec`,
        `bundle`,
        `assetsDir`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zktls_prove(
        `channel`: Long,
        `request`: RustBufferByValue,
        `choose`: Long,
        `cancel`: Pointer?,
        `requestHash`: RustBufferByValue,
        `verifierStaticPublic`: RustBufferByValue,
        `extraRootsDer`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zktls_prove(
        `channel`,
        `request`,
        `choose`,
        `cancel`,
        `requestHash`,
        `verifierStaticPublic`,
        `extraRootsDer`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zktls_verify(
        `channel`: Long,
        `expectedHost`: RustBufferByValue,
        `port`: Short,
        `maxSent`: Int,
        `maxRecv`: Int,
        `mode`: RustBufferByValue,
        `cancel`: Pointer?,
        `requestHash`: RustBufferByValue,
        `verifierStaticPrivate`: RustBufferByValue,
        `extraRootsDer`: RustBufferByValue,
        `issuer`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zktls_verify(
        `channel`,
        `expectedHost`,
        `port`,
        `maxSent`,
        `maxRecv`,
        `mode`,
        `cancel`,
        `requestHash`,
        `verifierStaticPrivate`,
        `extraRootsDer`,
        `issuer`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zlib_compress(
        `data`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zlib_compress(
        `data`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_fn_func_zlib_decompress(
        `data`: RustBufferByValue,
        `limit`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.uniffi_diw_zk_fn_func_zlib_decompress(
        `data`,
        `limit`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rustbuffer_alloc(
        `size`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.ffi_diw_zk_rustbuffer_alloc(
        `size`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rustbuffer_from_bytes(
        `bytes`: ForeignBytesByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.ffi_diw_zk_rustbuffer_from_bytes(
        `bytes`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rustbuffer_free(
        `buf`: RustBufferByValue,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rustbuffer_free(
        `buf`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rustbuffer_reserve(
        `buf`: RustBufferByValue,
        `additional`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.ffi_diw_zk_rustbuffer_reserve(
        `buf`,
        `additional`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rust_future_poll_u8(
        `handle`: Long,
        `callback`: UniffiRustFutureContinuationCallback,
        `callbackData`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_poll_u8(
        `handle`,
        `callback`,
        `callbackData`,
    )
    fun ffi_diw_zk_rust_future_cancel_u8(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_cancel_u8(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_free_u8(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_free_u8(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_complete_u8(
        `handle`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.ffi_diw_zk_rust_future_complete_u8(
        `handle`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rust_future_poll_i8(
        `handle`: Long,
        `callback`: UniffiRustFutureContinuationCallback,
        `callbackData`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_poll_i8(
        `handle`,
        `callback`,
        `callbackData`,
    )
    fun ffi_diw_zk_rust_future_cancel_i8(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_cancel_i8(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_free_i8(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_free_i8(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_complete_i8(
        `handle`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Byte = diw_zk.cinterop.ffi_diw_zk_rust_future_complete_i8(
        `handle`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rust_future_poll_u16(
        `handle`: Long,
        `callback`: UniffiRustFutureContinuationCallback,
        `callbackData`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_poll_u16(
        `handle`,
        `callback`,
        `callbackData`,
    )
    fun ffi_diw_zk_rust_future_cancel_u16(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_cancel_u16(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_free_u16(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_free_u16(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_complete_u16(
        `handle`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Short = diw_zk.cinterop.ffi_diw_zk_rust_future_complete_u16(
        `handle`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rust_future_poll_i16(
        `handle`: Long,
        `callback`: UniffiRustFutureContinuationCallback,
        `callbackData`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_poll_i16(
        `handle`,
        `callback`,
        `callbackData`,
    )
    fun ffi_diw_zk_rust_future_cancel_i16(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_cancel_i16(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_free_i16(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_free_i16(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_complete_i16(
        `handle`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Short = diw_zk.cinterop.ffi_diw_zk_rust_future_complete_i16(
        `handle`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rust_future_poll_u32(
        `handle`: Long,
        `callback`: UniffiRustFutureContinuationCallback,
        `callbackData`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_poll_u32(
        `handle`,
        `callback`,
        `callbackData`,
    )
    fun ffi_diw_zk_rust_future_cancel_u32(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_cancel_u32(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_free_u32(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_free_u32(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_complete_u32(
        `handle`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Int = diw_zk.cinterop.ffi_diw_zk_rust_future_complete_u32(
        `handle`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rust_future_poll_i32(
        `handle`: Long,
        `callback`: UniffiRustFutureContinuationCallback,
        `callbackData`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_poll_i32(
        `handle`,
        `callback`,
        `callbackData`,
    )
    fun ffi_diw_zk_rust_future_cancel_i32(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_cancel_i32(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_free_i32(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_free_i32(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_complete_i32(
        `handle`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Int = diw_zk.cinterop.ffi_diw_zk_rust_future_complete_i32(
        `handle`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rust_future_poll_u64(
        `handle`: Long,
        `callback`: UniffiRustFutureContinuationCallback,
        `callbackData`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_poll_u64(
        `handle`,
        `callback`,
        `callbackData`,
    )
    fun ffi_diw_zk_rust_future_cancel_u64(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_cancel_u64(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_free_u64(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_free_u64(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_complete_u64(
        `handle`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Long = diw_zk.cinterop.ffi_diw_zk_rust_future_complete_u64(
        `handle`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rust_future_poll_i64(
        `handle`: Long,
        `callback`: UniffiRustFutureContinuationCallback,
        `callbackData`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_poll_i64(
        `handle`,
        `callback`,
        `callbackData`,
    )
    fun ffi_diw_zk_rust_future_cancel_i64(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_cancel_i64(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_free_i64(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_free_i64(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_complete_i64(
        `handle`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Long = diw_zk.cinterop.ffi_diw_zk_rust_future_complete_i64(
        `handle`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rust_future_poll_f32(
        `handle`: Long,
        `callback`: UniffiRustFutureContinuationCallback,
        `callbackData`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_poll_f32(
        `handle`,
        `callback`,
        `callbackData`,
    )
    fun ffi_diw_zk_rust_future_cancel_f32(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_cancel_f32(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_free_f32(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_free_f32(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_complete_f32(
        `handle`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Float = diw_zk.cinterop.ffi_diw_zk_rust_future_complete_f32(
        `handle`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rust_future_poll_f64(
        `handle`: Long,
        `callback`: UniffiRustFutureContinuationCallback,
        `callbackData`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_poll_f64(
        `handle`,
        `callback`,
        `callbackData`,
    )
    fun ffi_diw_zk_rust_future_cancel_f64(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_cancel_f64(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_free_f64(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_free_f64(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_complete_f64(
        `handle`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Double = diw_zk.cinterop.ffi_diw_zk_rust_future_complete_f64(
        `handle`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rust_future_poll_pointer(
        `handle`: Long,
        `callback`: UniffiRustFutureContinuationCallback,
        `callbackData`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_poll_pointer(
        `handle`,
        `callback`,
        `callbackData`,
    )
    fun ffi_diw_zk_rust_future_cancel_pointer(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_cancel_pointer(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_free_pointer(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_free_pointer(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_complete_pointer(
        `handle`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Pointer? = diw_zk.cinterop.ffi_diw_zk_rust_future_complete_pointer(
        `handle`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rust_future_poll_rust_buffer(
        `handle`: Long,
        `callback`: UniffiRustFutureContinuationCallback,
        `callbackData`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_poll_rust_buffer(
        `handle`,
        `callback`,
        `callbackData`,
    )
    fun ffi_diw_zk_rust_future_cancel_rust_buffer(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_cancel_rust_buffer(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_free_rust_buffer(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_free_rust_buffer(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_complete_rust_buffer(
        `handle`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): RustBufferByValue = diw_zk.cinterop.ffi_diw_zk_rust_future_complete_rust_buffer(
        `handle`,
        uniffiCallStatus,
    )
    fun ffi_diw_zk_rust_future_poll_void(
        `handle`: Long,
        `callback`: UniffiRustFutureContinuationCallback,
        `callbackData`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_poll_void(
        `handle`,
        `callback`,
        `callbackData`,
    )
    fun ffi_diw_zk_rust_future_cancel_void(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_cancel_void(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_free_void(
        `handle`: Long,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_free_void(
        `handle`,
    )
    fun ffi_diw_zk_rust_future_complete_void(
        `handle`: Long,
        uniffiCallStatus: UniffiRustCallStatus,
    ): Unit = diw_zk.cinterop.ffi_diw_zk_rust_future_complete_void(
        `handle`,
        uniffiCallStatus,
    )
    fun uniffi_diw_zk_checksum_func_bbs_blind_proof_gen(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_blind_proof_gen(
    )
    fun uniffi_diw_zk_checksum_func_bbs_blind_proof_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_blind_proof_verify(
    )
    fun uniffi_diw_zk_checksum_func_bbs_blind_sign(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_blind_sign(
    )
    fun uniffi_diw_zk_checksum_func_bbs_blind_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_blind_verify(
    )
    fun uniffi_diw_zk_checksum_func_bbs_commit(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_commit(
    )
    fun uniffi_diw_zk_checksum_func_bbs_generate_key_pair(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_generate_key_pair(
    )
    fun uniffi_diw_zk_checksum_func_bbs_nym_commit(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_nym_commit(
    )
    fun uniffi_diw_zk_checksum_func_bbs_nym_finalize(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_nym_finalize(
    )
    fun uniffi_diw_zk_checksum_func_bbs_nym_proof_gen(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_nym_proof_gen(
    )
    fun uniffi_diw_zk_checksum_func_bbs_nym_proof_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_nym_proof_verify(
    )
    fun uniffi_diw_zk_checksum_func_bbs_nym_sign(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_nym_sign(
    )
    fun uniffi_diw_zk_checksum_func_bbs_proof_gen(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_proof_gen(
    )
    fun uniffi_diw_zk_checksum_func_bbs_proof_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_proof_verify(
    )
    fun uniffi_diw_zk_checksum_func_bbs_public_key(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_public_key(
    )
    fun uniffi_diw_zk_checksum_func_bbs_random_scalar(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_random_scalar(
    )
    fun uniffi_diw_zk_checksum_func_bbs_sign(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_sign(
    )
    fun uniffi_diw_zk_checksum_func_bbs_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_bbs_verify(
    )
    fun uniffi_diw_zk_checksum_func_ble_central_open(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_ble_central_open(
    )
    fun uniffi_diw_zk_checksum_func_brotli_decode(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_brotli_decode(
    )
    fun uniffi_diw_zk_checksum_func_c2pa_fetch(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_c2pa_fetch(
    )
    fun uniffi_diw_zk_checksum_func_camera_list(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_camera_list(
    )
    fun uniffi_diw_zk_checksum_func_camera_open(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_camera_open(
    )
    fun uniffi_diw_zk_checksum_func_create_age_prepare_input(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_create_age_prepare_input(
    )
    fun uniffi_diw_zk_checksum_func_create_age_show_input(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_create_age_show_input(
    )
    fun uniffi_diw_zk_checksum_func_crypto_aes_gcm(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_aes_gcm(
    )
    fun uniffi_diw_zk_checksum_func_crypto_block_cipher(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_block_cipher(
    )
    fun uniffi_diw_zk_checksum_func_crypto_digest(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_digest(
    )
    fun uniffi_diw_zk_checksum_func_crypto_ec_multiply(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_ec_multiply(
    )
    fun uniffi_diw_zk_checksum_func_crypto_ec_public_key(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_ec_public_key(
    )
    fun uniffi_diw_zk_checksum_func_crypto_ec_uncompress(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_ec_uncompress(
    )
    fun uniffi_diw_zk_checksum_func_crypto_ecdsa_sign(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_ecdsa_sign(
    )
    fun uniffi_diw_zk_checksum_func_crypto_ecdsa_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_ecdsa_verify(
    )
    fun uniffi_diw_zk_checksum_func_crypto_ed25519_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_ed25519_verify(
    )
    fun uniffi_diw_zk_checksum_func_crypto_ml_dsa_sign(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_ml_dsa_sign(
    )
    fun uniffi_diw_zk_checksum_func_crypto_ml_dsa_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_ml_dsa_verify(
    )
    fun uniffi_diw_zk_checksum_func_crypto_rsa_pkcs1_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_rsa_pkcs1_verify(
    )
    fun uniffi_diw_zk_checksum_func_crypto_rsa_pss_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_rsa_pss_verify(
    )
    fun uniffi_diw_zk_checksum_func_crypto_secp256k1_recover(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_secp256k1_recover(
    )
    fun uniffi_diw_zk_checksum_func_crypto_sm2_sign(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_sm2_sign(
    )
    fun uniffi_diw_zk_checksum_func_crypto_sm2_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_crypto_sm2_verify(
    )
    fun uniffi_diw_zk_checksum_func_file_gunzip(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_file_gunzip(
    )
    fun uniffi_diw_zk_checksum_func_file_sha256(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_file_sha256(
    )
    fun uniffi_diw_zk_checksum_func_generate_shared_blinds(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_generate_shared_blinds(
    )
    fun uniffi_diw_zk_checksum_func_jpeg2000_decode(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_jpeg2000_decode(
    )
    fun uniffi_diw_zk_checksum_func_native_info(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_native_info(
    )
    fun uniffi_diw_zk_checksum_func_oprf_blind(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_oprf_blind(
    )
    fun uniffi_diw_zk_checksum_func_oprf_evaluate(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_oprf_evaluate(
    )
    fun uniffi_diw_zk_checksum_func_oprf_finalize(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_oprf_finalize(
    )
    fun uniffi_diw_zk_checksum_func_oprf_public_key(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_oprf_public_key(
    )
    fun uniffi_diw_zk_checksum_func_oprf_public_key_hash(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_oprf_public_key_hash(
    )
    fun uniffi_diw_zk_checksum_func_pgp_certificates(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_pgp_certificates(
    )
    fun uniffi_diw_zk_checksum_func_pgp_certifications(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_pgp_certifications(
    )
    fun uniffi_diw_zk_checksum_func_pgp_decrypt(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_pgp_decrypt(
    )
    fun uniffi_diw_zk_checksum_func_pgp_encrypt(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_pgp_encrypt(
    )
    fun uniffi_diw_zk_checksum_func_pgp_first_packet(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_pgp_first_packet(
    )
    fun uniffi_diw_zk_checksum_func_pgp_literal(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_pgp_literal(
    )
    fun uniffi_diw_zk_checksum_func_pgp_merge(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_pgp_merge(
    )
    fun uniffi_diw_zk_checksum_func_pgp_read(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_pgp_read(
    )
    fun uniffi_diw_zk_checksum_func_pgp_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_pgp_verify(
    )
    fun uniffi_diw_zk_checksum_func_pgp_verify_key_body(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_pgp_verify_key_body(
    )
    fun uniffi_diw_zk_checksum_func_prove_jwt(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_prove_jwt(
    )
    fun uniffi_diw_zk_checksum_func_prove_show(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_prove_show(
    )
    fun uniffi_diw_zk_checksum_func_read_public_signals(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_read_public_signals(
    )
    fun uniffi_diw_zk_checksum_func_reblind_jwt(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_reblind_jwt(
    )
    fun uniffi_diw_zk_checksum_func_reblind_show(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_reblind_show(
    )
    fun uniffi_diw_zk_checksum_func_self_test(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_self_test(
    )
    fun uniffi_diw_zk_checksum_func_tls_fetch(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_tls_fetch(
    )
    fun uniffi_diw_zk_checksum_func_ultrahonk_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_ultrahonk_verify(
    )
    fun uniffi_diw_zk_checksum_func_verify_age_presentation(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_verify_age_presentation(
    )
    fun uniffi_diw_zk_checksum_func_xml_parse(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_xml_parse(
    )
    fun uniffi_diw_zk_checksum_func_zkpassport_certificates(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpassport_certificates(
    )
    fun uniffi_diw_zk_checksum_func_zkpassport_circuit_root(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpassport_circuit_root(
    )
    fun uniffi_diw_zk_checksum_func_zkpassport_facematch_circuits(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpassport_facematch_circuits(
    )
    fun uniffi_diw_zk_checksum_func_zkpassport_facematch_inputs(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpassport_facematch_inputs(
    )
    fun uniffi_diw_zk_checksum_func_zkpassport_facematch_nonce(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpassport_facematch_nonce(
    )
    fun uniffi_diw_zk_checksum_func_zkpassport_facematch_statement(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpassport_facematch_statement(
    )
    fun uniffi_diw_zk_checksum_func_zkpassport_inspect(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpassport_inspect(
    )
    fun uniffi_diw_zk_checksum_func_zkpassport_integrity_key_hash(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpassport_integrity_key_hash(
    )
    fun uniffi_diw_zk_checksum_func_zkpassport_legacy_backend(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpassport_legacy_backend(
    )
    fun uniffi_diw_zk_checksum_func_zkpassport_plan(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpassport_plan(
    )
    fun uniffi_diw_zk_checksum_func_zkpassport_prove(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpassport_prove(
    )
    fun uniffi_diw_zk_checksum_func_zkpassport_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpassport_verify(
    )
    fun uniffi_diw_zk_checksum_func_zkpassport_verify_legacy(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpassport_verify_legacy(
    )
    fun uniffi_diw_zk_checksum_func_zkpdf_check(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpdf_check(
    )
    fun uniffi_diw_zk_checksum_func_zkpdf_policy(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpdf_policy(
    )
    fun uniffi_diw_zk_checksum_func_zkpdf_prove(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpdf_prove(
    )
    fun uniffi_diw_zk_checksum_func_zkpdf_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zkpdf_verify(
    )
    fun uniffi_diw_zk_checksum_func_zktls_prove(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zktls_prove(
    )
    fun uniffi_diw_zk_checksum_func_zktls_verify(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zktls_verify(
    )
    fun uniffi_diw_zk_checksum_func_zlib_compress(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zlib_compress(
    )
    fun uniffi_diw_zk_checksum_func_zlib_decompress(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_func_zlib_decompress(
    )
    fun uniffi_diw_zk_checksum_method_blecentral_connect(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_blecentral_connect(
    )
    fun uniffi_diw_zk_checksum_method_blecentral_disconnect(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_blecentral_disconnect(
    )
    fun uniffi_diw_zk_checksum_method_blecentral_discover(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_blecentral_discover(
    )
    fun uniffi_diw_zk_checksum_method_blecentral_is_connected(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_blecentral_is_connected(
    )
    fun uniffi_diw_zk_checksum_method_blecentral_mtu(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_blecentral_mtu(
    )
    fun uniffi_diw_zk_checksum_method_blecentral_next_event(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_blecentral_next_event(
    )
    fun uniffi_diw_zk_checksum_method_blecentral_read(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_blecentral_read(
    )
    fun uniffi_diw_zk_checksum_method_blecentral_scan(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_blecentral_scan(
    )
    fun uniffi_diw_zk_checksum_method_blecentral_state(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_blecentral_state(
    )
    fun uniffi_diw_zk_checksum_method_blecentral_stop_scan(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_blecentral_stop_scan(
    )
    fun uniffi_diw_zk_checksum_method_blecentral_subscribe(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_blecentral_subscribe(
    )
    fun uniffi_diw_zk_checksum_method_blecentral_write(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_blecentral_write(
    )
    fun uniffi_diw_zk_checksum_method_camerastream_frame(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_camerastream_frame(
    )
    fun uniffi_diw_zk_checksum_method_camerastream_stop(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_camerastream_stop(
    )
    fun uniffi_diw_zk_checksum_method_zkcanceltoken_cancel(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_zkcanceltoken_cancel(
    )
    fun uniffi_diw_zk_checksum_method_zkpassportproofsession_next(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_zkpassportproofsession_next(
    )
    fun uniffi_diw_zk_checksum_method_zkpassportproofsession_provide(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_zkpassportproofsession_provide(
    )
    fun uniffi_diw_zk_checksum_constructor_zkcanceltoken_new(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_constructor_zkcanceltoken_new(
    )
    fun uniffi_diw_zk_checksum_constructor_zkpassportproofsession_new(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_constructor_zkpassportproofsession_new(
    )
    fun uniffi_diw_zk_checksum_method_zkprogress_on_progress(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_zkprogress_on_progress(
    )
    fun uniffi_diw_zk_checksum_method_zktlschannel_send(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_zktlschannel_send(
    )
    fun uniffi_diw_zk_checksum_method_zktlschannel_receive(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_zktlschannel_receive(
    )
    fun uniffi_diw_zk_checksum_method_zktlschannel_close(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_zktlschannel_close(
    )
    fun uniffi_diw_zk_checksum_method_zktlsreceiptissuer_issue(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_zktlsreceiptissuer_issue(
    )
    fun uniffi_diw_zk_checksum_method_zktlsrevealchooser_choose(
    ): Short = diw_zk.cinterop.uniffi_diw_zk_checksum_method_zktlsrevealchooser_choose(
    )
    fun ffi_diw_zk_uniffi_contract_version(
    ): Int = diw_zk.cinterop.ffi_diw_zk_uniffi_contract_version(
    )
    
}

public fun uniffiEnsureInitialized() {
    UniffiLib
}

// Public interface members begin here.

internal const val IDX_CALLBACK_FREE = 0
// Callback return codes
internal const val UNIFFI_CALLBACK_SUCCESS = 0
internal const val UNIFFI_CALLBACK_ERROR = 1
internal const val UNIFFI_CALLBACK_UNEXPECTED_ERROR = 2

public abstract class FfiConverterCallbackInterface<CallbackInterface: Any>: FfiConverter<CallbackInterface, Long> {
    internal val handleMap = UniffiHandleMap<CallbackInterface>()

    internal fun drop(handle: Long) {
        handleMap.remove(handle)
    }

    override fun lift(value: Long): CallbackInterface {
        return handleMap.get(value)
    }

    override fun read(buf: ByteBuffer): CallbackInterface = lift(buf.getLong())

    override fun lower(value: CallbackInterface): Long = handleMap.insert(value)

    override fun allocationSize(value: CallbackInterface): ULong = 8UL

    override fun write(value: CallbackInterface, buf: ByteBuffer) {
        buf.putLong(lower(value))
    }
}
// The cleaner interface for Object finalization code to run.
// This is the entry point to any implementation that we're using.
//
// The cleaner registers disposables and returns cleanables, so now we are
// defining a `UniffiCleaner` with a `UniffiClenaer.Cleanable` to abstract the
// different implementations available at compile time.
public interface UniffiCleaner {
    public interface Cleanable {
        public fun clean()
    }

    public fun register(resource: Any, disposable: Disposable): UniffiCleaner.Cleanable

    public companion object
}

private class NativeCleaner : UniffiCleaner {
    override fun register(resource: Any, disposable: Disposable): UniffiCleaner.Cleanable =
        // Ignore value here. In Kotlin/Native, if a cleaner object is referenced by the resource
        // object, both objects might leak and cleanupAction won't be called.
        //
        // Since this cleanable instance will be referenced by the resource instance, ignoring
        // the resource and making the cleaner only reference the disposable prevents the cleaner
        // from making a reference cycle thus able to destroy the disposable at a proper moment.
        UniffiNativeCleanable(disposable)
}

private class UniffiNativeCleanable(val disposable: Disposable) : UniffiCleaner.Cleanable {
    private val cleanAction = UniffiNativeCleanAction(disposable)

    @Suppress("unused")
    @OptIn(ExperimentalNativeApi::class)
    private val cleaner = createCleaner(cleanAction, UniffiNativeCleanAction::clean)

    override fun clean() {
        cleanAction.clean()
    }

    private class UniffiNativeCleanAction(private val disposable: Disposable) {
        private val cleaned = atomic(false)
        fun clean() {
            if (cleaned.compareAndSet(false, true)) {
                disposable.destroy()
            }
        }
    }
}

private fun UniffiCleaner.Companion.create(): UniffiCleaner =
    NativeCleaner()


public object FfiConverterUByte: FfiConverter<UByte, Byte> {
    override fun lift(value: Byte): UByte {
        return value.toUByte()
    }

    override fun read(buf: ByteBuffer): UByte {
        return lift(buf.get())
    }

    override fun lower(value: UByte): Byte {
        return value.toByte()
    }

    override fun allocationSize(value: UByte): ULong = 1UL

    override fun write(value: UByte, buf: ByteBuffer) {
        buf.put(value.toByte())
    }
}


public object FfiConverterUShort: FfiConverter<UShort, Short> {
    override fun lift(value: Short): UShort {
        return value.toUShort()
    }

    override fun read(buf: ByteBuffer): UShort {
        return lift(buf.getShort())
    }

    override fun lower(value: UShort): Short {
        return value.toShort()
    }

    override fun allocationSize(value: UShort): ULong = 2UL

    override fun write(value: UShort, buf: ByteBuffer) {
        buf.putShort(value.toShort())
    }
}


public object FfiConverterUInt: FfiConverter<UInt, Int> {
    override fun lift(value: Int): UInt {
        return value.toUInt()
    }

    override fun read(buf: ByteBuffer): UInt {
        return lift(buf.getInt())
    }

    override fun lower(value: UInt): Int {
        return value.toInt()
    }

    override fun allocationSize(value: UInt): ULong = 4UL

    override fun write(value: UInt, buf: ByteBuffer) {
        buf.putInt(value.toInt())
    }
}


public object FfiConverterULong: FfiConverter<ULong, Long> {
    override fun lift(value: Long): ULong {
        return value.toULong()
    }

    override fun read(buf: ByteBuffer): ULong {
        return lift(buf.getLong())
    }

    override fun lower(value: ULong): Long {
        return value.toLong()
    }

    override fun allocationSize(value: ULong): ULong = 8UL

    override fun write(value: ULong, buf: ByteBuffer) {
        buf.putLong(value.toLong())
    }
}


public object FfiConverterLong: FfiConverter<Long, Long> {
    override fun lift(value: Long): Long {
        return value
    }

    override fun read(buf: ByteBuffer): Long {
        return buf.getLong()
    }

    override fun lower(value: Long): Long {
        return value
    }

    override fun allocationSize(value: Long): ULong = 8UL

    override fun write(value: Long, buf: ByteBuffer) {
        buf.putLong(value)
    }
}


public object FfiConverterBoolean: FfiConverter<Boolean, Byte> {
    override fun lift(value: Byte): Boolean {
        return value.toInt() != 0
    }

    override fun read(buf: ByteBuffer): Boolean {
        return lift(buf.get())
    }

    override fun lower(value: Boolean): Byte {
        return if (value) 1.toByte() else 0.toByte()
    }

    override fun allocationSize(value: Boolean): ULong = 1UL

    override fun write(value: Boolean, buf: ByteBuffer) {
        buf.put(lower(value))
    }
}


public object FfiConverterString: FfiConverter<String, RustBufferByValue> {
    // Note: we don't inherit from FfiConverterRustBuffer, because we use a
    // special encoding when lowering/lifting.  We can use `RustBuffer.len` to
    // store our length and avoid writing it out to the buffer.
    override fun lift(value: RustBufferByValue): String {
        try {
            require(value.len <= Int.MAX_VALUE) {
        val length = value.len
        "cannot handle RustBuffer longer than Int.MAX_VALUE bytes: length is $length"
    }
            val byteArr =  value.asByteBuffer()!!.get(value.len.toInt())
            return byteArr.decodeToString()
        } finally {
            RustBufferHelper.free(value)
        }
    }

    override fun read(buf: ByteBuffer): String {
        val len = buf.getInt()
        val byteArr = buf.get(len)
        return byteArr.decodeToString()
    }

    override fun lower(value: String): RustBufferByValue {
        // TODO: prevent allocating a new byte array here
        val encoded = value.encodeToByteArray(throwOnInvalidSequence = true)
        return RustBufferHelper.allocValue(encoded.size.toULong()).apply {
            asByteBuffer()!!.put(encoded)
        }
    }

    // We aren't sure exactly how many bytes our string will be once it's UTF-8
    // encoded.  Allocate 3 bytes per UTF-16 code unit which will always be
    // enough.
    override fun allocationSize(value: String): ULong {
        val sizeForLength = 4UL
        val sizeForString = value.length.toULong() * 3UL
        return sizeForLength + sizeForString
    }

    override fun write(value: String, buf: ByteBuffer) {
        // TODO: prevent allocating a new byte array here
        val encoded = value.encodeToByteArray(throwOnInvalidSequence = true)
        buf.putInt(encoded.size)
        buf.put(encoded)
    }
}


public object FfiConverterByteArray: FfiConverterRustBuffer<ByteArray> {
    override fun read(buf: ByteBuffer): ByteArray {
        val len = buf.getInt()
        val byteArr = buf.get(len)
        return byteArr
    }
    override fun allocationSize(value: ByteArray): ULong {
        return 4UL + value.size.toULong()
    }
    override fun write(value: ByteArray, buf: ByteBuffer) {
        buf.putInt(value.size)
        buf.put(value)
    }
}



/**
 * A GATT central on the computer's first Bluetooth adapter.
 */
public actual open class BleCentral: Disposable, BleCentralInterface {

    public constructor(pointer: Pointer) {
        this.pointer = pointer
        this.cleanable = UniffiLib.CLEANER.register(this, UniffiPointerDestroyer(pointer))
    }

    /**
     * This constructor can be used to instantiate a fake object. Only used for tests. Any
     * attempt to actually use an object constructed this way will fail as there is no
     * connected Rust object.
     */
    public actual constructor(noPointer: NoPointer) {
        this.pointer = null
        this.cleanable = UniffiLib.CLEANER.register(this, UniffiPointerDestroyer(null))
    }

    protected val pointer: Pointer?
    protected val cleanable: UniffiCleaner.Cleanable

    private val wasDestroyed: kotlinx.atomicfu.AtomicBoolean = kotlinx.atomicfu.atomic(false)
    private val callCounter: kotlinx.atomicfu.AtomicLong = kotlinx.atomicfu.atomic(1L)

    private val lock = kotlinx.atomicfu.locks.ReentrantLock()

    private fun <T> synchronized(block: () -> T): T {
        lock.lock()
        try {
            return block()
        } finally {
            lock.unlock()
        }
    }

    actual override fun destroy() {
        // Only allow a single call to this method.
        // TODO: maybe we should log a warning if called more than once?
        if (this.wasDestroyed.compareAndSet(false, true)) {
            // This decrement always matches the initial count of 1 given at creation time.
            if (this.callCounter.decrementAndGet() == 0L) {
                cleanable.clean()
            }
        }
    }

    actual override fun close() {
        synchronized { this.destroy() }
    }

    internal inline fun <R> callWithPointer(block: (ptr: Pointer) -> R): R {
        // Check and increment the call counter, to keep the object alive.
        // This needs a compare-and-set retry loop in case of concurrent updates.
        do {
            val c = this.callCounter.value
            if (c == 0L) {
                throw IllegalStateException("${this::class::simpleName} object has already been destroyed")
            }
            if (c == Long.MAX_VALUE) {
                throw IllegalStateException("${this::class::simpleName} call counter would overflow")
            }
        } while (! this.callCounter.compareAndSet(c, c + 1L))
        // Now we can safely do the method call without the pointer being freed concurrently.
        try {
            return block(this.uniffiClonePointer())
        } finally {
            // This decrement always matches the increment we performed above.
            if (this.callCounter.decrementAndGet() == 0L) {
                cleanable.clean()
            }
        }
    }

    // Use a static inner class instead of a closure so as not to accidentally
    // capture `this` as part of the cleanable's action.
    private class UniffiPointerDestroyer(private val pointer: Pointer?) : Disposable {
        override fun destroy() {
            pointer?.let { ptr ->
                uniffiRustCall { status ->
                    UniffiLib.uniffi_diw_zk_fn_free_blecentral(ptr, status)
                }
            }
        }
    }

    public fun uniffiClonePointer(): Pointer {
        return uniffiRustCall { status ->
            UniffiLib.uniffi_diw_zk_fn_clone_blecentral(pointer!!, status)
        }!!
    }

    
    /**
     * Connects to the selected peripheral and starts collecting its notifications and disconnection.
     */
    @Throws(ZkException::class)
    public actual override fun `connect`(`timeoutMs`: kotlin.UInt) {
        callWithPointer {
            uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_blecentral_connect(
                    it,
                    FfiConverterUInt.lower(`timeoutMs`),
                    uniffiRustCallStatus,
                )
            }
        }
    }

    public actual override fun `disconnect`() {
        callWithPointer {
            uniffiRustCall { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_blecentral_disconnect(
                    it,
                    uniffiRustCallStatus,
                )
            }
        }
    }

    /**
     * Discovers the services and lists every characteristic.
     */
    @Throws(ZkException::class)
    public actual override fun `discover`(`timeoutMs`: kotlin.UInt): List<BleCharacteristicInfo> {
        return FfiConverterSequenceTypeBleCharacteristicInfo.lift(callWithPointer {
            uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_blecentral_discover(
                    it,
                    FfiConverterUInt.lower(`timeoutMs`),
                    uniffiRustCallStatus,
                )
            }
        })
    }

    public actual override fun `isConnected`(): kotlin.Boolean {
        return FfiConverterBoolean.lift(callWithPointer {
            uniffiRustCall { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_blecentral_is_connected(
                    it,
                    uniffiRustCallStatus,
                )
            }
        })
    }

    /**
     * The ATT MTU of the connection (23 when the stack does not say).
     */
    public actual override fun `mtu`(): kotlin.UShort {
        return FfiConverterUShort.lift(callWithPointer {
            uniffiRustCall { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_blecentral_mtu(
                    it,
                    uniffiRustCallStatus,
                )
            }
        })
    }

    /**
     * The next notification or the disconnection, waiting at most `timeout_ms`; none when nothing came.
     */
    public actual override fun `nextEvent`(`timeoutMs`: kotlin.UInt): BleEvent? {
        return FfiConverterOptionalTypeBleEvent.lift(callWithPointer {
            uniffiRustCall { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_blecentral_next_event(
                    it,
                    FfiConverterUInt.lower(`timeoutMs`),
                    uniffiRustCallStatus,
                )
            }
        })
    }

    @Throws(ZkException::class)
    public actual override fun `read`(`service`: kotlin.String, `characteristic`: kotlin.String, `timeoutMs`: kotlin.UInt): kotlin.ByteArray {
        return FfiConverterByteArray.lift(callWithPointer {
            uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_blecentral_read(
                    it,
                    FfiConverterString.lower(`service`),
                    FfiConverterString.lower(`characteristic`),
                    FfiConverterUInt.lower(`timeoutMs`),
                    uniffiRustCallStatus,
                )
            }
        })
    }

    /**
     * Scans (continuing an earlier scan) until a peripheral advertising `service` is seen, for at most `timeout_ms`;
     * true when one was found and is now the selected peripheral.
     */
    @Throws(ZkException::class)
    public actual override fun `scan`(`service`: kotlin.String, `timeoutMs`: kotlin.UInt): kotlin.Boolean {
        return FfiConverterBoolean.lift(callWithPointer {
            uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_blecentral_scan(
                    it,
                    FfiConverterString.lower(`service`),
                    FfiConverterUInt.lower(`timeoutMs`),
                    uniffiRustCallStatus,
                )
            }
        })
    }

    public actual override fun `state`(): BleAdapterState {
        return FfiConverterTypeBleAdapterState.lift(callWithPointer {
            uniffiRustCall { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_blecentral_state(
                    it,
                    uniffiRustCallStatus,
                )
            }
        })
    }

    public actual override fun `stopScan`() {
        callWithPointer {
            uniffiRustCall { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_blecentral_stop_scan(
                    it,
                    uniffiRustCallStatus,
                )
            }
        }
    }

    /**
     * Enables notifications (or indications) of the characteristic.
     */
    @Throws(ZkException::class)
    public actual override fun `subscribe`(`service`: kotlin.String, `characteristic`: kotlin.String, `timeoutMs`: kotlin.UInt) {
        callWithPointer {
            uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_blecentral_subscribe(
                    it,
                    FfiConverterString.lower(`service`),
                    FfiConverterString.lower(`characteristic`),
                    FfiConverterUInt.lower(`timeoutMs`),
                    uniffiRustCallStatus,
                )
            }
        }
    }

    @Throws(ZkException::class)
    public actual override fun `write`(`service`: kotlin.String, `characteristic`: kotlin.String, `value`: kotlin.ByteArray, `withResponse`: kotlin.Boolean, `timeoutMs`: kotlin.UInt) {
        callWithPointer {
            uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_blecentral_write(
                    it,
                    FfiConverterString.lower(`service`),
                    FfiConverterString.lower(`characteristic`),
                    FfiConverterByteArray.lower(`value`),
                    FfiConverterBoolean.lower(`withResponse`),
                    FfiConverterUInt.lower(`timeoutMs`),
                    uniffiRustCallStatus,
                )
            }
        }
    }


    
    
    public actual companion object
    
}





public object FfiConverterTypeBleCentral: FfiConverter<BleCentral, Pointer> {

    override fun lower(value: BleCentral): Pointer {
        return value.uniffiClonePointer()
    }

    override fun lift(value: Pointer): BleCentral {
        return BleCentral(value)
    }

    override fun read(buf: ByteBuffer): BleCentral {
        // The Rust code always writes pointers as 8 bytes, and will
        // fail to compile if they don't fit.
        return lift(buf.getLong().toPointer())
    }

    override fun allocationSize(value: BleCentral): ULong = 8UL

    override fun write(value: BleCentral, buf: ByteBuffer) {
        // The Rust code always expects pointers written as 8 bytes,
        // and will fail to compile if they don't fit.
        buf.putLong(lower(value).toLong())
    }
}



/**
 * An open camera, streaming until closed.
 */
public actual open class CameraStream: Disposable, CameraStreamInterface {

    public constructor(pointer: Pointer) {
        this.pointer = pointer
        this.cleanable = UniffiLib.CLEANER.register(this, UniffiPointerDestroyer(pointer))
    }

    /**
     * This constructor can be used to instantiate a fake object. Only used for tests. Any
     * attempt to actually use an object constructed this way will fail as there is no
     * connected Rust object.
     */
    public actual constructor(noPointer: NoPointer) {
        this.pointer = null
        this.cleanable = UniffiLib.CLEANER.register(this, UniffiPointerDestroyer(null))
    }

    protected val pointer: Pointer?
    protected val cleanable: UniffiCleaner.Cleanable

    private val wasDestroyed: kotlinx.atomicfu.AtomicBoolean = kotlinx.atomicfu.atomic(false)
    private val callCounter: kotlinx.atomicfu.AtomicLong = kotlinx.atomicfu.atomic(1L)

    private val lock = kotlinx.atomicfu.locks.ReentrantLock()

    private fun <T> synchronized(block: () -> T): T {
        lock.lock()
        try {
            return block()
        } finally {
            lock.unlock()
        }
    }

    actual override fun destroy() {
        // Only allow a single call to this method.
        // TODO: maybe we should log a warning if called more than once?
        if (this.wasDestroyed.compareAndSet(false, true)) {
            // This decrement always matches the initial count of 1 given at creation time.
            if (this.callCounter.decrementAndGet() == 0L) {
                cleanable.clean()
            }
        }
    }

    actual override fun close() {
        synchronized { this.destroy() }
    }

    internal inline fun <R> callWithPointer(block: (ptr: Pointer) -> R): R {
        // Check and increment the call counter, to keep the object alive.
        // This needs a compare-and-set retry loop in case of concurrent updates.
        do {
            val c = this.callCounter.value
            if (c == 0L) {
                throw IllegalStateException("${this::class::simpleName} object has already been destroyed")
            }
            if (c == Long.MAX_VALUE) {
                throw IllegalStateException("${this::class::simpleName} call counter would overflow")
            }
        } while (! this.callCounter.compareAndSet(c, c + 1L))
        // Now we can safely do the method call without the pointer being freed concurrently.
        try {
            return block(this.uniffiClonePointer())
        } finally {
            // This decrement always matches the increment we performed above.
            if (this.callCounter.decrementAndGet() == 0L) {
                cleanable.clean()
            }
        }
    }

    // Use a static inner class instead of a closure so as not to accidentally
    // capture `this` as part of the cleanable's action.
    private class UniffiPointerDestroyer(private val pointer: Pointer?) : Disposable {
        override fun destroy() {
            pointer?.let { ptr ->
                uniffiRustCall { status ->
                    UniffiLib.uniffi_diw_zk_fn_free_camerastream(ptr, status)
                }
            }
        }
    }

    public fun uniffiClonePointer(): Pointer {
        return uniffiRustCall { status ->
            UniffiLib.uniffi_diw_zk_fn_clone_camerastream(pointer!!, status)
        }!!
    }

    
    /**
     * The next frame not handed out yet, waiting at most `timeout_ms`.
     */
    @Throws(ZkException::class)
    public actual override fun `frame`(`timeoutMs`: kotlin.UInt): CameraFrame {
        return FfiConverterTypeCameraFrame.lift(callWithPointer {
            uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_camerastream_frame(
                    it,
                    FfiConverterUInt.lower(`timeoutMs`),
                    uniffiRustCallStatus,
                )
            }
        })
    }

    /**
     * Stops the stream and releases the camera; later calls to `frame` fail.
     */
    public actual override fun `stop`() {
        callWithPointer {
            uniffiRustCall { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_camerastream_stop(
                    it,
                    uniffiRustCallStatus,
                )
            }
        }
    }


    
    
    public actual companion object
    
}





public object FfiConverterTypeCameraStream: FfiConverter<CameraStream, Pointer> {

    override fun lower(value: CameraStream): Pointer {
        return value.uniffiClonePointer()
    }

    override fun lift(value: Pointer): CameraStream {
        return CameraStream(value)
    }

    override fun read(buf: ByteBuffer): CameraStream {
        // The Rust code always writes pointers as 8 bytes, and will
        // fail to compile if they don't fit.
        return lift(buf.getLong().toPointer())
    }

    override fun allocationSize(value: CameraStream): ULong = 8UL

    override fun write(value: CameraStream, buf: ByteBuffer) {
        // The Rust code always expects pointers written as 8 bytes,
        // and will fail to compile if they don't fit.
        buf.putLong(lower(value).toLong())
    }
}



public actual open class ZkCancelToken: Disposable, ZkCancelTokenInterface {

    public constructor(pointer: Pointer) {
        this.pointer = pointer
        this.cleanable = UniffiLib.CLEANER.register(this, UniffiPointerDestroyer(pointer))
    }

    /**
     * This constructor can be used to instantiate a fake object. Only used for tests. Any
     * attempt to actually use an object constructed this way will fail as there is no
     * connected Rust object.
     */
    public actual constructor(noPointer: NoPointer) {
        this.pointer = null
        this.cleanable = UniffiLib.CLEANER.register(this, UniffiPointerDestroyer(null))
    }
    public actual constructor() : this(
        uniffiRustCall { uniffiRustCallStatus ->
            UniffiLib.uniffi_diw_zk_fn_constructor_zkcanceltoken_new(
                uniffiRustCallStatus,
            )
        }!!
    )

    protected val pointer: Pointer?
    protected val cleanable: UniffiCleaner.Cleanable

    private val wasDestroyed: kotlinx.atomicfu.AtomicBoolean = kotlinx.atomicfu.atomic(false)
    private val callCounter: kotlinx.atomicfu.AtomicLong = kotlinx.atomicfu.atomic(1L)

    private val lock = kotlinx.atomicfu.locks.ReentrantLock()

    private fun <T> synchronized(block: () -> T): T {
        lock.lock()
        try {
            return block()
        } finally {
            lock.unlock()
        }
    }

    actual override fun destroy() {
        // Only allow a single call to this method.
        // TODO: maybe we should log a warning if called more than once?
        if (this.wasDestroyed.compareAndSet(false, true)) {
            // This decrement always matches the initial count of 1 given at creation time.
            if (this.callCounter.decrementAndGet() == 0L) {
                cleanable.clean()
            }
        }
    }

    actual override fun close() {
        synchronized { this.destroy() }
    }

    internal inline fun <R> callWithPointer(block: (ptr: Pointer) -> R): R {
        // Check and increment the call counter, to keep the object alive.
        // This needs a compare-and-set retry loop in case of concurrent updates.
        do {
            val c = this.callCounter.value
            if (c == 0L) {
                throw IllegalStateException("${this::class::simpleName} object has already been destroyed")
            }
            if (c == Long.MAX_VALUE) {
                throw IllegalStateException("${this::class::simpleName} call counter would overflow")
            }
        } while (! this.callCounter.compareAndSet(c, c + 1L))
        // Now we can safely do the method call without the pointer being freed concurrently.
        try {
            return block(this.uniffiClonePointer())
        } finally {
            // This decrement always matches the increment we performed above.
            if (this.callCounter.decrementAndGet() == 0L) {
                cleanable.clean()
            }
        }
    }

    // Use a static inner class instead of a closure so as not to accidentally
    // capture `this` as part of the cleanable's action.
    private class UniffiPointerDestroyer(private val pointer: Pointer?) : Disposable {
        override fun destroy() {
            pointer?.let { ptr ->
                uniffiRustCall { status ->
                    UniffiLib.uniffi_diw_zk_fn_free_zkcanceltoken(ptr, status)
                }
            }
        }
    }

    public fun uniffiClonePointer(): Pointer {
        return uniffiRustCall { status ->
            UniffiLib.uniffi_diw_zk_fn_clone_zkcanceltoken(pointer!!, status)
        }!!
    }

    
    public actual override fun `cancel`() {
        callWithPointer {
            uniffiRustCall { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_zkcanceltoken_cancel(
                    it,
                    uniffiRustCallStatus,
                )
            }
        }
    }


    
    
    public actual companion object
    
}





public object FfiConverterTypeZkCancelToken: FfiConverter<ZkCancelToken, Pointer> {

    override fun lower(value: ZkCancelToken): Pointer {
        return value.uniffiClonePointer()
    }

    override fun lift(value: Pointer): ZkCancelToken {
        return ZkCancelToken(value)
    }

    override fun read(buf: ByteBuffer): ZkCancelToken {
        // The Rust code always writes pointers as 8 bytes, and will
        // fail to compile if they don't fit.
        return lift(buf.getLong().toPointer())
    }

    override fun allocationSize(value: ZkCancelToken): ULong = 8UL

    override fun write(value: ZkCancelToken, buf: ByteBuffer) {
        // The Rust code always expects pointers written as 8 bytes,
        // and will fail to compile if they don't fit.
        buf.putLong(lower(value).toLong())
    }
}



/**
 * zkPassport's proving pipeline (Z3), sequenced by its own sans-IO driver: `next` returns the command as JSON
 * (`fetch`, `prove`, `bridge_send`, `done`, `error` or `await`) and `provide` feeds back a fetched body or, for
 * `prove`, the hex of public inputs and proof that [zkpassport_prove] returns. The config carries the request
 * (`query`, `service_scope`, `chain_id`, `circuit_version`, `certificates_root`, ...) and the chip files.
 */
public actual open class ZkPassportProofSession: Disposable, ZkPassportProofSessionInterface {

    public constructor(pointer: Pointer) {
        this.pointer = pointer
        this.cleanable = UniffiLib.CLEANER.register(this, UniffiPointerDestroyer(pointer))
    }

    /**
     * This constructor can be used to instantiate a fake object. Only used for tests. Any
     * attempt to actually use an object constructed this way will fail as there is no
     * connected Rust object.
     */
    public actual constructor(noPointer: NoPointer) {
        this.pointer = null
        this.cleanable = UniffiLib.CLEANER.register(this, UniffiPointerDestroyer(null))
    }
    public actual constructor(`configJson`: kotlin.String) : this(
        uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
            UniffiLib.uniffi_diw_zk_fn_constructor_zkpassportproofsession_new(
                FfiConverterString.lower(`configJson`),
                uniffiRustCallStatus,
            )
        }!!
    )

    protected val pointer: Pointer?
    protected val cleanable: UniffiCleaner.Cleanable

    private val wasDestroyed: kotlinx.atomicfu.AtomicBoolean = kotlinx.atomicfu.atomic(false)
    private val callCounter: kotlinx.atomicfu.AtomicLong = kotlinx.atomicfu.atomic(1L)

    private val lock = kotlinx.atomicfu.locks.ReentrantLock()

    private fun <T> synchronized(block: () -> T): T {
        lock.lock()
        try {
            return block()
        } finally {
            lock.unlock()
        }
    }

    actual override fun destroy() {
        // Only allow a single call to this method.
        // TODO: maybe we should log a warning if called more than once?
        if (this.wasDestroyed.compareAndSet(false, true)) {
            // This decrement always matches the initial count of 1 given at creation time.
            if (this.callCounter.decrementAndGet() == 0L) {
                cleanable.clean()
            }
        }
    }

    actual override fun close() {
        synchronized { this.destroy() }
    }

    internal inline fun <R> callWithPointer(block: (ptr: Pointer) -> R): R {
        // Check and increment the call counter, to keep the object alive.
        // This needs a compare-and-set retry loop in case of concurrent updates.
        do {
            val c = this.callCounter.value
            if (c == 0L) {
                throw IllegalStateException("${this::class::simpleName} object has already been destroyed")
            }
            if (c == Long.MAX_VALUE) {
                throw IllegalStateException("${this::class::simpleName} call counter would overflow")
            }
        } while (! this.callCounter.compareAndSet(c, c + 1L))
        // Now we can safely do the method call without the pointer being freed concurrently.
        try {
            return block(this.uniffiClonePointer())
        } finally {
            // This decrement always matches the increment we performed above.
            if (this.callCounter.decrementAndGet() == 0L) {
                cleanable.clean()
            }
        }
    }

    // Use a static inner class instead of a closure so as not to accidentally
    // capture `this` as part of the cleanable's action.
    private class UniffiPointerDestroyer(private val pointer: Pointer?) : Disposable {
        override fun destroy() {
            pointer?.let { ptr ->
                uniffiRustCall { status ->
                    UniffiLib.uniffi_diw_zk_fn_free_zkpassportproofsession(ptr, status)
                }
            }
        }
    }

    public fun uniffiClonePointer(): Pointer {
        return uniffiRustCall { status ->
            UniffiLib.uniffi_diw_zk_fn_clone_zkpassportproofsession(pointer!!, status)
        }!!
    }

    
    /**
     * The next command as JSON.
     */
    public actual override fun `next`(): kotlin.String {
        return FfiConverterString.lift(callWithPointer {
            uniffiRustCall { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_zkpassportproofsession_next(
                    it,
                    uniffiRustCallStatus,
                )
            }
        })
    }

    /**
     * Feeds back the result of the command named [id]. Input generation runs here once the certificates and the
     * manifest are both in, so the call runs on a worker with a large stack.
     */
    @Throws(ZkException::class)
    public actual override fun `provide`(`id`: kotlin.String, `data`: kotlin.String) {
        callWithPointer {
            uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
                UniffiLib.uniffi_diw_zk_fn_method_zkpassportproofsession_provide(
                    it,
                    FfiConverterString.lower(`id`),
                    FfiConverterString.lower(`data`),
                    uniffiRustCallStatus,
                )
            }
        }
    }


    
    
    public actual companion object
    
}





public object FfiConverterTypeZkPassportProofSession: FfiConverter<ZkPassportProofSession, Pointer> {

    override fun lower(value: ZkPassportProofSession): Pointer {
        return value.uniffiClonePointer()
    }

    override fun lift(value: Pointer): ZkPassportProofSession {
        return ZkPassportProofSession(value)
    }

    override fun read(buf: ByteBuffer): ZkPassportProofSession {
        // The Rust code always writes pointers as 8 bytes, and will
        // fail to compile if they don't fit.
        return lift(buf.getLong().toPointer())
    }

    override fun allocationSize(value: ZkPassportProofSession): ULong = 8UL

    override fun write(value: ZkPassportProofSession, buf: ByteBuffer) {
        // The Rust code always expects pointers written as 8 bytes,
        // and will fail to compile if they don't fit.
        buf.putLong(lower(value).toLong())
    }
}




public object FfiConverterTypeAgePrepareInput: FfiConverterRustBuffer<AgePrepareInput> {
    override fun read(buf: ByteBuffer): AgePrepareInput {
        return AgePrepareInput(
            FfiConverterString.read(buf),
            FfiConverterUByte.read(buf),
        )
    }

    override fun allocationSize(value: AgePrepareInput): ULong = (
            FfiConverterString.allocationSize(value.`claimName`) +
            FfiConverterUByte.allocationSize(value.`claimFormat`)
    )

    override fun write(value: AgePrepareInput, buf: ByteBuffer) {
        FfiConverterString.write(value.`claimName`, buf)
        FfiConverterUByte.write(value.`claimFormat`, buf)
    }
}




public object FfiConverterTypeBbsCommitment: FfiConverterRustBuffer<BbsCommitment> {
    override fun read(buf: ByteBuffer): BbsCommitment {
        return BbsCommitment(
            FfiConverterByteArray.read(buf),
            FfiConverterByteArray.read(buf),
        )
    }

    override fun allocationSize(value: BbsCommitment): ULong = (
            FfiConverterByteArray.allocationSize(value.`commitmentWithProof`) +
            FfiConverterByteArray.allocationSize(value.`secretProverBlind`)
    )

    override fun write(value: BbsCommitment, buf: ByteBuffer) {
        FfiConverterByteArray.write(value.`commitmentWithProof`, buf)
        FfiConverterByteArray.write(value.`secretProverBlind`, buf)
    }
}




public object FfiConverterTypeBbsKeyPair: FfiConverterRustBuffer<BbsKeyPair> {
    override fun read(buf: ByteBuffer): BbsKeyPair {
        return BbsKeyPair(
            FfiConverterByteArray.read(buf),
            FfiConverterByteArray.read(buf),
        )
    }

    override fun allocationSize(value: BbsKeyPair): ULong = (
            FfiConverterByteArray.allocationSize(value.`secretKey`) +
            FfiConverterByteArray.allocationSize(value.`publicKey`)
    )

    override fun write(value: BbsKeyPair, buf: ByteBuffer) {
        FfiConverterByteArray.write(value.`secretKey`, buf)
        FfiConverterByteArray.write(value.`publicKey`, buf)
    }
}




public object FfiConverterTypeBbsNymProof: FfiConverterRustBuffer<BbsNymProof> {
    override fun read(buf: ByteBuffer): BbsNymProof {
        return BbsNymProof(
            FfiConverterByteArray.read(buf),
            FfiConverterByteArray.read(buf),
        )
    }

    override fun allocationSize(value: BbsNymProof): ULong = (
            FfiConverterByteArray.allocationSize(value.`proof`) +
            FfiConverterByteArray.allocationSize(value.`pseudonym`)
    )

    override fun write(value: BbsNymProof, buf: ByteBuffer) {
        FfiConverterByteArray.write(value.`proof`, buf)
        FfiConverterByteArray.write(value.`pseudonym`, buf)
    }
}




public object FfiConverterTypeBleCharacteristicInfo: FfiConverterRustBuffer<BleCharacteristicInfo> {
    override fun read(buf: ByteBuffer): BleCharacteristicInfo {
        return BleCharacteristicInfo(
            FfiConverterString.read(buf),
            FfiConverterString.read(buf),
            FfiConverterUByte.read(buf),
        )
    }

    override fun allocationSize(value: BleCharacteristicInfo): ULong = (
            FfiConverterString.allocationSize(value.`service`) +
            FfiConverterString.allocationSize(value.`uuid`) +
            FfiConverterUByte.allocationSize(value.`properties`)
    )

    override fun write(value: BleCharacteristicInfo, buf: ByteBuffer) {
        FfiConverterString.write(value.`service`, buf)
        FfiConverterString.write(value.`uuid`, buf)
        FfiConverterUByte.write(value.`properties`, buf)
    }
}




public object FfiConverterTypeC2paFetchOptions: FfiConverterRustBuffer<C2paFetchOptions> {
    override fun read(buf: ByteBuffer): C2paFetchOptions {
        return C2paFetchOptions(
            FfiConverterULong.read(buf),
            FfiConverterULong.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterSequenceString.read(buf),
            FfiConverterSequenceByteArray.read(buf),
            FfiConverterSequenceString.read(buf),
        )
    }

    override fun allocationSize(value: C2paFetchOptions): ULong = (
            FfiConverterULong.allocationSize(value.`maxBytes`) +
            FfiConverterULong.allocationSize(value.`deadlineMillis`) +
            FfiConverterUInt.allocationSize(value.`maxRedirects`) +
            FfiConverterSequenceString.allocationSize(value.`allow`) +
            FfiConverterSequenceByteArray.allocationSize(value.`roots`) +
            FfiConverterSequenceString.allocationSize(value.`resolve`)
    )

    override fun write(value: C2paFetchOptions, buf: ByteBuffer) {
        FfiConverterULong.write(value.`maxBytes`, buf)
        FfiConverterULong.write(value.`deadlineMillis`, buf)
        FfiConverterUInt.write(value.`maxRedirects`, buf)
        FfiConverterSequenceString.write(value.`allow`, buf)
        FfiConverterSequenceByteArray.write(value.`roots`, buf)
        FfiConverterSequenceString.write(value.`resolve`, buf)
    }
}




public object FfiConverterTypeC2paFetchResult: FfiConverterRustBuffer<C2paFetchResult> {
    override fun read(buf: ByteBuffer): C2paFetchResult {
        return C2paFetchResult(
            FfiConverterByteArray.read(buf),
            FfiConverterOptionalString.read(buf),
        )
    }

    override fun allocationSize(value: C2paFetchResult): ULong = (
            FfiConverterByteArray.allocationSize(value.`body`) +
            FfiConverterOptionalString.allocationSize(value.`contentType`)
    )

    override fun write(value: C2paFetchResult, buf: ByteBuffer) {
        FfiConverterByteArray.write(value.`body`, buf)
        FfiConverterOptionalString.write(value.`contentType`, buf)
    }
}




public object FfiConverterTypeCameraFrame: FfiConverterRustBuffer<CameraFrame> {
    override fun read(buf: ByteBuffer): CameraFrame {
        return CameraFrame(
            FfiConverterUInt.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterByteArray.read(buf),
        )
    }

    override fun allocationSize(value: CameraFrame): ULong = (
            FfiConverterUInt.allocationSize(value.`width`) +
            FfiConverterUInt.allocationSize(value.`height`) +
            FfiConverterByteArray.allocationSize(value.`rgba`)
    )

    override fun write(value: CameraFrame, buf: ByteBuffer) {
        FfiConverterUInt.write(value.`width`, buf)
        FfiConverterUInt.write(value.`height`, buf)
        FfiConverterByteArray.write(value.`rgba`, buf)
    }
}




public object FfiConverterTypeCameraInfo: FfiConverterRustBuffer<CameraInfo> {
    override fun read(buf: ByteBuffer): CameraInfo {
        return CameraInfo(
            FfiConverterUInt.read(buf),
            FfiConverterString.read(buf),
        )
    }

    override fun allocationSize(value: CameraInfo): ULong = (
            FfiConverterUInt.allocationSize(value.`index`) +
            FfiConverterString.allocationSize(value.`name`)
    )

    override fun write(value: CameraInfo, buf: ByteBuffer) {
        FfiConverterUInt.write(value.`index`, buf)
        FfiConverterString.write(value.`name`, buf)
    }
}




public object FfiConverterTypeOpenAcProofResult: FfiConverterRustBuffer<OpenAcProofResult> {
    override fun read(buf: ByteBuffer): OpenAcProofResult {
        return OpenAcProofResult(
            FfiConverterULong.read(buf),
            FfiConverterULong.read(buf),
            FfiConverterULong.read(buf),
            FfiConverterULong.read(buf),
            FfiConverterString.read(buf),
        )
    }

    override fun allocationSize(value: OpenAcProofResult): ULong = (
            FfiConverterULong.allocationSize(value.`prepMs`) +
            FfiConverterULong.allocationSize(value.`proveMs`) +
            FfiConverterULong.allocationSize(value.`totalMs`) +
            FfiConverterULong.allocationSize(value.`proofSizeBytes`) +
            FfiConverterString.allocationSize(value.`commWShared`)
    )

    override fun write(value: OpenAcProofResult, buf: ByteBuffer) {
        FfiConverterULong.write(value.`prepMs`, buf)
        FfiConverterULong.write(value.`proveMs`, buf)
        FfiConverterULong.write(value.`totalMs`, buf)
        FfiConverterULong.write(value.`proofSizeBytes`, buf)
        FfiConverterString.write(value.`commWShared`, buf)
    }
}




public object FfiConverterTypeOpenAcPublicSignals: FfiConverterRustBuffer<OpenAcPublicSignals> {
    override fun read(buf: ByteBuffer): OpenAcPublicSignals {
        return OpenAcPublicSignals(
            FfiConverterSequenceString.read(buf),
            FfiConverterSequenceString.read(buf),
        )
    }

    override fun allocationSize(value: OpenAcPublicSignals): ULong = (
            FfiConverterSequenceString.allocationSize(value.`prepare`) +
            FfiConverterSequenceString.allocationSize(value.`show`)
    )

    override fun write(value: OpenAcPublicSignals, buf: ByteBuffer) {
        FfiConverterSequenceString.write(value.`prepare`, buf)
        FfiConverterSequenceString.write(value.`show`, buf)
    }
}




public object FfiConverterTypePgpCertFacts: FfiConverterRustBuffer<PgpCertFacts> {
    override fun read(buf: ByteBuffer): PgpCertFacts {
        return PgpCertFacts(
            FfiConverterSequenceTypePgpKeyFacts.read(buf),
            FfiConverterSequenceString.read(buf),
            FfiConverterBoolean.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterBoolean.read(buf),
        )
    }

    override fun allocationSize(value: PgpCertFacts): ULong = (
            FfiConverterSequenceTypePgpKeyFacts.allocationSize(value.`keys`) +
            FfiConverterSequenceString.allocationSize(value.`userIds`) +
            FfiConverterBoolean.allocationSize(value.`hadSecret`) +
            FfiConverterByteArray.allocationSize(value.`encoded`) +
            FfiConverterBoolean.allocationSize(value.`complete`)
    )

    override fun write(value: PgpCertFacts, buf: ByteBuffer) {
        FfiConverterSequenceTypePgpKeyFacts.write(value.`keys`, buf)
        FfiConverterSequenceString.write(value.`userIds`, buf)
        FfiConverterBoolean.write(value.`hadSecret`, buf)
        FfiConverterByteArray.write(value.`encoded`, buf)
        FfiConverterBoolean.write(value.`complete`, buf)
    }
}




public object FfiConverterTypePgpCertificationFacts: FfiConverterRustBuffer<PgpCertificationFacts> {
    override fun read(buf: ByteBuffer): PgpCertificationFacts {
        return PgpCertificationFacts(
            FfiConverterUInt.read(buf),
            FfiConverterUByte.read(buf),
            FfiConverterLong.read(buf),
            FfiConverterLong.read(buf),
        )
    }

    override fun allocationSize(value: PgpCertificationFacts): ULong = (
            FfiConverterUInt.allocationSize(value.`userIndex`) +
            FfiConverterUByte.allocationSize(value.`sigType`) +
            FfiConverterLong.allocationSize(value.`created`) +
            FfiConverterLong.allocationSize(value.`expiration`)
    )

    override fun write(value: PgpCertificationFacts, buf: ByteBuffer) {
        FfiConverterUInt.write(value.`userIndex`, buf)
        FfiConverterUByte.write(value.`sigType`, buf)
        FfiConverterLong.write(value.`created`, buf)
        FfiConverterLong.write(value.`expiration`, buf)
    }
}




public object FfiConverterTypePgpFileFacts: FfiConverterRustBuffer<PgpFileFacts> {
    override fun read(buf: ByteBuffer): PgpFileFacts {
        return PgpFileFacts(
            FfiConverterSequenceTypePgpSigFacts.read(buf),
            FfiConverterSequenceTypePgpCertFacts.read(buf),
            FfiConverterBoolean.read(buf),
            FfiConverterOptionalByteArray.read(buf),
            FfiConverterOptionalString.read(buf),
            FfiConverterBoolean.read(buf),
            FfiConverterBoolean.read(buf),
            FfiConverterSequenceTypePgpRecipientFacts.read(buf),
            FfiConverterUByte.read(buf),
        )
    }

    override fun allocationSize(value: PgpFileFacts): ULong = (
            FfiConverterSequenceTypePgpSigFacts.allocationSize(value.`signatures`) +
            FfiConverterSequenceTypePgpCertFacts.allocationSize(value.`certificates`) +
            FfiConverterBoolean.allocationSize(value.`secret`) +
            FfiConverterOptionalByteArray.allocationSize(value.`literal`) +
            FfiConverterOptionalString.allocationSize(value.`literalName`) +
            FfiConverterBoolean.allocationSize(value.`onePass`) +
            FfiConverterBoolean.allocationSize(value.`encrypted`) +
            FfiConverterSequenceTypePgpRecipientFacts.allocationSize(value.`recipients`) +
            FfiConverterUByte.allocationSize(value.`protection`)
    )

    override fun write(value: PgpFileFacts, buf: ByteBuffer) {
        FfiConverterSequenceTypePgpSigFacts.write(value.`signatures`, buf)
        FfiConverterSequenceTypePgpCertFacts.write(value.`certificates`, buf)
        FfiConverterBoolean.write(value.`secret`, buf)
        FfiConverterOptionalByteArray.write(value.`literal`, buf)
        FfiConverterOptionalString.write(value.`literalName`, buf)
        FfiConverterBoolean.write(value.`onePass`, buf)
        FfiConverterBoolean.write(value.`encrypted`, buf)
        FfiConverterSequenceTypePgpRecipientFacts.write(value.`recipients`, buf)
        FfiConverterUByte.write(value.`protection`, buf)
    }
}




public object FfiConverterTypePgpKeyFacts: FfiConverterRustBuffer<PgpKeyFacts> {
    override fun read(buf: ByteBuffer): PgpKeyFacts {
        return PgpKeyFacts(
            FfiConverterByteArray.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterUByte.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterUByte.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterOptionalString.read(buf),
            FfiConverterLong.read(buf),
            FfiConverterLong.read(buf),
            FfiConverterBoolean.read(buf),
            FfiConverterBoolean.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterBoolean.read(buf),
            FfiConverterLong.read(buf),
            FfiConverterOptionalUByte.read(buf),
        )
    }

    override fun allocationSize(value: PgpKeyFacts): ULong = (
            FfiConverterByteArray.allocationSize(value.`fingerprint`) +
            FfiConverterByteArray.allocationSize(value.`keyId`) +
            FfiConverterUByte.allocationSize(value.`version`) +
            FfiConverterByteArray.allocationSize(value.`body`) +
            FfiConverterUByte.allocationSize(value.`algorithm`) +
            FfiConverterUInt.allocationSize(value.`bits`) +
            FfiConverterOptionalString.allocationSize(value.`curve`) +
            FfiConverterLong.allocationSize(value.`created`) +
            FfiConverterLong.allocationSize(value.`validSeconds`) +
            FfiConverterBoolean.allocationSize(value.`primary`) +
            FfiConverterBoolean.allocationSize(value.`bound`) +
            FfiConverterUInt.allocationSize(value.`flags`) +
            FfiConverterBoolean.allocationSize(value.`revoked`) +
            FfiConverterLong.allocationSize(value.`revokedAt`) +
            FfiConverterOptionalUByte.allocationSize(value.`revocationReason`)
    )

    override fun write(value: PgpKeyFacts, buf: ByteBuffer) {
        FfiConverterByteArray.write(value.`fingerprint`, buf)
        FfiConverterByteArray.write(value.`keyId`, buf)
        FfiConverterUByte.write(value.`version`, buf)
        FfiConverterByteArray.write(value.`body`, buf)
        FfiConverterUByte.write(value.`algorithm`, buf)
        FfiConverterUInt.write(value.`bits`, buf)
        FfiConverterOptionalString.write(value.`curve`, buf)
        FfiConverterLong.write(value.`created`, buf)
        FfiConverterLong.write(value.`validSeconds`, buf)
        FfiConverterBoolean.write(value.`primary`, buf)
        FfiConverterBoolean.write(value.`bound`, buf)
        FfiConverterUInt.write(value.`flags`, buf)
        FfiConverterBoolean.write(value.`revoked`, buf)
        FfiConverterLong.write(value.`revokedAt`, buf)
        FfiConverterOptionalUByte.write(value.`revocationReason`, buf)
    }
}




public object FfiConverterTypePgpPlainFacts: FfiConverterRustBuffer<PgpPlainFacts> {
    override fun read(buf: ByteBuffer): PgpPlainFacts {
        return PgpPlainFacts(
            FfiConverterOptionalString.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterOptionalByteArray.read(buf),
        )
    }

    override fun allocationSize(value: PgpPlainFacts): ULong = (
            FfiConverterOptionalString.allocationSize(value.`fileName`) +
            FfiConverterByteArray.allocationSize(value.`data`) +
            FfiConverterOptionalByteArray.allocationSize(value.`signatures`)
    )

    override fun write(value: PgpPlainFacts, buf: ByteBuffer) {
        FfiConverterOptionalString.write(value.`fileName`, buf)
        FfiConverterByteArray.write(value.`data`, buf)
        FfiConverterOptionalByteArray.write(value.`signatures`, buf)
    }
}




public object FfiConverterTypePgpRecipientFacts: FfiConverterRustBuffer<PgpRecipientFacts> {
    override fun read(buf: ByteBuffer): PgpRecipientFacts {
        return PgpRecipientFacts(
            FfiConverterByteArray.read(buf),
            FfiConverterUByte.read(buf),
            FfiConverterBoolean.read(buf),
            FfiConverterUByte.read(buf),
        )
    }

    override fun allocationSize(value: PgpRecipientFacts): ULong = (
            FfiConverterByteArray.allocationSize(value.`key`) +
            FfiConverterUByte.allocationSize(value.`algorithm`) +
            FfiConverterBoolean.allocationSize(value.`passphrase`) +
            FfiConverterUByte.allocationSize(value.`skeskVersion`)
    )

    override fun write(value: PgpRecipientFacts, buf: ByteBuffer) {
        FfiConverterByteArray.write(value.`key`, buf)
        FfiConverterUByte.write(value.`algorithm`, buf)
        FfiConverterBoolean.write(value.`passphrase`, buf)
        FfiConverterUByte.write(value.`skeskVersion`, buf)
    }
}




public object FfiConverterTypePgpRecipientKey: FfiConverterRustBuffer<PgpRecipientKey> {
    override fun read(buf: ByteBuffer): PgpRecipientKey {
        return PgpRecipientKey(
            FfiConverterByteArray.read(buf),
            FfiConverterByteArray.read(buf),
        )
    }

    override fun allocationSize(value: PgpRecipientKey): ULong = (
            FfiConverterByteArray.allocationSize(value.`certificate`) +
            FfiConverterByteArray.allocationSize(value.`fingerprint`)
    )

    override fun write(value: PgpRecipientKey, buf: ByteBuffer) {
        FfiConverterByteArray.write(value.`certificate`, buf)
        FfiConverterByteArray.write(value.`fingerprint`, buf)
    }
}




public object FfiConverterTypePgpSigFacts: FfiConverterRustBuffer<PgpSigFacts> {
    override fun read(buf: ByteBuffer): PgpSigFacts {
        return PgpSigFacts(
            FfiConverterByteArray.read(buf),
            FfiConverterUByte.read(buf),
            FfiConverterUByte.read(buf),
            FfiConverterLong.read(buf),
            FfiConverterLong.read(buf),
            FfiConverterUByte.read(buf),
            FfiConverterUByte.read(buf),
            FfiConverterSequenceByteArray.read(buf),
            FfiConverterSequenceByteArray.read(buf),
        )
    }

    override fun allocationSize(value: PgpSigFacts): ULong = (
            FfiConverterByteArray.allocationSize(value.`packet`) +
            FfiConverterUByte.allocationSize(value.`version`) +
            FfiConverterUByte.allocationSize(value.`sigType`) +
            FfiConverterLong.allocationSize(value.`created`) +
            FfiConverterLong.allocationSize(value.`expiration`) +
            FfiConverterUByte.allocationSize(value.`hashAlgorithm`) +
            FfiConverterUByte.allocationSize(value.`keyAlgorithm`) +
            FfiConverterSequenceByteArray.allocationSize(value.`issuerFingerprints`) +
            FfiConverterSequenceByteArray.allocationSize(value.`issuerKeyIds`)
    )

    override fun write(value: PgpSigFacts, buf: ByteBuffer) {
        FfiConverterByteArray.write(value.`packet`, buf)
        FfiConverterUByte.write(value.`version`, buf)
        FfiConverterUByte.write(value.`sigType`, buf)
        FfiConverterLong.write(value.`created`, buf)
        FfiConverterLong.write(value.`expiration`, buf)
        FfiConverterUByte.write(value.`hashAlgorithm`, buf)
        FfiConverterUByte.write(value.`keyAlgorithm`, buf)
        FfiConverterSequenceByteArray.write(value.`issuerFingerprints`, buf)
        FfiConverterSequenceByteArray.write(value.`issuerKeyIds`, buf)
    }
}




public object FfiConverterTypeRgbaImage: FfiConverterRustBuffer<RgbaImage> {
    override fun read(buf: ByteBuffer): RgbaImage {
        return RgbaImage(
            FfiConverterUInt.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterByteArray.read(buf),
        )
    }

    override fun allocationSize(value: RgbaImage): ULong = (
            FfiConverterUInt.allocationSize(value.`width`) +
            FfiConverterUInt.allocationSize(value.`height`) +
            FfiConverterByteArray.allocationSize(value.`rgba`)
    )

    override fun write(value: RgbaImage, buf: ByteBuffer) {
        FfiConverterUInt.write(value.`width`, buf)
        FfiConverterUInt.write(value.`height`, buf)
        FfiConverterByteArray.write(value.`rgba`, buf)
    }
}




public object FfiConverterTypeTlsFetchResult: FfiConverterRustBuffer<TlsFetchResult> {
    override fun read(buf: ByteBuffer): TlsFetchResult {
        return TlsFetchResult(
            FfiConverterByteArray.read(buf),
            FfiConverterSequenceByteArray.read(buf),
            FfiConverterOptionalString.read(buf),
            FfiConverterOptionalString.read(buf),
        )
    }

    override fun allocationSize(value: TlsFetchResult): ULong = (
            FfiConverterByteArray.allocationSize(value.`received`) +
            FfiConverterSequenceByteArray.allocationSize(value.`certChain`) +
            FfiConverterOptionalString.allocationSize(value.`cipherSuite`) +
            FfiConverterOptionalString.allocationSize(value.`protocol`)
    )

    override fun write(value: TlsFetchResult, buf: ByteBuffer) {
        FfiConverterByteArray.write(value.`received`, buf)
        FfiConverterSequenceByteArray.write(value.`certChain`, buf)
        FfiConverterOptionalString.write(value.`cipherSuite`, buf)
        FfiConverterOptionalString.write(value.`protocol`, buf)
    }
}




public object FfiConverterTypeZkGunzipResult: FfiConverterRustBuffer<ZkGunzipResult> {
    override fun read(buf: ByteBuffer): ZkGunzipResult {
        return ZkGunzipResult(
            FfiConverterULong.read(buf),
            FfiConverterString.read(buf),
        )
    }

    override fun allocationSize(value: ZkGunzipResult): ULong = (
            FfiConverterULong.allocationSize(value.`bytes`) +
            FfiConverterString.allocationSize(value.`sha256`)
    )

    override fun write(value: ZkGunzipResult, buf: ByteBuffer) {
        FfiConverterULong.write(value.`bytes`, buf)
        FfiConverterString.write(value.`sha256`, buf)
    }
}




public object FfiConverterTypeZkNativeInfo: FfiConverterRustBuffer<ZkNativeInfo> {
    override fun read(buf: ByteBuffer): ZkNativeInfo {
        return ZkNativeInfo(
            FfiConverterString.read(buf),
            FfiConverterSequenceString.read(buf),
            FfiConverterOptionalString.read(buf),
            FfiConverterOptionalString.read(buf),
            FfiConverterOptionalString.read(buf),
            FfiConverterOptionalString.read(buf),
        )
    }

    override fun allocationSize(value: ZkNativeInfo): ULong = (
            FfiConverterString.allocationSize(value.`crateVersion`) +
            FfiConverterSequenceString.allocationSize(value.`features`) +
            FfiConverterOptionalString.allocationSize(value.`tlsn`) +
            FfiConverterOptionalString.allocationSize(value.`noir`) +
            FfiConverterOptionalString.allocationSize(value.`bb`) +
            FfiConverterOptionalString.allocationSize(value.`zkid`)
    )

    override fun write(value: ZkNativeInfo, buf: ByteBuffer) {
        FfiConverterString.write(value.`crateVersion`, buf)
        FfiConverterSequenceString.write(value.`features`, buf)
        FfiConverterOptionalString.write(value.`tlsn`, buf)
        FfiConverterOptionalString.write(value.`noir`, buf)
        FfiConverterOptionalString.write(value.`bb`, buf)
        FfiConverterOptionalString.write(value.`zkid`, buf)
    }
}




public object FfiConverterTypeZkPdfAnchorInput: FfiConverterRustBuffer<ZkPdfAnchorInput> {
    override fun read(buf: ByteBuffer): ZkPdfAnchorInput {
        return ZkPdfAnchorInput(
            FfiConverterTypeZkPdfRecord.read(buf),
            FfiConverterUInt.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfAnchorInput): ULong = (
            FfiConverterTypeZkPdfRecord.allocationSize(value.`record`) +
            FfiConverterUInt.allocationSize(value.`ordinal`)
    )

    override fun write(value: ZkPdfAnchorInput, buf: ByteBuffer) {
        FfiConverterTypeZkPdfRecord.write(value.`record`, buf)
        FfiConverterUInt.write(value.`ordinal`, buf)
    }
}




public object FfiConverterTypeZkPdfAnchorPublic: FfiConverterRustBuffer<ZkPdfAnchorPublic> {
    override fun read(buf: ByteBuffer): ZkPdfAnchorPublic {
        return ZkPdfAnchorPublic(
            FfiConverterTypeZkPdfRecord.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterUInt.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfAnchorPublic): ULong = (
            FfiConverterTypeZkPdfRecord.allocationSize(value.`record`) +
            FfiConverterUInt.allocationSize(value.`ordinal`) +
            FfiConverterUInt.allocationSize(value.`total`)
    )

    override fun write(value: ZkPdfAnchorPublic, buf: ByteBuffer) {
        FfiConverterTypeZkPdfRecord.write(value.`record`, buf)
        FfiConverterUInt.write(value.`ordinal`, buf)
        FfiConverterUInt.write(value.`total`, buf)
    }
}




public object FfiConverterTypeZkPdfBundle: FfiConverterRustBuffer<ZkPdfBundle> {
    override fun read(buf: ByteBuffer): ZkPdfBundle {
        return ZkPdfBundle(
            FfiConverterString.read(buf),
            FfiConverterSequenceTypeZkPdfSegmentProof.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfBundle): ULong = (
            FfiConverterString.allocationSize(value.`composition`) +
            FfiConverterSequenceTypeZkPdfSegmentProof.allocationSize(value.`segments`)
    )

    override fun write(value: ZkPdfBundle, buf: ByteBuffer) {
        FfiConverterString.write(value.`composition`, buf)
        FfiConverterSequenceTypeZkPdfSegmentProof.write(value.`segments`, buf)
    }
}




public object FfiConverterTypeZkPdfDigitTable: FfiConverterRustBuffer<ZkPdfDigitTable> {
    override fun read(buf: ByteBuffer): ZkPdfDigitTable {
        return ZkPdfDigitTable(
            FfiConverterByteArray.read(buf),
            FfiConverterUByte.read(buf),
            FfiConverterSequenceUInt.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfDigitTable): ULong = (
            FfiConverterByteArray.allocationSize(value.`font`) +
            FfiConverterUByte.allocationSize(value.`width`) +
            FfiConverterSequenceUInt.allocationSize(value.`codes`)
    )

    override fun write(value: ZkPdfDigitTable, buf: ByteBuffer) {
        FfiConverterByteArray.write(value.`font`, buf)
        FfiConverterUByte.write(value.`width`, buf)
        FfiConverterSequenceUInt.write(value.`codes`, buf)
    }
}




public object FfiConverterTypeZkPdfPlan: FfiConverterRustBuffer<ZkPdfPlan> {
    override fun read(buf: ByteBuffer): ZkPdfPlan {
        return ZkPdfPlan(
            FfiConverterString.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterULong.read(buf),
            FfiConverterULong.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfPlan): ULong = (
            FfiConverterString.allocationSize(value.`composition`) +
            FfiConverterUInt.allocationSize(value.`totalSegments`) +
            FfiConverterUInt.allocationSize(value.`shaSegments`) +
            FfiConverterUInt.allocationSize(value.`inflateSegments`) +
            FfiConverterUInt.allocationSize(value.`lexSegments`) +
            FfiConverterUInt.allocationSize(value.`claimSegments`) +
            FfiConverterUInt.allocationSize(value.`predicateSegments`) +
            FfiConverterULong.allocationSize(value.`estimatedProofBytes`) +
            FfiConverterULong.allocationSize(value.`publicInputBytes`)
    )

    override fun write(value: ZkPdfPlan, buf: ByteBuffer) {
        FfiConverterString.write(value.`composition`, buf)
        FfiConverterUInt.write(value.`totalSegments`, buf)
        FfiConverterUInt.write(value.`shaSegments`, buf)
        FfiConverterUInt.write(value.`inflateSegments`, buf)
        FfiConverterUInt.write(value.`lexSegments`, buf)
        FfiConverterUInt.write(value.`claimSegments`, buf)
        FfiConverterUInt.write(value.`predicateSegments`, buf)
        FfiConverterULong.write(value.`estimatedProofBytes`, buf)
        FfiConverterULong.write(value.`publicInputBytes`, buf)
    }
}




public object FfiConverterTypeZkPdfPredicateInput: FfiConverterRustBuffer<ZkPdfPredicateInput> {
    override fun read(buf: ByteBuffer): ZkPdfPredicateInput {
        return ZkPdfPredicateInput(
            FfiConverterUByte.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterUByte.read(buf),
            FfiConverterUInt.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfPredicateInput): ULong = (
            FfiConverterUByte.allocationSize(value.`kind`) +
            FfiConverterUInt.allocationSize(value.`slot`) +
            FfiConverterUByte.allocationSize(value.`format`) +
            FfiConverterUInt.allocationSize(value.`cutoff`)
    )

    override fun write(value: ZkPdfPredicateInput, buf: ByteBuffer) {
        FfiConverterUByte.write(value.`kind`, buf)
        FfiConverterUInt.write(value.`slot`, buf)
        FfiConverterUByte.write(value.`format`, buf)
        FfiConverterUInt.write(value.`cutoff`, buf)
    }
}




public object FfiConverterTypeZkPdfProveInput: FfiConverterRustBuffer<ZkPdfProveInput> {
    override fun read(buf: ByteBuffer): ZkPdfProveInput {
        return ZkPdfProveInput(
            FfiConverterString.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterSequenceTypeZkPdfWindowInput.read(buf),
            FfiConverterSequenceTypeZkPdfAnchorInput.read(buf),
            FfiConverterSequenceTypeZkPdfSlotInput.read(buf),
            FfiConverterSequenceTypeZkPdfDigitTable.read(buf),
            FfiConverterSequenceTypeZkPdfPredicateInput.read(buf),
            FfiConverterString.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfProveInput): ULong = (
            FfiConverterString.allocationSize(value.`composition`) +
            FfiConverterByteArray.allocationSize(value.`binding`) +
            FfiConverterSequenceTypeZkPdfWindowInput.allocationSize(value.`windows`) +
            FfiConverterSequenceTypeZkPdfAnchorInput.allocationSize(value.`anchors`) +
            FfiConverterSequenceTypeZkPdfSlotInput.allocationSize(value.`slots`) +
            FfiConverterSequenceTypeZkPdfDigitTable.allocationSize(value.`digitTables`) +
            FfiConverterSequenceTypeZkPdfPredicateInput.allocationSize(value.`predicates`) +
            FfiConverterString.allocationSize(value.`assetsDir`)
    )

    override fun write(value: ZkPdfProveInput, buf: ByteBuffer) {
        FfiConverterString.write(value.`composition`, buf)
        FfiConverterByteArray.write(value.`binding`, buf)
        FfiConverterSequenceTypeZkPdfWindowInput.write(value.`windows`, buf)
        FfiConverterSequenceTypeZkPdfAnchorInput.write(value.`anchors`, buf)
        FfiConverterSequenceTypeZkPdfSlotInput.write(value.`slots`, buf)
        FfiConverterSequenceTypeZkPdfDigitTable.write(value.`digitTables`, buf)
        FfiConverterSequenceTypeZkPdfPredicateInput.write(value.`predicates`, buf)
        FfiConverterString.write(value.`assetsDir`, buf)
    }
}




public object FfiConverterTypeZkPdfProveOutput: FfiConverterRustBuffer<ZkPdfProveOutput> {
    override fun read(buf: ByteBuffer): ZkPdfProveOutput {
        return ZkPdfProveOutput(
            FfiConverterTypeZkPdfBundle.read(buf),
            FfiConverterSequenceByteArray.read(buf),
            FfiConverterSequenceUInt.read(buf),
            FfiConverterSequenceUInt.read(buf),
            FfiConverterSequenceByteArray.read(buf),
            FfiConverterSequenceByteArray.read(buf),
            FfiConverterULong.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfProveOutput): ULong = (
            FfiConverterTypeZkPdfBundle.allocationSize(value.`bundle`) +
            FfiConverterSequenceByteArray.allocationSize(value.`midOuts`) +
            FfiConverterSequenceUInt.allocationSize(value.`anchorOrdinals`) +
            FfiConverterSequenceUInt.allocationSize(value.`anchorTotals`) +
            FfiConverterSequenceByteArray.allocationSize(value.`claimRecords`) +
            FfiConverterSequenceByteArray.allocationSize(value.`claimDigests`) +
            FfiConverterULong.allocationSize(value.`proveMs`)
    )

    override fun write(value: ZkPdfProveOutput, buf: ByteBuffer) {
        FfiConverterTypeZkPdfBundle.write(value.`bundle`, buf)
        FfiConverterSequenceByteArray.write(value.`midOuts`, buf)
        FfiConverterSequenceUInt.write(value.`anchorOrdinals`, buf)
        FfiConverterSequenceUInt.write(value.`anchorTotals`, buf)
        FfiConverterSequenceByteArray.write(value.`claimRecords`, buf)
        FfiConverterSequenceByteArray.write(value.`claimDigests`, buf)
        FfiConverterULong.write(value.`proveMs`, buf)
    }
}




public object FfiConverterTypeZkPdfRecord: FfiConverterRustBuffer<ZkPdfRecord> {
    override fun read(buf: ByteBuffer): ZkPdfRecord {
        return ZkPdfRecord(
            FfiConverterByteArray.read(buf),
            FfiConverterUByte.read(buf),
            FfiConverterSequenceByteArray.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfRecord): ULong = (
            FfiConverterByteArray.allocationSize(value.`font`) +
            FfiConverterUByte.allocationSize(value.`kind`) +
            FfiConverterSequenceByteArray.allocationSize(value.`strings`)
    )

    override fun write(value: ZkPdfRecord, buf: ByteBuffer) {
        FfiConverterByteArray.write(value.`font`, buf)
        FfiConverterUByte.write(value.`kind`, buf)
        FfiConverterSequenceByteArray.write(value.`strings`, buf)
    }
}




public object FfiConverterTypeZkPdfSegmentProof: FfiConverterRustBuffer<ZkPdfSegmentProof> {
    override fun read(buf: ByteBuffer): ZkPdfSegmentProof {
        return ZkPdfSegmentProof(
            FfiConverterString.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterByteArray.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfSegmentProof): ULong = (
            FfiConverterString.allocationSize(value.`kind`) +
            FfiConverterUInt.allocationSize(value.`index`) +
            FfiConverterByteArray.allocationSize(value.`proof`) +
            FfiConverterByteArray.allocationSize(value.`publicInputs`)
    )

    override fun write(value: ZkPdfSegmentProof, buf: ByteBuffer) {
        FfiConverterString.write(value.`kind`, buf)
        FfiConverterUInt.write(value.`index`, buf)
        FfiConverterByteArray.write(value.`proof`, buf)
        FfiConverterByteArray.write(value.`publicInputs`, buf)
    }
}




public object FfiConverterTypeZkPdfSlotInput: FfiConverterRustBuffer<ZkPdfSlotInput> {
    override fun read(buf: ByteBuffer): ZkPdfSlotInput {
        return ZkPdfSlotInput(
            FfiConverterUInt.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterByteArray.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfSlotInput): ULong = (
            FfiConverterUInt.allocationSize(value.`slot`) +
            FfiConverterUInt.allocationSize(value.`beforeAnchor`) +
            FfiConverterUInt.allocationSize(value.`afterAnchor`) +
            FfiConverterByteArray.allocationSize(value.`salt`)
    )

    override fun write(value: ZkPdfSlotInput, buf: ByteBuffer) {
        FfiConverterUInt.write(value.`slot`, buf)
        FfiConverterUInt.write(value.`beforeAnchor`, buf)
        FfiConverterUInt.write(value.`afterAnchor`, buf)
        FfiConverterByteArray.write(value.`salt`, buf)
    }
}




public object FfiConverterTypeZkPdfSlotPublic: FfiConverterRustBuffer<ZkPdfSlotPublic> {
    override fun read(buf: ByteBuffer): ZkPdfSlotPublic {
        return ZkPdfSlotPublic(
            FfiConverterUInt.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterUInt.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfSlotPublic): ULong = (
            FfiConverterUInt.allocationSize(value.`slot`) +
            FfiConverterUInt.allocationSize(value.`beforeAnchor`) +
            FfiConverterUInt.allocationSize(value.`afterAnchor`)
    )

    override fun write(value: ZkPdfSlotPublic, buf: ByteBuffer) {
        FfiConverterUInt.write(value.`slot`, buf)
        FfiConverterUInt.write(value.`beforeAnchor`, buf)
        FfiConverterUInt.write(value.`afterAnchor`, buf)
    }
}




public object FfiConverterTypeZkPdfVerified: FfiConverterRustBuffer<ZkPdfVerified> {
    override fun read(buf: ByteBuffer): ZkPdfVerified {
        return ZkPdfVerified(
            FfiConverterSequenceByteArray.read(buf),
            FfiConverterSequenceByteArray.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfVerified): ULong = (
            FfiConverterSequenceByteArray.allocationSize(value.`midOuts`) +
            FfiConverterSequenceByteArray.allocationSize(value.`claimDigests`)
    )

    override fun write(value: ZkPdfVerified, buf: ByteBuffer) {
        FfiConverterSequenceByteArray.write(value.`midOuts`, buf)
        FfiConverterSequenceByteArray.write(value.`claimDigests`, buf)
    }
}




public object FfiConverterTypeZkPdfVerifierSpec: FfiConverterRustBuffer<ZkPdfVerifierSpec> {
    override fun read(buf: ByteBuffer): ZkPdfVerifierSpec {
        return ZkPdfVerifierSpec(
            FfiConverterString.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterSequenceTypeZkPdfWindowPublic.read(buf),
            FfiConverterSequenceTypeZkPdfAnchorPublic.read(buf),
            FfiConverterSequenceTypeZkPdfSlotPublic.read(buf),
            FfiConverterSequenceTypeZkPdfDigitTable.read(buf),
            FfiConverterSequenceTypeZkPdfPredicateInput.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfVerifierSpec): ULong = (
            FfiConverterString.allocationSize(value.`composition`) +
            FfiConverterByteArray.allocationSize(value.`binding`) +
            FfiConverterSequenceTypeZkPdfWindowPublic.allocationSize(value.`windows`) +
            FfiConverterSequenceTypeZkPdfAnchorPublic.allocationSize(value.`anchors`) +
            FfiConverterSequenceTypeZkPdfSlotPublic.allocationSize(value.`slots`) +
            FfiConverterSequenceTypeZkPdfDigitTable.allocationSize(value.`digitTables`) +
            FfiConverterSequenceTypeZkPdfPredicateInput.allocationSize(value.`predicates`)
    )

    override fun write(value: ZkPdfVerifierSpec, buf: ByteBuffer) {
        FfiConverterString.write(value.`composition`, buf)
        FfiConverterByteArray.write(value.`binding`, buf)
        FfiConverterSequenceTypeZkPdfWindowPublic.write(value.`windows`, buf)
        FfiConverterSequenceTypeZkPdfAnchorPublic.write(value.`anchors`, buf)
        FfiConverterSequenceTypeZkPdfSlotPublic.write(value.`slots`, buf)
        FfiConverterSequenceTypeZkPdfDigitTable.write(value.`digitTables`, buf)
        FfiConverterSequenceTypeZkPdfPredicateInput.write(value.`predicates`, buf)
    }
}




public object FfiConverterTypeZkPdfWindowInput: FfiConverterRustBuffer<ZkPdfWindowInput> {
    override fun read(buf: ByteBuffer): ZkPdfWindowInput {
        return ZkPdfWindowInput(
            FfiConverterString.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterOptionalByteArray.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfWindowInput): ULong = (
            FfiConverterString.allocationSize(value.`role`) +
            FfiConverterByteArray.allocationSize(value.`midIn`) +
            FfiConverterByteArray.allocationSize(value.`head`) +
            FfiConverterByteArray.allocationSize(value.`privateData`) +
            FfiConverterByteArray.allocationSize(value.`tail`) +
            FfiConverterOptionalByteArray.allocationSize(value.`keyStream`)
    )

    override fun write(value: ZkPdfWindowInput, buf: ByteBuffer) {
        FfiConverterString.write(value.`role`, buf)
        FfiConverterByteArray.write(value.`midIn`, buf)
        FfiConverterByteArray.write(value.`head`, buf)
        FfiConverterByteArray.write(value.`privateData`, buf)
        FfiConverterByteArray.write(value.`tail`, buf)
        FfiConverterOptionalByteArray.write(value.`keyStream`, buf)
    }
}




public object FfiConverterTypeZkPdfWindowPublic: FfiConverterRustBuffer<ZkPdfWindowPublic> {
    override fun read(buf: ByteBuffer): ZkPdfWindowPublic {
        return ZkPdfWindowPublic(
            FfiConverterString.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterOptionalByteArray.read(buf),
        )
    }

    override fun allocationSize(value: ZkPdfWindowPublic): ULong = (
            FfiConverterString.allocationSize(value.`role`) +
            FfiConverterByteArray.allocationSize(value.`midIn`) +
            FfiConverterUInt.allocationSize(value.`blocks`) +
            FfiConverterByteArray.allocationSize(value.`head`) +
            FfiConverterByteArray.allocationSize(value.`tail`) +
            FfiConverterOptionalByteArray.allocationSize(value.`keyStream`)
    )

    override fun write(value: ZkPdfWindowPublic, buf: ByteBuffer) {
        FfiConverterString.write(value.`role`, buf)
        FfiConverterByteArray.write(value.`midIn`, buf)
        FfiConverterUInt.write(value.`blocks`, buf)
        FfiConverterByteArray.write(value.`head`, buf)
        FfiConverterByteArray.write(value.`tail`, buf)
        FfiConverterOptionalByteArray.write(value.`keyStream`, buf)
    }
}




public object FfiConverterTypeZkRange: FfiConverterRustBuffer<ZkRange> {
    override fun read(buf: ByteBuffer): ZkRange {
        return ZkRange(
            FfiConverterUInt.read(buf),
            FfiConverterUInt.read(buf),
        )
    }

    override fun allocationSize(value: ZkRange): ULong = (
            FfiConverterUInt.allocationSize(value.`start`) +
            FfiConverterUInt.allocationSize(value.`end`)
    )

    override fun write(value: ZkRange, buf: ByteBuffer) {
        FfiConverterUInt.write(value.`start`, buf)
        FfiConverterUInt.write(value.`end`, buf)
    }
}




public object FfiConverterTypeZkTlsCommitment: FfiConverterRustBuffer<ZkTlsCommitment> {
    override fun read(buf: ByteBuffer): ZkTlsCommitment {
        return ZkTlsCommitment(
            FfiConverterTypeZkRange.read(buf),
            FfiConverterString.read(buf),
            FfiConverterByteArray.read(buf),
        )
    }

    override fun allocationSize(value: ZkTlsCommitment): ULong = (
            FfiConverterTypeZkRange.allocationSize(value.`range`) +
            FfiConverterString.allocationSize(value.`alg`) +
            FfiConverterByteArray.allocationSize(value.`digest`)
    )

    override fun write(value: ZkTlsCommitment, buf: ByteBuffer) {
        FfiConverterTypeZkRange.write(value.`range`, buf)
        FfiConverterString.write(value.`alg`, buf)
        FfiConverterByteArray.write(value.`digest`, buf)
    }
}




public object FfiConverterTypeZkTlsRequest: FfiConverterRustBuffer<ZkTlsRequest> {
    override fun read(buf: ByteBuffer): ZkTlsRequest {
        return ZkTlsRequest(
            FfiConverterString.read(buf),
            FfiConverterUShort.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterUInt.read(buf),
            FfiConverterString.read(buf),
            FfiConverterByteArray.read(buf),
        )
    }

    override fun allocationSize(value: ZkTlsRequest): ULong = (
            FfiConverterString.allocationSize(value.`host`) +
            FfiConverterUShort.allocationSize(value.`port`) +
            FfiConverterByteArray.allocationSize(value.`request`) +
            FfiConverterUInt.allocationSize(value.`maxSent`) +
            FfiConverterUInt.allocationSize(value.`maxRecv`) +
            FfiConverterString.allocationSize(value.`mode`) +
            FfiConverterByteArray.allocationSize(value.`binding`)
    )

    override fun write(value: ZkTlsRequest, buf: ByteBuffer) {
        FfiConverterString.write(value.`host`, buf)
        FfiConverterUShort.write(value.`port`, buf)
        FfiConverterByteArray.write(value.`request`, buf)
        FfiConverterUInt.write(value.`maxSent`, buf)
        FfiConverterUInt.write(value.`maxRecv`, buf)
        FfiConverterString.write(value.`mode`, buf)
        FfiConverterByteArray.write(value.`binding`, buf)
    }
}




public object FfiConverterTypeZkTlsReveal: FfiConverterRustBuffer<ZkTlsReveal> {
    override fun read(buf: ByteBuffer): ZkTlsReveal {
        return ZkTlsReveal(
            FfiConverterSequenceTypeZkRange.read(buf),
            FfiConverterSequenceTypeZkRange.read(buf),
            FfiConverterSequenceTypeZkRange.read(buf),
        )
    }

    override fun allocationSize(value: ZkTlsReveal): ULong = (
            FfiConverterSequenceTypeZkRange.allocationSize(value.`sent`) +
            FfiConverterSequenceTypeZkRange.allocationSize(value.`received`) +
            FfiConverterSequenceTypeZkRange.allocationSize(value.`commitSha256`)
    )

    override fun write(value: ZkTlsReveal, buf: ByteBuffer) {
        FfiConverterSequenceTypeZkRange.write(value.`sent`, buf)
        FfiConverterSequenceTypeZkRange.write(value.`received`, buf)
        FfiConverterSequenceTypeZkRange.write(value.`commitSha256`, buf)
    }
}




public object FfiConverterTypeZkTlsTranscript: FfiConverterRustBuffer<ZkTlsTranscript> {
    override fun read(buf: ByteBuffer): ZkTlsTranscript {
        return ZkTlsTranscript(
            FfiConverterByteArray.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterString.read(buf),
            FfiConverterSequenceByteArray.read(buf),
            FfiConverterULong.read(buf),
            FfiConverterString.read(buf),
            FfiConverterByteArray.read(buf),
        )
    }

    override fun allocationSize(value: ZkTlsTranscript): ULong = (
            FfiConverterByteArray.allocationSize(value.`sent`) +
            FfiConverterByteArray.allocationSize(value.`received`) +
            FfiConverterString.allocationSize(value.`serverName`) +
            FfiConverterSequenceByteArray.allocationSize(value.`certChainDer`) +
            FfiConverterULong.allocationSize(value.`time`) +
            FfiConverterString.allocationSize(value.`cipherSuite`) +
            FfiConverterByteArray.allocationSize(value.`receipt`)
    )

    override fun write(value: ZkTlsTranscript, buf: ByteBuffer) {
        FfiConverterByteArray.write(value.`sent`, buf)
        FfiConverterByteArray.write(value.`received`, buf)
        FfiConverterString.write(value.`serverName`, buf)
        FfiConverterSequenceByteArray.write(value.`certChainDer`, buf)
        FfiConverterULong.write(value.`time`, buf)
        FfiConverterString.write(value.`cipherSuite`, buf)
        FfiConverterByteArray.write(value.`receipt`, buf)
    }
}




public object FfiConverterTypeZkTlsVerified: FfiConverterRustBuffer<ZkTlsVerified> {
    override fun read(buf: ByteBuffer): ZkTlsVerified {
        return ZkTlsVerified(
            FfiConverterString.read(buf),
            FfiConverterSequenceByteArray.read(buf),
            FfiConverterULong.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterByteArray.read(buf),
            FfiConverterSequenceTypeZkRange.read(buf),
            FfiConverterSequenceTypeZkRange.read(buf),
            FfiConverterSequenceTypeZkTlsCommitment.read(buf),
        )
    }

    override fun allocationSize(value: ZkTlsVerified): ULong = (
            FfiConverterString.allocationSize(value.`serverName`) +
            FfiConverterSequenceByteArray.allocationSize(value.`certChainDer`) +
            FfiConverterULong.allocationSize(value.`time`) +
            FfiConverterByteArray.allocationSize(value.`sent`) +
            FfiConverterByteArray.allocationSize(value.`received`) +
            FfiConverterSequenceTypeZkRange.allocationSize(value.`sentMask`) +
            FfiConverterSequenceTypeZkRange.allocationSize(value.`receivedMask`) +
            FfiConverterSequenceTypeZkTlsCommitment.allocationSize(value.`commitments`)
    )

    override fun write(value: ZkTlsVerified, buf: ByteBuffer) {
        FfiConverterString.write(value.`serverName`, buf)
        FfiConverterSequenceByteArray.write(value.`certChainDer`, buf)
        FfiConverterULong.write(value.`time`, buf)
        FfiConverterByteArray.write(value.`sent`, buf)
        FfiConverterByteArray.write(value.`received`, buf)
        FfiConverterSequenceTypeZkRange.write(value.`sentMask`, buf)
        FfiConverterSequenceTypeZkRange.write(value.`receivedMask`, buf)
        FfiConverterSequenceTypeZkTlsCommitment.write(value.`commitments`, buf)
    }
}





public object FfiConverterTypeBleAdapterState: FfiConverterRustBuffer<BleAdapterState> {
    override fun read(buf: ByteBuffer): BleAdapterState = try {
        BleAdapterState.entries[buf.getInt() - 1]
    } catch (e: IndexOutOfBoundsException) {
        throw RuntimeException("invalid enum value, something is very wrong!!", e)
    }

    override fun allocationSize(value: BleAdapterState): ULong = 4UL

    override fun write(value: BleAdapterState, buf: ByteBuffer) {
        buf.putInt(value.ordinal + 1)
    }
}





public object FfiConverterTypeBleEvent : FfiConverterRustBuffer<BleEvent>{
    override fun read(buf: ByteBuffer): BleEvent {
        return when(buf.getInt()) {
            1 -> BleEvent.Notification(
                FfiConverterString.read(buf),
                FfiConverterByteArray.read(buf),
                )
            2 -> BleEvent.Disconnected
            else -> throw RuntimeException("invalid enum value, something is very wrong!!")
        }
    }

    override fun allocationSize(value: BleEvent): ULong = when(value) {
        is BleEvent.Notification -> {
            // Add the size for the Int that specifies the variant plus the size needed for all fields
            (
                4UL
                + FfiConverterString.allocationSize(value.`characteristic`)
                + FfiConverterByteArray.allocationSize(value.`value`)
            )
        }
        is BleEvent.Disconnected -> {
            // Add the size for the Int that specifies the variant plus the size needed for all fields
            (
                4UL
            )
        }
    }

    override fun write(value: BleEvent, buf: ByteBuffer) {
        when(value) {
            is BleEvent.Notification -> {
                buf.putInt(1)
                FfiConverterString.write(value.`characteristic`, buf)
                FfiConverterByteArray.write(value.`value`, buf)
                Unit
            }
            is BleEvent.Disconnected -> {
                buf.putInt(2)
                Unit
            }
        }.let { /* this makes the `when` an expression, which ensures it is exhaustive */ }
    }
}




public object ZkExceptionErrorHandler : UniffiRustCallStatusErrorHandler<ZkException> {
    override fun lift(errorBuf: RustBufferByValue): ZkException = FfiConverterTypeZkError.lift(errorBuf)
}

public object FfiConverterTypeZkError : FfiConverterRustBuffer<ZkException> {
    override fun read(buf: ByteBuffer): ZkException {
        return when (buf.getInt()) {
            1 -> ZkException.InvalidInput(
                FfiConverterString.read(buf),
                )
            2 -> ZkException.Unsupported(
                FfiConverterString.read(buf),
                )
            3 -> ZkException.ResourceExhausted(
                FfiConverterString.read(buf),
                )
            4 -> ZkException.Cancelled()
            5 -> ZkException.Internal(
                FfiConverterUInt.read(buf),
                )
            else -> throw RuntimeException("invalid error enum value, something is very wrong!!")
        }
    }

    override fun allocationSize(value: ZkException): ULong {
        return when (value) {
            is ZkException.InvalidInput -> (
                // Add the size for the Int that specifies the variant plus the size needed for all fields
                4UL
                + FfiConverterString.allocationSize(value.`reason`)
            )
            is ZkException.Unsupported -> (
                // Add the size for the Int that specifies the variant plus the size needed for all fields
                4UL
                + FfiConverterString.allocationSize(value.`reason`)
            )
            is ZkException.ResourceExhausted -> (
                // Add the size for the Int that specifies the variant plus the size needed for all fields
                4UL
                + FfiConverterString.allocationSize(value.`reason`)
            )
            is ZkException.Cancelled -> (
                // Add the size for the Int that specifies the variant plus the size needed for all fields
                4UL
            )
            is ZkException.Internal -> (
                // Add the size for the Int that specifies the variant plus the size needed for all fields
                4UL
                + FfiConverterUInt.allocationSize(value.`code`)
            )
        }
    }

    override fun write(value: ZkException, buf: ByteBuffer) {
        when (value) {
            is ZkException.InvalidInput -> {
                buf.putInt(1)
                FfiConverterString.write(value.`reason`, buf)
                Unit
            }
            is ZkException.Unsupported -> {
                buf.putInt(2)
                FfiConverterString.write(value.`reason`, buf)
                Unit
            }
            is ZkException.ResourceExhausted -> {
                buf.putInt(3)
                FfiConverterString.write(value.`reason`, buf)
                Unit
            }
            is ZkException.Cancelled -> {
                buf.putInt(4)
                Unit
            }
            is ZkException.Internal -> {
                buf.putInt(5)
                FfiConverterUInt.write(value.`code`, buf)
                Unit
            }
        }.let { /* this makes the `when` an expression, which ensures it is exhaustive */ }
    }
}






// Put the implementation in an object so we don't pollute the top-level namespace
internal object uniffiCallbackInterfaceZkProgress {
    internal fun `onProgress`(
        `uniffiHandle`: Long,
        `kind`: RustBufferByValue,
        `index`: Int,
        `total`: Int,
        `uniffiOutReturn`: Pointer,
        uniffiCallStatus: UniffiRustCallStatus,
    ) {
        val uniffiObj = FfiConverterTypeZkProgress.handleMap.get(uniffiHandle)
        val makeCall = { ->
            uniffiObj.`onProgress`(
                FfiConverterString.lift(`kind`),
                FfiConverterUInt.lift(`index`),
                FfiConverterUInt.lift(`total`),
            )
        }
        val writeReturn = { _: Unit ->
            @Suppress("UNUSED_EXPRESSION")
            uniffiOutReturn
            Unit
        }
        uniffiTraitInterfaceCall(uniffiCallStatus, makeCall, writeReturn)
    }
    
    internal fun uniffiFree(handle: Long) {
        FfiConverterTypeZkProgress.handleMap.remove(handle)
    }

    internal val vtable = nativeHeap.alloc<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkProgress> {
        @Suppress("UNCHECKED_CAST")
        this.`onProgress` = staticCFunction {
            `uniffiHandle`: Long,
            `kind`: RustBufferByValue,
            `index`: Int,
            `total`: Int,
            `uniffiOutReturn`: Pointer,
            uniffiCallStatus: UniffiRustCallStatus,
            ->
            uniffiCallbackInterfaceZkProgress.`onProgress`(
                `uniffiHandle`,
                `kind`,
                `index`,
                `total`,
                `uniffiOutReturn`,
                uniffiCallStatus,
            )
        } as diw_zk.cinterop.UniffiCallbackInterfaceZkProgressMethod0
        this.uniffiFree = staticCFunction { handle: Long ->
            uniffiCallbackInterfaceZkProgress.uniffiFree(handle)
        }
    }.ptr

    internal fun register(lib: UniffiLib) {
        lib.uniffi_diw_zk_fn_init_callback_vtable_zkprogress(vtable)
    }
}

public object FfiConverterTypeZkProgress : FfiConverterCallbackInterface<ZkProgress>()






// Put the implementation in an object so we don't pollute the top-level namespace
internal object uniffiCallbackInterfaceZkTlsChannel {
    internal fun `send`(
        `uniffiHandle`: Long,
        `data`: RustBufferByValue,
        `uniffiOutReturn`: Pointer,
        uniffiCallStatus: UniffiRustCallStatus,
    ) {
        val uniffiObj = FfiConverterTypeZkTlsChannel.handleMap.get(uniffiHandle)
        val makeCall = { ->
            uniffiObj.`send`(
                FfiConverterByteArray.lift(`data`),
            )
        }
        val writeReturn = { _: Unit ->
            @Suppress("UNUSED_EXPRESSION")
            uniffiOutReturn
            Unit
        }
        uniffiTraitInterfaceCallWithError(
            uniffiCallStatus,
            makeCall,
            writeReturn,
        ) { e: ZkException -> FfiConverterTypeZkError.lower(e) }
    }
    
    internal fun `receive`(
        `uniffiHandle`: Long,
        `uniffiOutReturn`: RustBuffer,
        uniffiCallStatus: UniffiRustCallStatus,
    ) {
        val uniffiObj = FfiConverterTypeZkTlsChannel.handleMap.get(uniffiHandle)
        val makeCall = { ->
            uniffiObj.`receive`(
            )
        }
        val writeReturn = { uniffiResultValue: kotlin.ByteArray ->
            uniffiOutReturn.setValue(FfiConverterByteArray.lower(uniffiResultValue))
        }
        uniffiTraitInterfaceCallWithError(
            uniffiCallStatus,
            makeCall,
            writeReturn,
        ) { e: ZkException -> FfiConverterTypeZkError.lower(e) }
    }
    
    internal fun `close`(
        `uniffiHandle`: Long,
        `uniffiOutReturn`: Pointer,
        uniffiCallStatus: UniffiRustCallStatus,
    ) {
        val uniffiObj = FfiConverterTypeZkTlsChannel.handleMap.get(uniffiHandle)
        val makeCall = { ->
            uniffiObj.`close`(
            )
        }
        val writeReturn = { _: Unit ->
            @Suppress("UNUSED_EXPRESSION")
            uniffiOutReturn
            Unit
        }
        uniffiTraitInterfaceCall(uniffiCallStatus, makeCall, writeReturn)
    }
    
    internal fun uniffiFree(handle: Long) {
        FfiConverterTypeZkTlsChannel.handleMap.remove(handle)
    }

    internal val vtable = nativeHeap.alloc<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkTlsChannel> {
        @Suppress("UNCHECKED_CAST")
        this.`send` = staticCFunction {
            `uniffiHandle`: Long,
            `data`: RustBufferByValue,
            `uniffiOutReturn`: Pointer,
            uniffiCallStatus: UniffiRustCallStatus,
            ->
            uniffiCallbackInterfaceZkTlsChannel.`send`(
                `uniffiHandle`,
                `data`,
                `uniffiOutReturn`,
                uniffiCallStatus,
            )
        } as diw_zk.cinterop.UniffiCallbackInterfaceZkTlsChannelMethod0
        @Suppress("UNCHECKED_CAST")
        this.`receive` = staticCFunction {
            `uniffiHandle`: Long,
            `uniffiOutReturn`: RustBuffer,
            uniffiCallStatus: UniffiRustCallStatus,
            ->
            uniffiCallbackInterfaceZkTlsChannel.`receive`(
                `uniffiHandle`,
                `uniffiOutReturn`,
                uniffiCallStatus,
            )
        } as diw_zk.cinterop.UniffiCallbackInterfaceZkTlsChannelMethod1
        @Suppress("UNCHECKED_CAST")
        this.`close` = staticCFunction {
            `uniffiHandle`: Long,
            `uniffiOutReturn`: Pointer,
            uniffiCallStatus: UniffiRustCallStatus,
            ->
            uniffiCallbackInterfaceZkTlsChannel.`close`(
                `uniffiHandle`,
                `uniffiOutReturn`,
                uniffiCallStatus,
            )
        } as diw_zk.cinterop.UniffiCallbackInterfaceZkTlsChannelMethod2
        this.uniffiFree = staticCFunction { handle: Long ->
            uniffiCallbackInterfaceZkTlsChannel.uniffiFree(handle)
        }
    }.ptr

    internal fun register(lib: UniffiLib) {
        lib.uniffi_diw_zk_fn_init_callback_vtable_zktlschannel(vtable)
    }
}

public object FfiConverterTypeZkTlsChannel : FfiConverterCallbackInterface<ZkTlsChannel>()






// Put the implementation in an object so we don't pollute the top-level namespace
internal object uniffiCallbackInterfaceZkTlsReceiptIssuer {
    internal fun `issue`(
        `uniffiHandle`: Long,
        `verified`: RustBufferByValue,
        `binding`: RustBufferByValue,
        `uniffiOutReturn`: RustBuffer,
        uniffiCallStatus: UniffiRustCallStatus,
    ) {
        val uniffiObj = FfiConverterTypeZkTlsReceiptIssuer.handleMap.get(uniffiHandle)
        val makeCall = { ->
            uniffiObj.`issue`(
                FfiConverterTypeZkTlsVerified.lift(`verified`),
                FfiConverterByteArray.lift(`binding`),
            )
        }
        val writeReturn = { uniffiResultValue: kotlin.ByteArray ->
            uniffiOutReturn.setValue(FfiConverterByteArray.lower(uniffiResultValue))
        }
        uniffiTraitInterfaceCall(uniffiCallStatus, makeCall, writeReturn)
    }
    
    internal fun uniffiFree(handle: Long) {
        FfiConverterTypeZkTlsReceiptIssuer.handleMap.remove(handle)
    }

    internal val vtable = nativeHeap.alloc<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkTlsReceiptIssuer> {
        @Suppress("UNCHECKED_CAST")
        this.`issue` = staticCFunction {
            `uniffiHandle`: Long,
            `verified`: RustBufferByValue,
            `binding`: RustBufferByValue,
            `uniffiOutReturn`: RustBuffer,
            uniffiCallStatus: UniffiRustCallStatus,
            ->
            uniffiCallbackInterfaceZkTlsReceiptIssuer.`issue`(
                `uniffiHandle`,
                `verified`,
                `binding`,
                `uniffiOutReturn`,
                uniffiCallStatus,
            )
        } as diw_zk.cinterop.UniffiCallbackInterfaceZkTlsReceiptIssuerMethod0
        this.uniffiFree = staticCFunction { handle: Long ->
            uniffiCallbackInterfaceZkTlsReceiptIssuer.uniffiFree(handle)
        }
    }.ptr

    internal fun register(lib: UniffiLib) {
        lib.uniffi_diw_zk_fn_init_callback_vtable_zktlsreceiptissuer(vtable)
    }
}

public object FfiConverterTypeZkTlsReceiptIssuer : FfiConverterCallbackInterface<ZkTlsReceiptIssuer>()






// Put the implementation in an object so we don't pollute the top-level namespace
internal object uniffiCallbackInterfaceZkTlsRevealChooser {
    internal fun `choose`(
        `uniffiHandle`: Long,
        `transcript`: RustBufferByValue,
        `uniffiOutReturn`: RustBuffer,
        uniffiCallStatus: UniffiRustCallStatus,
    ) {
        val uniffiObj = FfiConverterTypeZkTlsRevealChooser.handleMap.get(uniffiHandle)
        val makeCall = { ->
            uniffiObj.`choose`(
                FfiConverterTypeZkTlsTranscript.lift(`transcript`),
            )
        }
        val writeReturn = { uniffiResultValue: ZkTlsReveal ->
            uniffiOutReturn.setValue(FfiConverterTypeZkTlsReveal.lower(uniffiResultValue))
        }
        uniffiTraitInterfaceCall(uniffiCallStatus, makeCall, writeReturn)
    }
    
    internal fun uniffiFree(handle: Long) {
        FfiConverterTypeZkTlsRevealChooser.handleMap.remove(handle)
    }

    internal val vtable = nativeHeap.alloc<diw_zk.cinterop.UniffiVTableCallbackInterfaceZkTlsRevealChooser> {
        @Suppress("UNCHECKED_CAST")
        this.`choose` = staticCFunction {
            `uniffiHandle`: Long,
            `transcript`: RustBufferByValue,
            `uniffiOutReturn`: RustBuffer,
            uniffiCallStatus: UniffiRustCallStatus,
            ->
            uniffiCallbackInterfaceZkTlsRevealChooser.`choose`(
                `uniffiHandle`,
                `transcript`,
                `uniffiOutReturn`,
                uniffiCallStatus,
            )
        } as diw_zk.cinterop.UniffiCallbackInterfaceZkTlsRevealChooserMethod0
        this.uniffiFree = staticCFunction { handle: Long ->
            uniffiCallbackInterfaceZkTlsRevealChooser.uniffiFree(handle)
        }
    }.ptr

    internal fun register(lib: UniffiLib) {
        lib.uniffi_diw_zk_fn_init_callback_vtable_zktlsrevealchooser(vtable)
    }
}

public object FfiConverterTypeZkTlsRevealChooser : FfiConverterCallbackInterface<ZkTlsRevealChooser>()




public object FfiConverterOptionalUByte: FfiConverterRustBuffer<kotlin.UByte?> {
    override fun read(buf: ByteBuffer): kotlin.UByte? {
        if (buf.get().toInt() == 0) {
            return null
        }
        return FfiConverterUByte.read(buf)
    }

    override fun allocationSize(value: kotlin.UByte?): ULong {
        if (value == null) {
            return 1UL
        } else {
            return 1UL + FfiConverterUByte.allocationSize(value)
        }
    }

    override fun write(value: kotlin.UByte?, buf: ByteBuffer) {
        if (value == null) {
            buf.put(0)
        } else {
            buf.put(1)
            FfiConverterUByte.write(value, buf)
        }
    }
}




public object FfiConverterOptionalBoolean: FfiConverterRustBuffer<kotlin.Boolean?> {
    override fun read(buf: ByteBuffer): kotlin.Boolean? {
        if (buf.get().toInt() == 0) {
            return null
        }
        return FfiConverterBoolean.read(buf)
    }

    override fun allocationSize(value: kotlin.Boolean?): ULong {
        if (value == null) {
            return 1UL
        } else {
            return 1UL + FfiConverterBoolean.allocationSize(value)
        }
    }

    override fun write(value: kotlin.Boolean?, buf: ByteBuffer) {
        if (value == null) {
            buf.put(0)
        } else {
            buf.put(1)
            FfiConverterBoolean.write(value, buf)
        }
    }
}




public object FfiConverterOptionalString: FfiConverterRustBuffer<kotlin.String?> {
    override fun read(buf: ByteBuffer): kotlin.String? {
        if (buf.get().toInt() == 0) {
            return null
        }
        return FfiConverterString.read(buf)
    }

    override fun allocationSize(value: kotlin.String?): ULong {
        if (value == null) {
            return 1UL
        } else {
            return 1UL + FfiConverterString.allocationSize(value)
        }
    }

    override fun write(value: kotlin.String?, buf: ByteBuffer) {
        if (value == null) {
            buf.put(0)
        } else {
            buf.put(1)
            FfiConverterString.write(value, buf)
        }
    }
}




public object FfiConverterOptionalByteArray: FfiConverterRustBuffer<kotlin.ByteArray?> {
    override fun read(buf: ByteBuffer): kotlin.ByteArray? {
        if (buf.get().toInt() == 0) {
            return null
        }
        return FfiConverterByteArray.read(buf)
    }

    override fun allocationSize(value: kotlin.ByteArray?): ULong {
        if (value == null) {
            return 1UL
        } else {
            return 1UL + FfiConverterByteArray.allocationSize(value)
        }
    }

    override fun write(value: kotlin.ByteArray?, buf: ByteBuffer) {
        if (value == null) {
            buf.put(0)
        } else {
            buf.put(1)
            FfiConverterByteArray.write(value, buf)
        }
    }
}




public object FfiConverterOptionalTypePgpPlainFacts: FfiConverterRustBuffer<PgpPlainFacts?> {
    override fun read(buf: ByteBuffer): PgpPlainFacts? {
        if (buf.get().toInt() == 0) {
            return null
        }
        return FfiConverterTypePgpPlainFacts.read(buf)
    }

    override fun allocationSize(value: PgpPlainFacts?): ULong {
        if (value == null) {
            return 1UL
        } else {
            return 1UL + FfiConverterTypePgpPlainFacts.allocationSize(value)
        }
    }

    override fun write(value: PgpPlainFacts?, buf: ByteBuffer) {
        if (value == null) {
            buf.put(0)
        } else {
            buf.put(1)
            FfiConverterTypePgpPlainFacts.write(value, buf)
        }
    }
}




public object FfiConverterOptionalTypeBleEvent: FfiConverterRustBuffer<BleEvent?> {
    override fun read(buf: ByteBuffer): BleEvent? {
        if (buf.get().toInt() == 0) {
            return null
        }
        return FfiConverterTypeBleEvent.read(buf)
    }

    override fun allocationSize(value: BleEvent?): ULong {
        if (value == null) {
            return 1UL
        } else {
            return 1UL + FfiConverterTypeBleEvent.allocationSize(value)
        }
    }

    override fun write(value: BleEvent?, buf: ByteBuffer) {
        if (value == null) {
            buf.put(0)
        } else {
            buf.put(1)
            FfiConverterTypeBleEvent.write(value, buf)
        }
    }
}




public object FfiConverterOptionalSequenceTypePgpCertificationFacts: FfiConverterRustBuffer<List<PgpCertificationFacts>?> {
    override fun read(buf: ByteBuffer): List<PgpCertificationFacts>? {
        if (buf.get().toInt() == 0) {
            return null
        }
        return FfiConverterSequenceTypePgpCertificationFacts.read(buf)
    }

    override fun allocationSize(value: List<PgpCertificationFacts>?): ULong {
        if (value == null) {
            return 1UL
        } else {
            return 1UL + FfiConverterSequenceTypePgpCertificationFacts.allocationSize(value)
        }
    }

    override fun write(value: List<PgpCertificationFacts>?, buf: ByteBuffer) {
        if (value == null) {
            buf.put(0)
        } else {
            buf.put(1)
            FfiConverterSequenceTypePgpCertificationFacts.write(value, buf)
        }
    }
}




public object FfiConverterSequenceUInt: FfiConverterRustBuffer<List<kotlin.UInt>> {
    override fun read(buf: ByteBuffer): List<kotlin.UInt> {
        val len = buf.getInt()
        return List<kotlin.UInt>(len) {
            FfiConverterUInt.read(buf)
        }
    }

    override fun allocationSize(value: List<kotlin.UInt>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterUInt.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<kotlin.UInt>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterUInt.write(it, buf)
        }
    }
}




public object FfiConverterSequenceULong: FfiConverterRustBuffer<List<kotlin.ULong>> {
    override fun read(buf: ByteBuffer): List<kotlin.ULong> {
        val len = buf.getInt()
        return List<kotlin.ULong>(len) {
            FfiConverterULong.read(buf)
        }
    }

    override fun allocationSize(value: List<kotlin.ULong>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterULong.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<kotlin.ULong>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterULong.write(it, buf)
        }
    }
}




public object FfiConverterSequenceString: FfiConverterRustBuffer<List<kotlin.String>> {
    override fun read(buf: ByteBuffer): List<kotlin.String> {
        val len = buf.getInt()
        return List<kotlin.String>(len) {
            FfiConverterString.read(buf)
        }
    }

    override fun allocationSize(value: List<kotlin.String>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterString.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<kotlin.String>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterString.write(it, buf)
        }
    }
}




public object FfiConverterSequenceByteArray: FfiConverterRustBuffer<List<kotlin.ByteArray>> {
    override fun read(buf: ByteBuffer): List<kotlin.ByteArray> {
        val len = buf.getInt()
        return List<kotlin.ByteArray>(len) {
            FfiConverterByteArray.read(buf)
        }
    }

    override fun allocationSize(value: List<kotlin.ByteArray>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterByteArray.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<kotlin.ByteArray>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterByteArray.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypeBleCharacteristicInfo: FfiConverterRustBuffer<List<BleCharacteristicInfo>> {
    override fun read(buf: ByteBuffer): List<BleCharacteristicInfo> {
        val len = buf.getInt()
        return List<BleCharacteristicInfo>(len) {
            FfiConverterTypeBleCharacteristicInfo.read(buf)
        }
    }

    override fun allocationSize(value: List<BleCharacteristicInfo>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypeBleCharacteristicInfo.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<BleCharacteristicInfo>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypeBleCharacteristicInfo.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypeCameraInfo: FfiConverterRustBuffer<List<CameraInfo>> {
    override fun read(buf: ByteBuffer): List<CameraInfo> {
        val len = buf.getInt()
        return List<CameraInfo>(len) {
            FfiConverterTypeCameraInfo.read(buf)
        }
    }

    override fun allocationSize(value: List<CameraInfo>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypeCameraInfo.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<CameraInfo>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypeCameraInfo.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypePgpCertFacts: FfiConverterRustBuffer<List<PgpCertFacts>> {
    override fun read(buf: ByteBuffer): List<PgpCertFacts> {
        val len = buf.getInt()
        return List<PgpCertFacts>(len) {
            FfiConverterTypePgpCertFacts.read(buf)
        }
    }

    override fun allocationSize(value: List<PgpCertFacts>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypePgpCertFacts.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<PgpCertFacts>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypePgpCertFacts.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypePgpCertificationFacts: FfiConverterRustBuffer<List<PgpCertificationFacts>> {
    override fun read(buf: ByteBuffer): List<PgpCertificationFacts> {
        val len = buf.getInt()
        return List<PgpCertificationFacts>(len) {
            FfiConverterTypePgpCertificationFacts.read(buf)
        }
    }

    override fun allocationSize(value: List<PgpCertificationFacts>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypePgpCertificationFacts.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<PgpCertificationFacts>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypePgpCertificationFacts.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypePgpKeyFacts: FfiConverterRustBuffer<List<PgpKeyFacts>> {
    override fun read(buf: ByteBuffer): List<PgpKeyFacts> {
        val len = buf.getInt()
        return List<PgpKeyFacts>(len) {
            FfiConverterTypePgpKeyFacts.read(buf)
        }
    }

    override fun allocationSize(value: List<PgpKeyFacts>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypePgpKeyFacts.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<PgpKeyFacts>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypePgpKeyFacts.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypePgpRecipientFacts: FfiConverterRustBuffer<List<PgpRecipientFacts>> {
    override fun read(buf: ByteBuffer): List<PgpRecipientFacts> {
        val len = buf.getInt()
        return List<PgpRecipientFacts>(len) {
            FfiConverterTypePgpRecipientFacts.read(buf)
        }
    }

    override fun allocationSize(value: List<PgpRecipientFacts>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypePgpRecipientFacts.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<PgpRecipientFacts>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypePgpRecipientFacts.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypePgpRecipientKey: FfiConverterRustBuffer<List<PgpRecipientKey>> {
    override fun read(buf: ByteBuffer): List<PgpRecipientKey> {
        val len = buf.getInt()
        return List<PgpRecipientKey>(len) {
            FfiConverterTypePgpRecipientKey.read(buf)
        }
    }

    override fun allocationSize(value: List<PgpRecipientKey>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypePgpRecipientKey.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<PgpRecipientKey>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypePgpRecipientKey.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypePgpSigFacts: FfiConverterRustBuffer<List<PgpSigFacts>> {
    override fun read(buf: ByteBuffer): List<PgpSigFacts> {
        val len = buf.getInt()
        return List<PgpSigFacts>(len) {
            FfiConverterTypePgpSigFacts.read(buf)
        }
    }

    override fun allocationSize(value: List<PgpSigFacts>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypePgpSigFacts.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<PgpSigFacts>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypePgpSigFacts.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypeZkPdfAnchorInput: FfiConverterRustBuffer<List<ZkPdfAnchorInput>> {
    override fun read(buf: ByteBuffer): List<ZkPdfAnchorInput> {
        val len = buf.getInt()
        return List<ZkPdfAnchorInput>(len) {
            FfiConverterTypeZkPdfAnchorInput.read(buf)
        }
    }

    override fun allocationSize(value: List<ZkPdfAnchorInput>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypeZkPdfAnchorInput.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<ZkPdfAnchorInput>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypeZkPdfAnchorInput.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypeZkPdfAnchorPublic: FfiConverterRustBuffer<List<ZkPdfAnchorPublic>> {
    override fun read(buf: ByteBuffer): List<ZkPdfAnchorPublic> {
        val len = buf.getInt()
        return List<ZkPdfAnchorPublic>(len) {
            FfiConverterTypeZkPdfAnchorPublic.read(buf)
        }
    }

    override fun allocationSize(value: List<ZkPdfAnchorPublic>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypeZkPdfAnchorPublic.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<ZkPdfAnchorPublic>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypeZkPdfAnchorPublic.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypeZkPdfDigitTable: FfiConverterRustBuffer<List<ZkPdfDigitTable>> {
    override fun read(buf: ByteBuffer): List<ZkPdfDigitTable> {
        val len = buf.getInt()
        return List<ZkPdfDigitTable>(len) {
            FfiConverterTypeZkPdfDigitTable.read(buf)
        }
    }

    override fun allocationSize(value: List<ZkPdfDigitTable>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypeZkPdfDigitTable.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<ZkPdfDigitTable>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypeZkPdfDigitTable.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypeZkPdfPredicateInput: FfiConverterRustBuffer<List<ZkPdfPredicateInput>> {
    override fun read(buf: ByteBuffer): List<ZkPdfPredicateInput> {
        val len = buf.getInt()
        return List<ZkPdfPredicateInput>(len) {
            FfiConverterTypeZkPdfPredicateInput.read(buf)
        }
    }

    override fun allocationSize(value: List<ZkPdfPredicateInput>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypeZkPdfPredicateInput.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<ZkPdfPredicateInput>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypeZkPdfPredicateInput.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypeZkPdfSegmentProof: FfiConverterRustBuffer<List<ZkPdfSegmentProof>> {
    override fun read(buf: ByteBuffer): List<ZkPdfSegmentProof> {
        val len = buf.getInt()
        return List<ZkPdfSegmentProof>(len) {
            FfiConverterTypeZkPdfSegmentProof.read(buf)
        }
    }

    override fun allocationSize(value: List<ZkPdfSegmentProof>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypeZkPdfSegmentProof.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<ZkPdfSegmentProof>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypeZkPdfSegmentProof.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypeZkPdfSlotInput: FfiConverterRustBuffer<List<ZkPdfSlotInput>> {
    override fun read(buf: ByteBuffer): List<ZkPdfSlotInput> {
        val len = buf.getInt()
        return List<ZkPdfSlotInput>(len) {
            FfiConverterTypeZkPdfSlotInput.read(buf)
        }
    }

    override fun allocationSize(value: List<ZkPdfSlotInput>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypeZkPdfSlotInput.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<ZkPdfSlotInput>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypeZkPdfSlotInput.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypeZkPdfSlotPublic: FfiConverterRustBuffer<List<ZkPdfSlotPublic>> {
    override fun read(buf: ByteBuffer): List<ZkPdfSlotPublic> {
        val len = buf.getInt()
        return List<ZkPdfSlotPublic>(len) {
            FfiConverterTypeZkPdfSlotPublic.read(buf)
        }
    }

    override fun allocationSize(value: List<ZkPdfSlotPublic>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypeZkPdfSlotPublic.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<ZkPdfSlotPublic>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypeZkPdfSlotPublic.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypeZkPdfWindowInput: FfiConverterRustBuffer<List<ZkPdfWindowInput>> {
    override fun read(buf: ByteBuffer): List<ZkPdfWindowInput> {
        val len = buf.getInt()
        return List<ZkPdfWindowInput>(len) {
            FfiConverterTypeZkPdfWindowInput.read(buf)
        }
    }

    override fun allocationSize(value: List<ZkPdfWindowInput>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypeZkPdfWindowInput.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<ZkPdfWindowInput>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypeZkPdfWindowInput.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypeZkPdfWindowPublic: FfiConverterRustBuffer<List<ZkPdfWindowPublic>> {
    override fun read(buf: ByteBuffer): List<ZkPdfWindowPublic> {
        val len = buf.getInt()
        return List<ZkPdfWindowPublic>(len) {
            FfiConverterTypeZkPdfWindowPublic.read(buf)
        }
    }

    override fun allocationSize(value: List<ZkPdfWindowPublic>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypeZkPdfWindowPublic.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<ZkPdfWindowPublic>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypeZkPdfWindowPublic.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypeZkRange: FfiConverterRustBuffer<List<ZkRange>> {
    override fun read(buf: ByteBuffer): List<ZkRange> {
        val len = buf.getInt()
        return List<ZkRange>(len) {
            FfiConverterTypeZkRange.read(buf)
        }
    }

    override fun allocationSize(value: List<ZkRange>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypeZkRange.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<ZkRange>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypeZkRange.write(it, buf)
        }
    }
}




public object FfiConverterSequenceTypeZkTlsCommitment: FfiConverterRustBuffer<List<ZkTlsCommitment>> {
    override fun read(buf: ByteBuffer): List<ZkTlsCommitment> {
        val len = buf.getInt()
        return List<ZkTlsCommitment>(len) {
            FfiConverterTypeZkTlsCommitment.read(buf)
        }
    }

    override fun allocationSize(value: List<ZkTlsCommitment>): ULong {
        val sizeForLength = 4UL
        val sizeForItems = value.sumOf { FfiConverterTypeZkTlsCommitment.allocationSize(it) }
        return sizeForLength + sizeForItems
    }

    override fun write(value: List<ZkTlsCommitment>, buf: ByteBuffer) {
        buf.putInt(value.size)
        value.iterator().forEach {
            FfiConverterTypeZkTlsCommitment.write(it, buf)
        }
    }
}


/**
 * Proof for a blind signature. The committed messages (the holder_secret) stay hidden.
 */
@Throws(ZkException::class)
public actual fun `bbsBlindProofGen`(`publicKeyBytes`: kotlin.ByteArray, `signature`: kotlin.ByteArray, `header`: kotlin.ByteArray, `presentationHeader`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>, `committedMessages`: List<kotlin.ByteArray>, `disclosedIndexes`: List<kotlin.ULong>, `secretProverBlind`: kotlin.ByteArray): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_blind_proof_gen(
            FfiConverterByteArray.lower(`publicKeyBytes`),
            FfiConverterByteArray.lower(`signature`),
            FfiConverterByteArray.lower(`header`),
            FfiConverterByteArray.lower(`presentationHeader`),
            FfiConverterSequenceByteArray.lower(`messages`),
            FfiConverterSequenceByteArray.lower(`committedMessages`),
            FfiConverterSequenceULong.lower(`disclosedIndexes`),
            FfiConverterByteArray.lower(`secretProverBlind`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * `length_messages` is the number of signer messages (lengthBBSMessages of bbs-2023).
 */
public actual fun `bbsBlindProofVerify`(`publicKeyBytes`: kotlin.ByteArray, `proofBytes`: kotlin.ByteArray, `header`: kotlin.ByteArray, `presentationHeader`: kotlin.ByteArray, `lengthMessages`: kotlin.ULong, `disclosedMessages`: List<kotlin.ByteArray>, `disclosedIndexes`: List<kotlin.ULong>): kotlin.Boolean {
    return FfiConverterBoolean.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_blind_proof_verify(
            FfiConverterByteArray.lower(`publicKeyBytes`),
            FfiConverterByteArray.lower(`proofBytes`),
            FfiConverterByteArray.lower(`header`),
            FfiConverterByteArray.lower(`presentationHeader`),
            FfiConverterULong.lower(`lengthMessages`),
            FfiConverterSequenceByteArray.lower(`disclosedMessages`),
            FfiConverterSequenceULong.lower(`disclosedIndexes`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `bbsBlindSign`(`secretKeyBytes`: kotlin.ByteArray, `publicKeyBytes`: kotlin.ByteArray, `commitmentWithProof`: kotlin.ByteArray, `header`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_blind_sign(
            FfiConverterByteArray.lower(`secretKeyBytes`),
            FfiConverterByteArray.lower(`publicKeyBytes`),
            FfiConverterByteArray.lower(`commitmentWithProof`),
            FfiConverterByteArray.lower(`header`),
            FfiConverterSequenceByteArray.lower(`messages`),
            uniffiRustCallStatus,
        )
    })
}

public actual fun `bbsBlindVerify`(`publicKeyBytes`: kotlin.ByteArray, `signature`: kotlin.ByteArray, `header`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>, `committedMessages`: List<kotlin.ByteArray>, `secretProverBlind`: kotlin.ByteArray): kotlin.Boolean {
    return FfiConverterBoolean.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_blind_verify(
            FfiConverterByteArray.lower(`publicKeyBytes`),
            FfiConverterByteArray.lower(`signature`),
            FfiConverterByteArray.lower(`header`),
            FfiConverterSequenceByteArray.lower(`messages`),
            FfiConverterSequenceByteArray.lower(`committedMessages`),
            FfiConverterByteArray.lower(`secretProverBlind`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Commitment for anonymous holder binding (Blind BBS): committed_messages holds the holder_secret.
 */
@Throws(ZkException::class)
public actual fun `bbsCommit`(`committedMessages`: List<kotlin.ByteArray>): BbsCommitment {
    return FfiConverterTypeBbsCommitment.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_commit(
            FfiConverterSequenceByteArray.lower(`committedMessages`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * KeyGen of the BBS draft: a deterministic key pair from at least 32 bytes of key material.
 */
@Throws(ZkException::class)
public actual fun `bbsGenerateKeyPair`(`keyMaterial`: kotlin.ByteArray, `keyInfo`: kotlin.ByteArray): BbsKeyPair {
    return FfiConverterTypeBbsKeyPair.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_generate_key_pair(
            FfiConverterByteArray.lower(`keyMaterial`),
            FfiConverterByteArray.lower(`keyInfo`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Commitment for credential-bound pseudonyms: committed_messages is empty (pseudonym) or holds the holder_secret
 * (holder binding and pseudonym); prover_nym is the holder's part of the nym secret.
 */
@Throws(ZkException::class)
public actual fun `bbsNymCommit`(`committedMessages`: List<kotlin.ByteArray>, `proverNym`: kotlin.ByteArray): BbsCommitment {
    return FfiConverterTypeBbsCommitment.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_nym_commit(
            FfiConverterSequenceByteArray.lower(`committedMessages`),
            FfiConverterByteArray.lower(`proverNym`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Verification and finalization: checks the signature and returns the nym_secret (prover_nym + signer_nym_entropy).
 */
@Throws(ZkException::class)
public actual fun `bbsNymFinalize`(`publicKeyBytes`: kotlin.ByteArray, `signature`: kotlin.ByteArray, `header`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>, `committedMessages`: List<kotlin.ByteArray>, `proverNym`: kotlin.ByteArray, `signerNymEntropy`: kotlin.ByteArray, `secretProverBlind`: kotlin.ByteArray): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_nym_finalize(
            FfiConverterByteArray.lower(`publicKeyBytes`),
            FfiConverterByteArray.lower(`signature`),
            FfiConverterByteArray.lower(`header`),
            FfiConverterSequenceByteArray.lower(`messages`),
            FfiConverterSequenceByteArray.lower(`committedMessages`),
            FfiConverterByteArray.lower(`proverNym`),
            FfiConverterByteArray.lower(`signerNymEntropy`),
            FfiConverterByteArray.lower(`secretProverBlind`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `bbsNymProofGen`(`publicKeyBytes`: kotlin.ByteArray, `signature`: kotlin.ByteArray, `header`: kotlin.ByteArray, `presentationHeader`: kotlin.ByteArray, `nymSecretBytes`: kotlin.ByteArray, `contextId`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>, `committedMessages`: List<kotlin.ByteArray>, `disclosedIndexes`: List<kotlin.ULong>, `secretProverBlind`: kotlin.ByteArray): BbsNymProof {
    return FfiConverterTypeBbsNymProof.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_nym_proof_gen(
            FfiConverterByteArray.lower(`publicKeyBytes`),
            FfiConverterByteArray.lower(`signature`),
            FfiConverterByteArray.lower(`header`),
            FfiConverterByteArray.lower(`presentationHeader`),
            FfiConverterByteArray.lower(`nymSecretBytes`),
            FfiConverterByteArray.lower(`contextId`),
            FfiConverterSequenceByteArray.lower(`messages`),
            FfiConverterSequenceByteArray.lower(`committedMessages`),
            FfiConverterSequenceULong.lower(`disclosedIndexes`),
            FfiConverterByteArray.lower(`secretProverBlind`),
            uniffiRustCallStatus,
        )
    })
}

public actual fun `bbsNymProofVerify`(`publicKeyBytes`: kotlin.ByteArray, `proofBytes`: kotlin.ByteArray, `header`: kotlin.ByteArray, `presentationHeader`: kotlin.ByteArray, `pseudonym`: kotlin.ByteArray, `contextId`: kotlin.ByteArray, `lengthMessages`: kotlin.ULong, `disclosedMessages`: List<kotlin.ByteArray>, `disclosedIndexes`: List<kotlin.ULong>): kotlin.Boolean {
    return FfiConverterBoolean.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_nym_proof_verify(
            FfiConverterByteArray.lower(`publicKeyBytes`),
            FfiConverterByteArray.lower(`proofBytes`),
            FfiConverterByteArray.lower(`header`),
            FfiConverterByteArray.lower(`presentationHeader`),
            FfiConverterByteArray.lower(`pseudonym`),
            FfiConverterByteArray.lower(`contextId`),
            FfiConverterULong.lower(`lengthMessages`),
            FfiConverterSequenceByteArray.lower(`disclosedMessages`),
            FfiConverterSequenceULong.lower(`disclosedIndexes`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `bbsNymSign`(`secretKeyBytes`: kotlin.ByteArray, `publicKeyBytes`: kotlin.ByteArray, `commitmentWithProof`: kotlin.ByteArray, `header`: kotlin.ByteArray, `signerNymEntropy`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_nym_sign(
            FfiConverterByteArray.lower(`secretKeyBytes`),
            FfiConverterByteArray.lower(`publicKeyBytes`),
            FfiConverterByteArray.lower(`commitmentWithProof`),
            FfiConverterByteArray.lower(`header`),
            FfiConverterByteArray.lower(`signerNymEntropy`),
            FfiConverterSequenceByteArray.lower(`messages`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `bbsProofGen`(`publicKeyBytes`: kotlin.ByteArray, `signature`: kotlin.ByteArray, `header`: kotlin.ByteArray, `presentationHeader`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>, `disclosedIndexes`: List<kotlin.ULong>): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_proof_gen(
            FfiConverterByteArray.lower(`publicKeyBytes`),
            FfiConverterByteArray.lower(`signature`),
            FfiConverterByteArray.lower(`header`),
            FfiConverterByteArray.lower(`presentationHeader`),
            FfiConverterSequenceByteArray.lower(`messages`),
            FfiConverterSequenceULong.lower(`disclosedIndexes`),
            uniffiRustCallStatus,
        )
    })
}

public actual fun `bbsProofVerify`(`publicKeyBytes`: kotlin.ByteArray, `proofBytes`: kotlin.ByteArray, `header`: kotlin.ByteArray, `presentationHeader`: kotlin.ByteArray, `disclosedMessages`: List<kotlin.ByteArray>, `disclosedIndexes`: List<kotlin.ULong>): kotlin.Boolean {
    return FfiConverterBoolean.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_proof_verify(
            FfiConverterByteArray.lower(`publicKeyBytes`),
            FfiConverterByteArray.lower(`proofBytes`),
            FfiConverterByteArray.lower(`header`),
            FfiConverterByteArray.lower(`presentationHeader`),
            FfiConverterSequenceByteArray.lower(`disclosedMessages`),
            FfiConverterSequenceULong.lower(`disclosedIndexes`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * SkToPk.
 */
@Throws(ZkException::class)
public actual fun `bbsPublicKey`(`secretKeyBytes`: kotlin.ByteArray): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_public_key(
            FfiConverterByteArray.lower(`secretKeyBytes`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * A uniformly random non-zero scalar (prover_nym, signer_nym_entropy).
 */
public actual fun `bbsRandomScalar`(): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_random_scalar(
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `bbsSign`(`secretKeyBytes`: kotlin.ByteArray, `publicKeyBytes`: kotlin.ByteArray, `header`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_sign(
            FfiConverterByteArray.lower(`secretKeyBytes`),
            FfiConverterByteArray.lower(`publicKeyBytes`),
            FfiConverterByteArray.lower(`header`),
            FfiConverterSequenceByteArray.lower(`messages`),
            uniffiRustCallStatus,
        )
    })
}

public actual fun `bbsVerify`(`publicKeyBytes`: kotlin.ByteArray, `signature`: kotlin.ByteArray, `header`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>): kotlin.Boolean {
    return FfiConverterBoolean.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_bbs_verify(
            FfiConverterByteArray.lower(`publicKeyBytes`),
            FfiConverterByteArray.lower(`signature`),
            FfiConverterByteArray.lower(`header`),
            FfiConverterSequenceByteArray.lower(`messages`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Opens the first adapter.
 */
@Throws(ZkException::class)
public actual fun `bleCentralOpen`(): BleCentral {
    return FfiConverterTypeBleCentral.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_ble_central_open(
            uniffiRustCallStatus,
        )
    }!!)
}

/**
 * The bytes `data` decompresses to. Errors: `too_large` when the output would exceed `limit` bytes, otherwise
 * `invalid: <detail>` for a stream that is malformed, truncated or followed by more bytes (as google/brotli's decoder
 * refuses them). Large-window streams, which RFC 7932 does not define, are refused.
 */
@Throws(ZkException::class)
public actual fun `brotliDecode`(`data`: kotlin.ByteArray, `limit`: kotlin.ULong): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_brotli_decode(
            FfiConverterByteArray.lower(`data`),
            FfiConverterULong.lower(`limit`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Retrieves `url` with the countermeasures above: at most `options.max_bytes` decoded bytes.
 */
@Throws(ZkException::class)
public actual fun `c2paFetch`(`url`: kotlin.String, `options`: C2paFetchOptions): C2paFetchResult {
    return FfiConverterTypeC2paFetchResult.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_c2pa_fetch(
            FfiConverterString.lower(`url`),
            FfiConverterTypeC2paFetchOptions.lower(`options`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The computer's cameras; empty when it has none or the platform keeps its own camera stack.
 */
public actual fun `cameraList`(): List<CameraInfo> {
    return FfiConverterSequenceTypeCameraInfo.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_camera_list(
            uniffiRustCallStatus,
        )
    })
}

/**
 * Opens camera `index` at the format closest to `width` x `height`.
 */
@Throws(ZkException::class)
public actual fun `cameraOpen`(`index`: kotlin.UInt, `width`: kotlin.UInt, `height`: kotlin.UInt): CameraStream {
    return FfiConverterTypeCameraStream.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_camera_open(
            FfiConverterUInt.lower(`index`),
            FfiConverterUInt.lower(`width`),
            FfiConverterUInt.lower(`height`),
            uniffiRustCallStatus,
        )
    }!!)
}

@Throws(ZkException::class)
public actual fun `createAgePrepareInput`(`documentsPath`: kotlin.String, `sdJwt`: kotlin.String, `issuerKeyX`: kotlin.String, `issuerKeyY`: kotlin.String): AgePrepareInput {
    return FfiConverterTypeAgePrepareInput.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_create_age_prepare_input(
            FfiConverterString.lower(`documentsPath`),
            FfiConverterString.lower(`sdJwt`),
            FfiConverterString.lower(`issuerKeyX`),
            FfiConverterString.lower(`issuerKeyY`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `createAgeShowInput`(`documentsPath`: kotlin.String, `nonce`: kotlin.String, `deviceSignature`: kotlin.String, `claimName`: kotlin.String, `claimFormat`: kotlin.UByte, `cutoff`: kotlin.ULong) {
    uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_create_age_show_input(
            FfiConverterString.lower(`documentsPath`),
            FfiConverterString.lower(`nonce`),
            FfiConverterString.lower(`deviceSignature`),
            FfiConverterString.lower(`claimName`),
            FfiConverterUByte.lower(`claimFormat`),
            FfiConverterULong.lower(`cutoff`),
            uniffiRustCallStatus,
        )
    }
}

/**
 * AES-GCM with a 16-byte tag (NIST SP 800-38D), a 16, 24 or 32 byte `key` and a 12-byte `nonce`: `encrypt` returns
 * ciphertext || tag; otherwise `data` is ciphertext || tag and a tag that does not check is InvalidInput "gcm_tag".
 */
@Throws(ZkException::class)
public actual fun `cryptoAesGcm`(`encrypt`: kotlin.Boolean, `key`: kotlin.ByteArray, `nonce`: kotlin.ByteArray, `aad`: kotlin.ByteArray, `data`: kotlin.ByteArray): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_aes_gcm(
            FfiConverterBoolean.lower(`encrypt`),
            FfiConverterByteArray.lower(`key`),
            FfiConverterByteArray.lower(`nonce`),
            FfiConverterByteArray.lower(`aad`),
            FfiConverterByteArray.lower(`data`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * A block cipher without padding: `cipher` AES (16, 24 or 32 byte key), DESede (16 or 24 byte key), RC2 (1 to 128
 * byte key, effective key size that of the key) or SM4 (16 byte key), `mode` CBC
 * (with `iv`) or ECB; `data` is a whole number of blocks. Mode KW is AES Key Wrap (RFC 3394, default IV): `encrypt`
 * wraps, otherwise `data` is unwrapped and its integrity check must pass.
 */
@Throws(ZkException::class)
public actual fun `cryptoBlockCipher`(`cipher`: kotlin.String, `mode`: kotlin.String, `encrypt`: kotlin.Boolean, `key`: kotlin.ByteArray, `iv`: kotlin.ByteArray?, `data`: kotlin.ByteArray): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_block_cipher(
            FfiConverterString.lower(`cipher`),
            FfiConverterString.lower(`mode`),
            FfiConverterBoolean.lower(`encrypt`),
            FfiConverterByteArray.lower(`key`),
            FfiConverterOptionalByteArray.lower(`iv`),
            FfiConverterByteArray.lower(`data`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The digest of `data`. Names: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA3-224, SHA3-256, SHA3-384,
 * SHA3-512, SM3, KECCAK-256 (case and dashes ignored).
 */
@Throws(ZkException::class)
public actual fun `cryptoDigest`(`algorithm`: kotlin.String, `data`: kotlin.ByteArray): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_digest(
            FfiConverterString.lower(`algorithm`),
            FfiConverterByteArray.lower(`data`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The uncompressed SEC 1 point `scalar` times `point` (a SEC 1 point) on P-256, P-384 or secp256k1 (OIDs as in
 * [crypto_ecdsa_verify]): plain ECDH (SEC 1 3.3.1) is its X coordinate; protocols that key on the compressed shared
 * point (zkPassport's bridge) need its Y too.
 */
@Throws(ZkException::class)
public actual fun `cryptoEcMultiply`(`curve`: kotlin.String, `scalar`: kotlin.ByteArray, `point`: kotlin.ByteArray): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_ec_multiply(
            FfiConverterString.lower(`curve`),
            FfiConverterByteArray.lower(`scalar`),
            FfiConverterByteArray.lower(`point`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The uncompressed SEC 1 public point of the private scalar `scalar` on P-256, P-384, P-521, secp256k1 or the SM2
 * curve (OIDs as in [crypto_ecdsa_verify], SM2 1.2.156.10197.1.301).
 */
@Throws(ZkException::class)
public actual fun `cryptoEcPublicKey`(`curve`: kotlin.String, `scalar`: kotlin.ByteArray): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_ec_public_key(
            FfiConverterString.lower(`curve`),
            FfiConverterByteArray.lower(`scalar`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The uncompressed SEC 1 form of a point on a named curve (OID as in [crypto_ecdsa_verify]).
 */
@Throws(ZkException::class)
public actual fun `cryptoEcUncompress`(`curve`: kotlin.String, `point`: kotlin.ByteArray): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_ec_uncompress(
            FfiConverterString.lower(`curve`),
            FfiConverterByteArray.lower(`point`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * ECDSA signature (raw r || s) over an already computed `hash` with the private scalar `scalar` (big-endian, the
 * curve's size), deterministic (RFC 6979). Curves: P-256, P-384, P-521 by OID. The scalar is the one secret this file
 * takes; it goes to constant-time crate code only.
 */
@Throws(ZkException::class)
public actual fun `cryptoEcdsaSign`(`curve`: kotlin.String, `scalar`: kotlin.ByteArray, `hash`: kotlin.ByteArray): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_ecdsa_sign(
            FfiConverterString.lower(`curve`),
            FfiConverterByteArray.lower(`scalar`),
            FfiConverterByteArray.lower(`hash`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * ECDSA over an already computed `hash`. `curve` is the named-curve OID (P-256, P-384, P-521, secp256k1,
 * brainpoolP256r1, brainpoolP384r1); `point` is a SEC 1 point (compressed or not); `signature` is raw r || s.
 */
@Throws(ZkException::class)
public actual fun `cryptoEcdsaVerify`(`curve`: kotlin.String, `point`: kotlin.ByteArray, `hash`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.Boolean {
    return FfiConverterBoolean.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_ecdsa_verify(
            FfiConverterString.lower(`curve`),
            FfiConverterByteArray.lower(`point`),
            FfiConverterByteArray.lower(`hash`),
            FfiConverterByteArray.lower(`signature`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Ed25519 (RFC 8032) with the strict checks: canonical encodings, no small-order key or R.
 */
@Throws(ZkException::class)
public actual fun `cryptoEd25519Verify`(`publicKey`: kotlin.ByteArray, `message`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.Boolean {
    return FfiConverterBoolean.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_ed25519_verify(
            FfiConverterByteArray.lower(`publicKey`),
            FfiConverterByteArray.lower(`message`),
            FfiConverterByteArray.lower(`signature`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * ML-DSA (FIPS 204) signature of `message`, pure with an empty context and deterministic, for parameter set `level`
 * 44, 65 or 87, with the key given by its 32-byte `seed` (RFC 9881's seed form; an expanded key alone is refused, as
 * decoding one unchecked can panic). With `sign` false, returns the encoded public key instead.
 */
@Throws(ZkException::class)
public actual fun `cryptoMlDsaSign`(`level`: kotlin.UInt, `seed`: kotlin.ByteArray, `message`: kotlin.ByteArray, `sign`: kotlin.Boolean): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_ml_dsa_sign(
            FfiConverterUInt.lower(`level`),
            FfiConverterByteArray.lower(`seed`),
            FfiConverterByteArray.lower(`message`),
            FfiConverterBoolean.lower(`sign`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * ML-DSA (FIPS 204), pure with an empty context, for parameter set `level` 44, 65 or 87. A key or signature of the
 * wrong length for the set is a signature that does not verify.
 */
@Throws(ZkException::class)
public actual fun `cryptoMlDsaVerify`(`level`: kotlin.UInt, `publicKey`: kotlin.ByteArray, `message`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.Boolean {
    return FfiConverterBoolean.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_ml_dsa_verify(
            FfiConverterUInt.lower(`level`),
            FfiConverterByteArray.lower(`publicKey`),
            FfiConverterByteArray.lower(`message`),
            FfiConverterByteArray.lower(`signature`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * RSASSA-PKCS1-v1_5 over an already computed `hash` made with `digest`; the DigestInfo NULL may be absent.
 */
@Throws(ZkException::class)
public actual fun `cryptoRsaPkcs1Verify`(`modulus`: kotlin.ByteArray, `exponent`: kotlin.ByteArray, `digest`: kotlin.String, `hash`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.Boolean {
    return FfiConverterBoolean.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_rsa_pkcs1_verify(
            FfiConverterByteArray.lower(`modulus`),
            FfiConverterByteArray.lower(`exponent`),
            FfiConverterString.lower(`digest`),
            FfiConverterByteArray.lower(`hash`),
            FfiConverterByteArray.lower(`signature`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * RSASSA-PSS over an already computed `hash`; MGF1 must use the same digest, trailer field 1.
 */
@Throws(ZkException::class)
public actual fun `cryptoRsaPssVerify`(`modulus`: kotlin.ByteArray, `exponent`: kotlin.ByteArray, `digest`: kotlin.String, `mgfDigest`: kotlin.String, `saltLength`: kotlin.UInt, `hash`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.Boolean {
    return FfiConverterBoolean.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_rsa_pss_verify(
            FfiConverterByteArray.lower(`modulus`),
            FfiConverterByteArray.lower(`exponent`),
            FfiConverterString.lower(`digest`),
            FfiConverterString.lower(`mgfDigest`),
            FfiConverterUInt.lower(`saltLength`),
            FfiConverterByteArray.lower(`hash`),
            FfiConverterByteArray.lower(`signature`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The uncompressed secp256k1 key that made `signature` (r || s || v, v 0/1 or 27/28) over the 32-byte `hash`, as
 * Ethereum's ecrecover; None when no key recovers.
 */
@Throws(ZkException::class)
public actual fun `cryptoSecp256k1Recover`(`hash`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.ByteArray? {
    return FfiConverterOptionalByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_secp256k1_recover(
            FfiConverterByteArray.lower(`hash`),
            FfiConverterByteArray.lower(`signature`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * SM2 signature (GB/T 32918.2, raw r || s) over the message itself with the private scalar `scalar` and the signer's
 * distinguishing identifier `id` (UTF-8), deterministic (RFC 6979 nonce).
 */
@Throws(ZkException::class)
public actual fun `cryptoSm2Sign`(`scalar`: kotlin.ByteArray, `id`: kotlin.ByteArray, `message`: kotlin.ByteArray): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_sm2_sign(
            FfiConverterByteArray.lower(`scalar`),
            FfiConverterByteArray.lower(`id`),
            FfiConverterByteArray.lower(`message`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * SM2 (GB/T 32918.2) over the message itself, with the signer's distinguishing identifier `id` (UTF-8).
 */
@Throws(ZkException::class)
public actual fun `cryptoSm2Verify`(`point`: kotlin.ByteArray, `id`: kotlin.ByteArray, `message`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.Boolean {
    return FfiConverterBoolean.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_crypto_sm2_verify(
            FfiConverterByteArray.lower(`point`),
            FfiConverterByteArray.lower(`id`),
            FfiConverterByteArray.lower(`message`),
            FfiConverterByteArray.lower(`signature`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Decompresses the gzip file `source` (every member) into `target`, which is created or truncated. Fails with
 * ResourceExhausted once more than `limit` bytes come out; the target is then left for the caller to delete.
 */
@Throws(ZkException::class)
public actual fun `fileGunzip`(`source`: kotlin.String, `target`: kotlin.String, `limit`: kotlin.ULong, `cancel`: ZkCancelToken): ZkGunzipResult {
    return FfiConverterTypeZkGunzipResult.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_file_gunzip(
            FfiConverterString.lower(`source`),
            FfiConverterString.lower(`target`),
            FfiConverterULong.lower(`limit`),
            FfiConverterTypeZkCancelToken.lower(`cancel`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Hex SHA-256 of a file, read in chunks.
 */
@Throws(ZkException::class)
public actual fun `fileSha256`(`path`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_file_sha256(
            FfiConverterString.lower(`path`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `generateSharedBlinds`(`documentsPath`: kotlin.String, `cancel`: ZkCancelToken): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_generate_shared_blinds(
            FfiConverterString.lower(`documentsPath`),
            FfiConverterTypeZkCancelToken.lower(`cancel`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Decodes a JPEG 2000 file (JP2) or bare codestream (J2K) into RGBA.
 */
@Throws(ZkException::class)
public actual fun `jpeg2000Decode`(`data`: kotlin.ByteArray): RgbaImage {
    return FfiConverterTypeRgbaImage.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_jpeg2000_decode(
            FfiConverterByteArray.lower(`data`),
            uniffiRustCallStatus,
        )
    })
}

public actual fun `nativeInfo`(): ZkNativeInfo {
    return FfiConverterTypeZkNativeInfo.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_native_info(
            uniffiRustCallStatus,
        )
    })
}

/**
 * Wallet side: blinds [query]; returns `beta` (keep it private) and `blinded_query`.
 */
@Throws(ZkException::class)
public actual fun `oprfBlind`(`query`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_oprf_blind(
            FfiConverterString.lower(`query`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Server side: answers `{"blinded_query": {x, y}}` with `pk`, `response_blinded`, `dlog_e` and `dlog_s`.
 */
@Throws(ZkException::class)
public actual fun `oprfEvaluate`(`secret`: kotlin.String, `requestJson`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_oprf_evaluate(
            FfiConverterString.lower(`secret`),
            FfiConverterString.lower(`requestJson`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Wallet side: `{query, beta, pk, response_blinded, dlog_e, dlog_s}` to the circuit's `oprf_proof` and `output`,
 * once the proof shows the server used the key behind `pk` (the caller checks `pk` is the project's key).
 */
@Throws(ZkException::class)
public actual fun `oprfFinalize`(`requestJson`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_oprf_finalize(
            FfiConverterString.lower(`requestJson`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The public key `{x, y, hash}` of the OPRF secret key [secret] (a nonzero BabyJubJub scalar); `hash` is the
 * `oprf_pk_hash` the disclosure circuits output for it.
 */
@Throws(ZkException::class)
public actual fun `oprfPublicKey`(`secret`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_oprf_public_key(
            FfiConverterString.lower(`secret`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The `oprf_pk_hash` (0x hex) of a public key `{"x", "y"}`, as a verifier compares it.
 */
@Throws(ZkException::class)
public actual fun `oprfPublicKeyHash`(`pkJson`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_oprf_public_key_hash(
            FfiConverterString.lower(`pkJson`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The certificates in one block (armored or binary), each with its binary public part.
 */
public actual fun `pgpCertificates`(`data`: kotlin.ByteArray): List<PgpCertFacts> {
    return FfiConverterSequenceTypePgpCertFacts.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_pgp_certificates(
            FfiConverterByteArray.lower(`data`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The certifications and certification revocations of `certificate`'s user IDs by the primary key of `issuer`
 * that verify; none when one of them cannot be checked here.
 */
public actual fun `pgpCertifications`(`certificate`: kotlin.ByteArray, `issuer`: kotlin.ByteArray): List<PgpCertificationFacts>? {
    return FfiConverterOptionalSequenceTypePgpCertificationFacts.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_pgp_certifications(
            FfiConverterByteArray.lower(`certificate`),
            FfiConverterByteArray.lower(`issuer`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Decrypts `message` with a session key a card recovered (`algorithm`, 0 for AES-256, and `key`). SEIPD v1 must
 * pass its MDC, SEIPD v2 and GnuPG's AEAD packet their tags; SED without integrity is refused.
 */
@Throws(ZkException::class)
public actual fun `pgpDecrypt`(`message`: kotlin.ByteArray, `algorithm`: kotlin.UByte, `key`: kotlin.ByteArray): PgpPlainFacts {
    return FfiConverterTypePgpPlainFacts.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_pgp_decrypt(
            FfiConverterByteArray.lower(`message`),
            FfiConverterUByte.lower(`algorithm`),
            FfiConverterByteArray.lower(`key`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Encrypts `data` to `recipients` with AES-256: SEIPD v1 with an MDC, or SEIPD v2 with OCB when any recipient key is
 * v6 (RFC 9580 5.1 forbids v3 PKESKs for v6 keys). `file_name` goes in the literal data, cut to 255 octets on a
 * character boundary. The result is binary.
 */
@Throws(ZkException::class)
public actual fun `pgpEncrypt`(`data`: kotlin.ByteArray, `fileName`: kotlin.String, `recipients`: List<PgpRecipientKey>): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_pgp_encrypt(
            FfiConverterByteArray.lower(`data`),
            FfiConverterString.lower(`fileName`),
            FfiConverterSequenceTypePgpRecipientKey.lower(`recipients`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The tag of the first packet of binary data when that packet parses.
 */
public actual fun `pgpFirstPacket`(`data`: kotlin.ByteArray): kotlin.UByte? {
    return FfiConverterOptionalUByte.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_pgp_first_packet(
            FfiConverterByteArray.lower(`data`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The literal data of an unencrypted message (plain or signed), or none when it has none.
 */
public actual fun `pgpLiteral`(`message`: kotlin.ByteArray): PgpPlainFacts? {
    return FfiConverterOptionalTypePgpPlainFacts.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_pgp_literal(
            FfiConverterByteArray.lower(`message`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * `old` and `update` (certificates of the same primary key) joined: every user ID, subkey and signature of both, so
 * that a newer copy that leaves out a revocation cannot remove it.
 */
@Throws(ZkException::class)
public actual fun `pgpMerge`(`old`: kotlin.ByteArray, `update`: kotlin.ByteArray): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_pgp_merge(
            FfiConverterByteArray.lower(`old`),
            FfiConverterByteArray.lower(`update`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Walks one block: signatures, literal data (through compression), certificates, encrypted messages.
 */
public actual fun `pgpRead`(`data`: kotlin.ByteArray): PgpFileFacts {
    return FfiConverterTypePgpFileFacts.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_pgp_read(
            FfiConverterByteArray.lower(`data`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Whether the signature (first signature packet of `signature`, armored or binary) by the key `fingerprint` of
 * `certificate` verifies over `content`; none for an algorithm or version the crate does not offer.
 */
public actual fun `pgpVerify`(`certificate`: kotlin.ByteArray, `fingerprint`: kotlin.ByteArray, `signature`: kotlin.ByteArray, `content`: kotlin.ByteArray): kotlin.Boolean? {
    return FfiConverterOptionalBoolean.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_pgp_verify(
            FfiConverterByteArray.lower(`certificate`),
            FfiConverterByteArray.lower(`fingerprint`),
            FfiConverterByteArray.lower(`signature`),
            FfiConverterByteArray.lower(`content`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Whether `signature` verifies over `data` with the key packet body `key_body` (a key read from a card); none when
 * rPGP cannot check it.
 */
public actual fun `pgpVerifyKeyBody`(`keyBody`: kotlin.ByteArray, `data`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.Boolean? {
    return FfiConverterOptionalBoolean.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_pgp_verify_key_body(
            FfiConverterByteArray.lower(`keyBody`),
            FfiConverterByteArray.lower(`data`),
            FfiConverterByteArray.lower(`signature`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `proveJwt`(`documentsPath`: kotlin.String, `cancel`: ZkCancelToken): OpenAcProofResult {
    return FfiConverterTypeOpenAcProofResult.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_prove_jwt(
            FfiConverterString.lower(`documentsPath`),
            FfiConverterTypeZkCancelToken.lower(`cancel`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `proveShow`(`documentsPath`: kotlin.String, `cancel`: ZkCancelToken): OpenAcProofResult {
    return FfiConverterTypeOpenAcProofResult.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_prove_show(
            FfiConverterString.lower(`documentsPath`),
            FfiConverterTypeZkCancelToken.lower(`cancel`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `readPublicSignals`(`documentsPath`: kotlin.String, `cancel`: ZkCancelToken): OpenAcPublicSignals {
    return FfiConverterTypeOpenAcPublicSignals.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_read_public_signals(
            FfiConverterString.lower(`documentsPath`),
            FfiConverterTypeZkCancelToken.lower(`cancel`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `reblindJwt`(`documentsPath`: kotlin.String, `cancel`: ZkCancelToken): OpenAcProofResult {
    return FfiConverterTypeOpenAcProofResult.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_reblind_jwt(
            FfiConverterString.lower(`documentsPath`),
            FfiConverterTypeZkCancelToken.lower(`cancel`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `reblindShow`(`documentsPath`: kotlin.String, `cancel`: ZkCancelToken): OpenAcProofResult {
    return FfiConverterTypeOpenAcProofResult.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_reblind_show(
            FfiConverterString.lower(`documentsPath`),
            FfiConverterTypeZkCancelToken.lower(`cancel`),
            uniffiRustCallStatus,
        )
    })
}

public actual fun `selfTest`(): kotlin.Boolean {
    return FfiConverterBoolean.lift(uniffiRustCall { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_self_test(
            uniffiRustCallStatus,
        )
    })
}

/**
 * Sends `request` to `host:port` over TLS and reads the response until the server closes or more than `max_recv`
 * bytes came. `extra_roots` (DER) are tried only when the platform's trust store refuses the site.
 */
@Throws(ZkException::class)
public actual fun `tlsFetch`(`host`: kotlin.String, `port`: kotlin.UShort, `request`: kotlin.ByteArray, `maxRecv`: kotlin.ULong, `extraRoots`: List<kotlin.ByteArray>, `timeoutMillis`: kotlin.ULong): TlsFetchResult {
    return FfiConverterTypeTlsFetchResult.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_tls_fetch(
            FfiConverterString.lower(`host`),
            FfiConverterUShort.lower(`port`),
            FfiConverterByteArray.lower(`request`),
            FfiConverterULong.lower(`maxRecv`),
            FfiConverterSequenceByteArray.lower(`extraRoots`),
            FfiConverterULong.lower(`timeoutMillis`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Verifies one zero-knowledge UltraHonk (Poseidon2) proof under `vk` and nothing else: whoever asks decides what the
 * public inputs mean. `legacy` uses the Barretenberg 5 library [zkpassport_legacy_backend] opened. False when the
 * proof does not verify or is malformed; an error when this build cannot tell.
 */
@Throws(ZkException::class)
public actual fun `ultrahonkVerify`(`legacy`: kotlin.Boolean, `vk`: kotlin.ByteArray, `proof`: kotlin.ByteArray, `publicInputs`: kotlin.ByteArray, `crsDir`: kotlin.String?): kotlin.Boolean {
    return FfiConverterBoolean.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_ultrahonk_verify(
            FfiConverterBoolean.lower(`legacy`),
            FfiConverterByteArray.lower(`vk`),
            FfiConverterByteArray.lower(`proof`),
            FfiConverterByteArray.lower(`publicInputs`),
            FfiConverterOptionalString.lower(`crsDir`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `verifyAgePresentation`(`documentsPath`: kotlin.String, `nonce`: kotlin.String, `claimName`: kotlin.String, `claimFormat`: kotlin.UByte, `cutoff`: kotlin.ULong, `expectedIssuerKeyX`: kotlin.String, `expectedIssuerKeyY`: kotlin.String, `cancel`: ZkCancelToken): kotlin.Boolean {
    return FfiConverterBoolean.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_verify_age_presentation(
            FfiConverterString.lower(`documentsPath`),
            FfiConverterString.lower(`nonce`),
            FfiConverterString.lower(`claimName`),
            FfiConverterUByte.lower(`claimFormat`),
            FfiConverterULong.lower(`cutoff`),
            FfiConverterString.lower(`expectedIssuerKeyX`),
            FfiConverterString.lower(`expectedIssuerKeyY`),
            FfiConverterTypeZkCancelToken.lower(`cancel`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The event stream (see diw-libxml2/csrc/diw_xml.c) of the UTF-8 XML document `text`; its encoding declaration is
 * ignored, external DTDs and entities are never loaded. Errors: `invalid: <message>` for a document that is not
 * well-formed namespace-aware XML or exceeds libxml2's limits, `too_large` over 2 GiB.
 */
@Throws(ZkException::class)
public actual fun `xmlParse`(`text`: kotlin.ByteArray): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_xml_parse(
            FfiConverterByteArray.lower(`text`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The certificate registry root a packaged certificates file hashes to, and its CSCA keys by country, as JSON.
 */
@Throws(ZkException::class)
public actual fun `zkpassportCertificates`(`packageJson`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpassport_certificates(
            FfiConverterString.lower(`packageJson`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The circuit registry root a manifest hashes to; fails when it differs from the declared root.
 */
@Throws(ZkException::class)
public actual fun `zkpassportCircuitRoot`(`manifestJson`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpassport_circuit_root(
            FfiConverterString.lower(`manifestJson`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The verification key hashes of this project's FaceMatch circuits: `{"version", "circuits": {name: hash}}`.
 */
@Throws(ZkException::class)
public actual fun `zkpassportFacematchCircuits`(): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpassport_facematch_circuits(
            uniffiRustCallStatus,
        )
    })
}

/**
 * The inputs of a FaceMatch circuit for a document. The request carries `kind` (`self`, `keyattest` or `platform`), the
 * document and service fields of the proof session (`sod`, `dg1`, `dg2`, `salt`, `service_scope`,
 * `service_subscope`, `current_date_timestamp`), `mode` and `app_id`; for `keyattest` also `chain` (base64 DER,
 * leaf first), `client_data`, `signature` and `signer_digest`; for `platform` the chain, `client_data` and
 * `signature`, and `integrity_payload`, `integrity_signature` and `integrity_key`. The answer names the circuit (and holds the
 * self-declared one), its `inputs`, the `committed` inputs and the commitment per `environments`.
 */
@Throws(ZkException::class)
public actual fun `zkpassportFacematchInputs`(`requestJson`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpassport_facematch_inputs(
            FfiConverterString.lower(`requestJson`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The Play Integrity nonce for a signed statement: the request carries `client_data` and `signature` (base64, the
 * signature DER as the keystore makes it); the answer `nonce`, for a classic integrity request.
 */
@Throws(ZkException::class)
public actual fun `zkpassportFacematchNonce`(`requestJson`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpassport_facematch_nonce(
            FfiConverterString.lower(`requestJson`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The statement of a face comparison for the keystore key to sign. The request carries `sod` and optionally
 * `dg2` (base64), `app_version`, `mode` (`regular` or `strict`), the reference `embedding`, and the `cosine`
 * score and `threshold` as integers; the answer `clientData` and the 32 bytes `toSign` (base64).
 */
@Throws(ZkException::class)
public actual fun `zkpassportFacematchStatement`(`requestJson`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpassport_facematch_statement(
            FfiConverterString.lower(`requestJson`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Version, circuit names, certificate registry root and proof date of a JSON array of proofs.
 */
@Throws(ZkException::class)
public actual fun `zkpassportInspect`(`proofsJson`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpassport_inspect(
            FfiConverterString.lower(`proofsJson`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The hash a verifier pins for a Play Integrity verification key: `key` is the point as base64 of x and y (64
 * bytes); the answer is the field's hex, as the platform FaceMatch kind's `integrityKeyHash`. Needs only the
 * light `oprf` feature, so servers on the compatible library can publish it.
 */
@Throws(ZkException::class)
public actual fun `zkpassportIntegrityKeyHash`(`key`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpassport_integrity_key_hash(
            FfiConverterString.lower(`key`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Opens the Barretenberg 5 library at [library] (a path, or a name the platform loader already loaded) for
 * [zkpassport_verify_legacy]; returns its Barretenberg revision. Later calls return the library opened first.
 */
@Throws(ZkException::class)
public actual fun `zkpassportLegacyBackend`(`library`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpassport_legacy_backend(
            FfiConverterString.lower(`library`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Every check of [zkpassport_verify] except the proofs themselves, for a host without Barretenberg:
 * `{"whenProven": result, "proofs": [{"name", "vk", "proof", "publicInputs"}]}` (base64). `whenProven` is what
 * [zkpassport_verify] answers once every listed proof verifies under its key; the list is empty when a check failed.
 */
@Throws(ZkException::class)
public actual fun `zkpassportPlan`(`requestJson`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpassport_plan(
            FfiConverterString.lower(`requestJson`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Proves one `prove` command of [ZkPassportProofSession] with the full CRS in `crs_dir`. The key this
 * Barretenberg derives from the command's packaged circuit must hash to `vkey_hash`, the circuit's leaf in a
 * manifest already checked against the circuit registry, before the circuit runs on the chip data: a circuit the
 * registry does not list could make private data public. Circuits keyed by another Barretenberg fail here too.
 * Returns JSON with `proof` (hex of public inputs then proof, as the driver and the bridge expect) and `vkey`.
 */
@Throws(ZkException::class)
public actual fun `zkpassportProve`(`commandJson`: kotlin.String, `vkeyHash`: kotlin.String, `crsDir`: kotlin.String, `cancel`: ZkCancelToken): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpassport_prove(
            FfiConverterString.lower(`commandJson`),
            FfiConverterString.lower(`vkeyHash`),
            FfiConverterString.lower(`crsDir`),
            FfiConverterTypeZkCancelToken.lower(`cancel`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Checks a bundle and verifies every proof with Barretenberg. `crs_dir` is the zkPDF asset directory when
 * its full CRS is installed, so proving keeps working afterwards; without it only the two CRS points
 * verification needs are loaded. The JSON result carries `verified` and the error codes.
 */
@Throws(ZkException::class)
public actual fun `zkpassportVerify`(`requestJson`: kotlin.String, `crsDir`: kotlin.String?): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpassport_verify(
            FfiConverterString.lower(`requestJson`),
            FfiConverterOptionalString.lower(`crsDir`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * [zkpassport_verify] for bundles of circuit versions before 0.22.0, with the Barretenberg 5 library that
 * [zkpassport_legacy_backend] opened. Every check other than the proofs themselves is the same.
 */
@Throws(ZkException::class)
public actual fun `zkpassportVerifyLegacy`(`requestJson`: kotlin.String): kotlin.String {
    return FfiConverterString.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpassport_verify_legacy(
            FfiConverterString.lower(`requestJson`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `zkpdfCheck`(`input`: ZkPdfProveInput): ZkPdfPlan {
    return FfiConverterTypeZkPdfPlan.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpdf_check(
            FfiConverterTypeZkPdfProveInput.lower(`input`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * Everything [zkpdf_verify] checks except the proofs themselves, without Barretenberg or its files: the bundle's
 * shape and its public inputs against the statement. The bundle holds only when every segment's proof also
 * verifies under its circuit's pinned key, which the caller has checked elsewhere ([ultrahonk_verify]).
 */
@Throws(ZkException::class)
public actual fun `zkpdfPolicy`(`spec`: ZkPdfVerifierSpec, `bundle`: ZkPdfBundle): ZkPdfVerified {
    return FfiConverterTypeZkPdfVerified.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpdf_policy(
            FfiConverterTypeZkPdfVerifierSpec.lower(`spec`),
            FfiConverterTypeZkPdfBundle.lower(`bundle`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `zkpdfProve`(`input`: ZkPdfProveInput, `cancel`: ZkCancelToken, `progress`: ZkProgress): ZkPdfProveOutput {
    return FfiConverterTypeZkPdfProveOutput.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpdf_prove(
            FfiConverterTypeZkPdfProveInput.lower(`input`),
            FfiConverterTypeZkCancelToken.lower(`cancel`),
            FfiConverterTypeZkProgress.lower(`progress`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `zkpdfVerify`(`spec`: ZkPdfVerifierSpec, `bundle`: ZkPdfBundle, `assetsDir`: kotlin.String): ZkPdfVerified {
    return FfiConverterTypeZkPdfVerified.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zkpdf_verify(
            FfiConverterTypeZkPdfVerifierSpec.lower(`spec`),
            FfiConverterTypeZkPdfBundle.lower(`bundle`),
            FfiConverterString.lower(`assetsDir`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `zktlsProve`(`channel`: ZkTlsChannel, `request`: ZkTlsRequest, `choose`: ZkTlsRevealChooser, `cancel`: ZkCancelToken, `requestHash`: kotlin.ByteArray, `verifierStaticPublic`: kotlin.ByteArray, `extraRootsDer`: List<kotlin.ByteArray>): ZkTlsTranscript {
    return FfiConverterTypeZkTlsTranscript.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zktls_prove(
            FfiConverterTypeZkTlsChannel.lower(`channel`),
            FfiConverterTypeZkTlsRequest.lower(`request`),
            FfiConverterTypeZkTlsRevealChooser.lower(`choose`),
            FfiConverterTypeZkCancelToken.lower(`cancel`),
            FfiConverterByteArray.lower(`requestHash`),
            FfiConverterByteArray.lower(`verifierStaticPublic`),
            FfiConverterSequenceByteArray.lower(`extraRootsDer`),
            uniffiRustCallStatus,
        )
    })
}

@Throws(ZkException::class)
public actual fun `zktlsVerify`(`channel`: ZkTlsChannel, `expectedHost`: kotlin.String, `port`: kotlin.UShort, `maxSent`: kotlin.UInt, `maxRecv`: kotlin.UInt, `mode`: kotlin.String, `cancel`: ZkCancelToken, `requestHash`: kotlin.ByteArray, `verifierStaticPrivate`: kotlin.ByteArray, `extraRootsDer`: List<kotlin.ByteArray>, `issuer`: ZkTlsReceiptIssuer): ZkTlsVerified {
    return FfiConverterTypeZkTlsVerified.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zktls_verify(
            FfiConverterTypeZkTlsChannel.lower(`channel`),
            FfiConverterString.lower(`expectedHost`),
            FfiConverterUShort.lower(`port`),
            FfiConverterUInt.lower(`maxSent`),
            FfiConverterUInt.lower(`maxRecv`),
            FfiConverterString.lower(`mode`),
            FfiConverterTypeZkCancelToken.lower(`cancel`),
            FfiConverterByteArray.lower(`requestHash`),
            FfiConverterByteArray.lower(`verifierStaticPrivate`),
            FfiConverterSequenceByteArray.lower(`extraRootsDer`),
            FfiConverterTypeZkTlsReceiptIssuer.lower(`issuer`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * zlib (RFC 1950) compression of `data` at the default level, as java.util.zip.Deflater writes it.
 */
@Throws(ZkException::class)
public actual fun `zlibCompress`(`data`: kotlin.ByteArray): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zlib_compress(
            FfiConverterByteArray.lower(`data`),
            uniffiRustCallStatus,
        )
    })
}

/**
 * The zlib stream `data` decompressed, or a gzip one (it starts 1f 8b; members are joined); more than `limit` bytes
 * is ResourceExhausted "too_large", a stream that stops early or is damaged is InvalidInput "truncated".
 */
@Throws(ZkException::class)
public actual fun `zlibDecompress`(`data`: kotlin.ByteArray, `limit`: kotlin.ULong): kotlin.ByteArray {
    return FfiConverterByteArray.lift(uniffiRustCallWithError(ZkExceptionErrorHandler) { uniffiRustCallStatus ->
        UniffiLib.uniffi_diw_zk_fn_func_zlib_decompress(
            FfiConverterByteArray.lower(`data`),
            FfiConverterULong.lower(`limit`),
            uniffiRustCallStatus,
        )
    })
}


// Async support