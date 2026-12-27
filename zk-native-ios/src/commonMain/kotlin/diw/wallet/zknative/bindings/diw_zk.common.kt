

@file:Suppress("RemoveRedundantBackticks")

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

public class InternalException(message: String) : kotlin.Exception(message)

// Public interface members begin here.


// Interface implemented by anything that can contain an object reference.
//
// Such types expose a `destroy()` method that must be called to cleanly
// dispose of the contained objects. Failure to call this method may result
// in memory leaks.
//
// The easiest way to ensure this method is called is to use the `.use`
// helper method to execute a block and destroy the object at the end.
@OptIn(ExperimentalStdlibApi::class)
public interface Disposable : AutoCloseable {
    public fun destroy()
    override fun close(): Unit = destroy()
    public companion object {
        internal fun destroy(vararg args: Any?) {
            for (arg in args) {
                when (arg) {
                    is Disposable -> arg.destroy()
                    is ArrayList<*> -> {
                        for (idx in arg.indices) {
                            val element = arg[idx]
                            if (element is Disposable) {
                                element.destroy()
                            }
                        }
                    }
                    is Map<*, *> -> {
                        for (element in arg.values) {
                            if (element is Disposable) {
                                element.destroy()
                            }
                        }
                    }
                    is Array<*> -> {
                        for (element in arg) {
                            if (element is Disposable) {
                                element.destroy()
                            }
                        }
                    }
                    is Iterable<*> -> {
                        for (element in arg) {
                            if (element is Disposable) {
                                element.destroy()
                            }
                        }
                    }
                }
            }
        }
    }
}

@OptIn(kotlin.contracts.ExperimentalContracts::class)
public inline fun <T : Disposable?, R> T.use(block: (T) -> R): R {
    kotlin.contracts.contract {
        callsInPlace(block, kotlin.contracts.InvocationKind.EXACTLY_ONCE)
    }
    return try {
        block(this)
    } finally {
        try {
            // N.B. our implementation is on the nullable type `Disposable?`.
            this?.destroy()
        } catch (e: Throwable) {
            // swallow
        }
    }
}

/** Used to instantiate an interface without an actual pointer, for fakes in tests, mostly. */
public object NoPointer



















/**
 * A GATT central on the computer's first Bluetooth adapter.
 */
public interface BleCentralInterface {
    
    /**
     * Connects to the selected peripheral and starts collecting its notifications and disconnection.
     */
    @Throws(ZkException::class)
    public fun `connect`(`timeoutMs`: kotlin.UInt)
    
    public fun `disconnect`()
    
    /**
     * Discovers the services and lists every characteristic.
     */
    @Throws(ZkException::class)
    public fun `discover`(`timeoutMs`: kotlin.UInt): List<BleCharacteristicInfo>
    
    public fun `isConnected`(): kotlin.Boolean
    
    /**
     * The ATT MTU of the connection (23 when the stack does not say).
     */
    public fun `mtu`(): kotlin.UShort
    
    /**
     * The next notification or the disconnection, waiting at most `timeout_ms`; none when nothing came.
     */
    public fun `nextEvent`(`timeoutMs`: kotlin.UInt): BleEvent?
    
    @Throws(ZkException::class)
    public fun `read`(`service`: kotlin.String, `characteristic`: kotlin.String, `timeoutMs`: kotlin.UInt): kotlin.ByteArray
    
    /**
     * Scans (continuing an earlier scan) until a peripheral advertising `service` is seen, for at most `timeout_ms`;
     * true when one was found and is now the selected peripheral.
     */
    @Throws(ZkException::class)
    public fun `scan`(`service`: kotlin.String, `timeoutMs`: kotlin.UInt): kotlin.Boolean
    
    public fun `state`(): BleAdapterState
    
    public fun `stopScan`()
    
    /**
     * Enables notifications (or indications) of the characteristic.
     */
    @Throws(ZkException::class)
    public fun `subscribe`(`service`: kotlin.String, `characteristic`: kotlin.String, `timeoutMs`: kotlin.UInt)
    
    @Throws(ZkException::class)
    public fun `write`(`service`: kotlin.String, `characteristic`: kotlin.String, `value`: kotlin.ByteArray, `withResponse`: kotlin.Boolean, `timeoutMs`: kotlin.UInt)
    
    public companion object
}


/**
 * A GATT central on the computer's first Bluetooth adapter.
 */
public expect open class BleCentral: Disposable, BleCentralInterface {
    /**
     * This constructor can be used to instantiate a fake object. Only used for tests. Any
     * attempt to actually use an object constructed this way will fail as there is no
     * connected Rust object.
     */
    @Suppress("ConvertSecondaryConstructorToPrimary")
    public constructor(noPointer: NoPointer)

    

    override fun destroy()
    override fun close()

    
    /**
     * Connects to the selected peripheral and starts collecting its notifications and disconnection.
     */
    @Throws(ZkException::class)
    public override fun `connect`(`timeoutMs`: kotlin.UInt)
    
    public override fun `disconnect`()
    
    /**
     * Discovers the services and lists every characteristic.
     */
    @Throws(ZkException::class)
    public override fun `discover`(`timeoutMs`: kotlin.UInt): List<BleCharacteristicInfo>
    
    public override fun `isConnected`(): kotlin.Boolean
    
    /**
     * The ATT MTU of the connection (23 when the stack does not say).
     */
    public override fun `mtu`(): kotlin.UShort
    
    /**
     * The next notification or the disconnection, waiting at most `timeout_ms`; none when nothing came.
     */
    public override fun `nextEvent`(`timeoutMs`: kotlin.UInt): BleEvent?
    
    @Throws(ZkException::class)
    public override fun `read`(`service`: kotlin.String, `characteristic`: kotlin.String, `timeoutMs`: kotlin.UInt): kotlin.ByteArray
    
    /**
     * Scans (continuing an earlier scan) until a peripheral advertising `service` is seen, for at most `timeout_ms`;
     * true when one was found and is now the selected peripheral.
     */
    @Throws(ZkException::class)
    public override fun `scan`(`service`: kotlin.String, `timeoutMs`: kotlin.UInt): kotlin.Boolean
    
    public override fun `state`(): BleAdapterState
    
    public override fun `stopScan`()
    
    /**
     * Enables notifications (or indications) of the characteristic.
     */
    @Throws(ZkException::class)
    public override fun `subscribe`(`service`: kotlin.String, `characteristic`: kotlin.String, `timeoutMs`: kotlin.UInt)
    
    @Throws(ZkException::class)
    public override fun `write`(`service`: kotlin.String, `characteristic`: kotlin.String, `value`: kotlin.ByteArray, `withResponse`: kotlin.Boolean, `timeoutMs`: kotlin.UInt)
    

    
    public companion object
}




/**
 * An open camera, streaming until closed.
 */
public interface CameraStreamInterface {
    
    /**
     * The next frame not handed out yet, waiting at most `timeout_ms`.
     */
    @Throws(ZkException::class)
    public fun `frame`(`timeoutMs`: kotlin.UInt): CameraFrame
    
    /**
     * Stops the stream and releases the camera; later calls to `frame` fail.
     */
    public fun `stop`()
    
    public companion object
}


/**
 * An open camera, streaming until closed.
 */
public expect open class CameraStream: Disposable, CameraStreamInterface {
    /**
     * This constructor can be used to instantiate a fake object. Only used for tests. Any
     * attempt to actually use an object constructed this way will fail as there is no
     * connected Rust object.
     */
    @Suppress("ConvertSecondaryConstructorToPrimary")
    public constructor(noPointer: NoPointer)

    

    override fun destroy()
    override fun close()

    
    /**
     * The next frame not handed out yet, waiting at most `timeout_ms`.
     */
    @Throws(ZkException::class)
    public override fun `frame`(`timeoutMs`: kotlin.UInt): CameraFrame
    
    /**
     * Stops the stream and releases the camera; later calls to `frame` fail.
     */
    public override fun `stop`()
    

    
    public companion object
}




public interface ZkCancelTokenInterface {
    
    public fun `cancel`()
    
    public companion object
}


public expect open class ZkCancelToken: Disposable, ZkCancelTokenInterface {
    /**
     * This constructor can be used to instantiate a fake object. Only used for tests. Any
     * attempt to actually use an object constructed this way will fail as there is no
     * connected Rust object.
     */
    public constructor(noPointer: NoPointer)

    
    public constructor()

    override fun destroy()
    override fun close()

    
    public override fun `cancel`()
    

    
    public companion object
}




/**
 * zkPassport's proving pipeline (Z3), sequenced by its own sans-IO driver: `next` returns the command as JSON
 * (`fetch`, `prove`, `bridge_send`, `done`, `error` or `await`) and `provide` feeds back a fetched body or, for
 * `prove`, the hex of public inputs and proof that [zkpassport_prove] returns. The config carries the request
 * (`query`, `service_scope`, `chain_id`, `circuit_version`, `certificates_root`, ...) and the chip files.
 */
public interface ZkPassportProofSessionInterface {
    
    /**
     * The next command as JSON.
     */
    public fun `next`(): kotlin.String
    
    /**
     * Feeds back the result of the command named [id]. Input generation runs here once the certificates and the
     * manifest are both in, so the call runs on a worker with a large stack.
     */
    @Throws(ZkException::class)
    public fun `provide`(`id`: kotlin.String, `data`: kotlin.String)
    
    public companion object
}


/**
 * zkPassport's proving pipeline (Z3), sequenced by its own sans-IO driver: `next` returns the command as JSON
 * (`fetch`, `prove`, `bridge_send`, `done`, `error` or `await`) and `provide` feeds back a fetched body or, for
 * `prove`, the hex of public inputs and proof that [zkpassport_prove] returns. The config carries the request
 * (`query`, `service_scope`, `chain_id`, `circuit_version`, `certificates_root`, ...) and the chip files.
 */
public expect open class ZkPassportProofSession: Disposable, ZkPassportProofSessionInterface {
    /**
     * This constructor can be used to instantiate a fake object. Only used for tests. Any
     * attempt to actually use an object constructed this way will fail as there is no
     * connected Rust object.
     */
    public constructor(noPointer: NoPointer)

    
    public constructor(`configJson`: kotlin.String)

    override fun destroy()
    override fun close()

    
    /**
     * The next command as JSON.
     */
    public override fun `next`(): kotlin.String
    
    /**
     * Feeds back the result of the command named [id]. Input generation runs here once the certificates and the
     * manifest are both in, so the call runs on a worker with a large stack.
     */
    @Throws(ZkException::class)
    public override fun `provide`(`id`: kotlin.String, `data`: kotlin.String)
    

    
    public companion object
}





public data class AgePrepareInput (
    var `claimName`: kotlin.String, 
    var `claimFormat`: kotlin.UByte
) {
    public companion object
}




public data class BbsCommitment (
    var `commitmentWithProof`: kotlin.ByteArray, 
    var `secretProverBlind`: kotlin.ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as BbsCommitment
        if (!`commitmentWithProof`.contentEquals(other.`commitmentWithProof`)) return false
        if (!`secretProverBlind`.contentEquals(other.`secretProverBlind`)) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `commitmentWithProof`.contentHashCode()
        result = 31 * result + `secretProverBlind`.contentHashCode()
        return result
    }
    public companion object
}




public data class BbsKeyPair (
    var `secretKey`: kotlin.ByteArray, 
    var `publicKey`: kotlin.ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as BbsKeyPair
        if (!`secretKey`.contentEquals(other.`secretKey`)) return false
        if (!`publicKey`.contentEquals(other.`publicKey`)) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `secretKey`.contentHashCode()
        result = 31 * result + `publicKey`.contentHashCode()
        return result
    }
    public companion object
}




public data class BbsNymProof (
    var `proof`: kotlin.ByteArray, 
    var `pseudonym`: kotlin.ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as BbsNymProof
        if (!`proof`.contentEquals(other.`proof`)) return false
        if (!`pseudonym`.contentEquals(other.`pseudonym`)) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `proof`.contentHashCode()
        result = 31 * result + `pseudonym`.contentHashCode()
        return result
    }
    public companion object
}



/**
 * One characteristic of the connected peripheral. `properties` holds btleplug's flags: 0x02 read, 0x04 write
 * without response, 0x08 write, 0x10 notify, 0x20 indicate.
 */

public data class BleCharacteristicInfo (
    var `service`: kotlin.String, 
    var `uuid`: kotlin.String, 
    var `properties`: kotlin.UByte
) {
    public companion object
}




public data class C2paFetchOptions (
    /**
     * The most decoded bytes.
     */
    var `maxBytes`: kotlin.ULong, 
    /**
     * One deadline for the whole operation, redirects included.
     */
    var `deadlineMillis`: kotlin.ULong, 
    var `maxRedirects`: kotlin.UInt, 
    /**
     * Addresses the operator permits although the policy refuses them (an enterprise network), as IP literals.
     */
    var `allow`: List<kotlin.String>, 
    /**
     * For tests: DER certificates trusted instead of the platform's trust store.
     */
    var `roots`: List<kotlin.ByteArray>, 
    /**
     * For tests: `host=address` pairs answered instead of the system resolver.
     */
    var `resolve`: List<kotlin.String>
) {
    public companion object
}




public data class C2paFetchResult (
    var `body`: kotlin.ByteArray, 
    var `contentType`: kotlin.String?
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as C2paFetchResult
        if (!`body`.contentEquals(other.`body`)) return false
        if (`contentType` != other.`contentType`) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `body`.contentHashCode()
        result = 31 * result + (`contentType`?.hashCode() ?: 0)
        return result
    }
    public companion object
}



/**
 * One frame: `rgba` holds `width` x `height` pixels, four bytes each, row by row from the top left.
 */

public data class CameraFrame (
    var `width`: kotlin.UInt, 
    var `height`: kotlin.UInt, 
    var `rgba`: kotlin.ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as CameraFrame
        if (`width` != other.`width`) return false
        if (`height` != other.`height`) return false
        if (!`rgba`.contentEquals(other.`rgba`)) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `width`.hashCode()
        result = 31 * result + `height`.hashCode()
        result = 31 * result + `rgba`.contentHashCode()
        return result
    }
    public companion object
}



/**
 * One camera of the computer.
 */

public data class CameraInfo (
    var `index`: kotlin.UInt, 
    var `name`: kotlin.String
) {
    public companion object
}




public data class OpenAcProofResult (
    var `prepMs`: kotlin.ULong, 
    var `proveMs`: kotlin.ULong, 
    var `totalMs`: kotlin.ULong, 
    var `proofSizeBytes`: kotlin.ULong, 
    var `commWShared`: kotlin.String
) {
    public companion object
}




public data class OpenAcPublicSignals (
    var `prepare`: List<kotlin.String>, 
    var `show`: List<kotlin.String>
) {
    public companion object
}



/**
 * A transferable public key: its keys, user IDs and the binary public certificate.
 */

public data class PgpCertFacts (
    var `keys`: List<PgpKeyFacts>, 
    var `userIds`: List<kotlin.String>, 
    var `hadSecret`: kotlin.Boolean, 
    var `encoded`: kotlin.ByteArray, 
    /**
     * Every self-signature could be checked; false when one needs what rPGP does not offer.
     */
    var `complete`: kotlin.Boolean
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as PgpCertFacts
        if (`keys` != other.`keys`) return false
        if (`userIds` != other.`userIds`) return false
        if (`hadSecret` != other.`hadSecret`) return false
        if (!`encoded`.contentEquals(other.`encoded`)) return false
        if (`complete` != other.`complete`) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `keys`.hashCode()
        result = 31 * result + `userIds`.hashCode()
        result = 31 * result + `hadSecret`.hashCode()
        result = 31 * result + `encoded`.contentHashCode()
        result = 31 * result + `complete`.hashCode()
        return result
    }
    public companion object
}



/**
 * A certification of one of a certificate's user IDs (index among the user ID packets) by another key that
 * verifies: a certification (0x10 to 0x13) or a certification revocation (0x30).
 */

public data class PgpCertificationFacts (
    var `userIndex`: kotlin.UInt, 
    var `sigType`: kotlin.UByte, 
    var `created`: kotlin.Long, 
    var `expiration`: kotlin.Long
) {
    public companion object
}



/**
 * What one block of OpenPGP data holds. `protection`: 0 none found, 1 SED (no integrity), 2 SEIPD v1,
 * 3 SEIPD v2, 4 GnuPG AEAD.
 */

public data class PgpFileFacts (
    var `signatures`: List<PgpSigFacts>, 
    var `certificates`: List<PgpCertFacts>, 
    var `secret`: kotlin.Boolean, 
    var `literal`: kotlin.ByteArray?, 
    var `literalName`: kotlin.String?, 
    var `onePass`: kotlin.Boolean, 
    var `encrypted`: kotlin.Boolean, 
    var `recipients`: List<PgpRecipientFacts>, 
    var `protection`: kotlin.UByte
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as PgpFileFacts
        if (`signatures` != other.`signatures`) return false
        if (`certificates` != other.`certificates`) return false
        if (`secret` != other.`secret`) return false
        if (`literal` != null) {
            if (other.`literal` == null) return false
            if (!`literal`.contentEquals(other.`literal`)) return false
        }
        if (`literalName` != other.`literalName`) return false
        if (`onePass` != other.`onePass`) return false
        if (`encrypted` != other.`encrypted`) return false
        if (`recipients` != other.`recipients`) return false
        if (`protection` != other.`protection`) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `signatures`.hashCode()
        result = 31 * result + `certificates`.hashCode()
        result = 31 * result + `secret`.hashCode()
        result = 31 * result + (`literal`?.contentHashCode() ?: 0)
        result = 31 * result + (`literalName`?.hashCode() ?: 0)
        result = 31 * result + `onePass`.hashCode()
        result = 31 * result + `encrypted`.hashCode()
        result = 31 * result + `recipients`.hashCode()
        result = 31 * result + `protection`.hashCode()
        return result
    }
    public companion object
}



/**
 * One key of a certificate. Times are epoch seconds.
 */

public data class PgpKeyFacts (
    var `fingerprint`: kotlin.ByteArray, 
    var `keyId`: kotlin.ByteArray, 
    var `version`: kotlin.UByte, 
    /**
     * The public key packet body.
     */
    var `body`: kotlin.ByteArray, 
    var `algorithm`: kotlin.UByte, 
    /**
     * Size of RSA, DSA and ElGamal keys.
     */
    var `bits`: kotlin.UInt, 
    /**
     * Curve OID (dotted) of ECDSA, ECDH and legacy EdDSA keys.
     */
    var `curve`: kotlin.String?, 
    var `created`: kotlin.Long, 
    /**
     * Seconds the key is valid after its creation, 0 for no limit.
     */
    var `validSeconds`: kotlin.Long, 
    var `primary`: kotlin.Boolean, 
    /**
     * The primary key, or a subkey with a binding signature that verifies.
     */
    var `bound`: kotlin.Boolean, 
    /**
     * Key flags (first two octets) of the primary key's self-signatures or of the subkey's binding; 0 when none.
     */
    var `flags`: kotlin.UInt, 
    /**
     * A revocation that verifies: its creation time and reason code (none when it gives no reason).
     */
    var `revoked`: kotlin.Boolean, 
    var `revokedAt`: kotlin.Long, 
    var `revocationReason`: kotlin.UByte?
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as PgpKeyFacts
        if (!`fingerprint`.contentEquals(other.`fingerprint`)) return false
        if (!`keyId`.contentEquals(other.`keyId`)) return false
        if (`version` != other.`version`) return false
        if (!`body`.contentEquals(other.`body`)) return false
        if (`algorithm` != other.`algorithm`) return false
        if (`bits` != other.`bits`) return false
        if (`curve` != other.`curve`) return false
        if (`created` != other.`created`) return false
        if (`validSeconds` != other.`validSeconds`) return false
        if (`primary` != other.`primary`) return false
        if (`bound` != other.`bound`) return false
        if (`flags` != other.`flags`) return false
        if (`revoked` != other.`revoked`) return false
        if (`revokedAt` != other.`revokedAt`) return false
        if (`revocationReason` != other.`revocationReason`) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `fingerprint`.contentHashCode()
        result = 31 * result + `keyId`.contentHashCode()
        result = 31 * result + `version`.hashCode()
        result = 31 * result + `body`.contentHashCode()
        result = 31 * result + `algorithm`.hashCode()
        result = 31 * result + `bits`.hashCode()
        result = 31 * result + (`curve`?.hashCode() ?: 0)
        result = 31 * result + `created`.hashCode()
        result = 31 * result + `validSeconds`.hashCode()
        result = 31 * result + `primary`.hashCode()
        result = 31 * result + `bound`.hashCode()
        result = 31 * result + `flags`.hashCode()
        result = 31 * result + `revoked`.hashCode()
        result = 31 * result + `revokedAt`.hashCode()
        result = 31 * result + (`revocationReason`?.hashCode() ?: 0)
        return result
    }
    public companion object
}



/**
 * The content of a message: literal data and the signatures that were inside, as a detached signature.
 */

public data class PgpPlainFacts (
    var `fileName`: kotlin.String?, 
    var `data`: kotlin.ByteArray, 
    var `signatures`: kotlin.ByteArray?
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as PgpPlainFacts
        if (`fileName` != other.`fileName`) return false
        if (!`data`.contentEquals(other.`data`)) return false
        if (`signatures` != null) {
            if (other.`signatures` == null) return false
            if (!`signatures`.contentEquals(other.`signatures`)) return false
        }

        return true
    }
    override fun hashCode(): Int {
        var result = (`fileName`?.hashCode() ?: 0)
        result = 31 * result + `data`.contentHashCode()
        result = 31 * result + (`signatures`?.contentHashCode() ?: 0)
        return result
    }
    public companion object
}



/**
 * A recipient of an encrypted message: a key (key ID or fingerprint, zeros when hidden) or a passphrase.
 */

public data class PgpRecipientFacts (
    var `key`: kotlin.ByteArray, 
    var `algorithm`: kotlin.UByte, 
    var `passphrase`: kotlin.Boolean, 
    var `skeskVersion`: kotlin.UByte
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as PgpRecipientFacts
        if (!`key`.contentEquals(other.`key`)) return false
        if (`algorithm` != other.`algorithm`) return false
        if (`passphrase` != other.`passphrase`) return false
        if (`skeskVersion` != other.`skeskVersion`) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `key`.contentHashCode()
        result = 31 * result + `algorithm`.hashCode()
        result = 31 * result + `passphrase`.hashCode()
        result = 31 * result + `skeskVersion`.hashCode()
        return result
    }
    public companion object
}



/**
 * A key to encrypt to: the certificate and the fingerprint of the chosen key in it.
 */

public data class PgpRecipientKey (
    var `certificate`: kotlin.ByteArray, 
    var `fingerprint`: kotlin.ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as PgpRecipientKey
        if (!`certificate`.contentEquals(other.`certificate`)) return false
        if (!`fingerprint`.contentEquals(other.`fingerprint`)) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `certificate`.contentHashCode()
        result = 31 * result + `fingerprint`.contentHashCode()
        return result
    }
    public companion object
}



/**
 * A signature packet and the fields the wallet shows or matches keys with. Expiration 0 is none.
 */

public data class PgpSigFacts (
    var `packet`: kotlin.ByteArray, 
    var `version`: kotlin.UByte, 
    var `sigType`: kotlin.UByte, 
    var `created`: kotlin.Long, 
    var `expiration`: kotlin.Long, 
    var `hashAlgorithm`: kotlin.UByte, 
    var `keyAlgorithm`: kotlin.UByte, 
    var `issuerFingerprints`: List<kotlin.ByteArray>, 
    var `issuerKeyIds`: List<kotlin.ByteArray>
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as PgpSigFacts
        if (!`packet`.contentEquals(other.`packet`)) return false
        if (`version` != other.`version`) return false
        if (`sigType` != other.`sigType`) return false
        if (`created` != other.`created`) return false
        if (`expiration` != other.`expiration`) return false
        if (`hashAlgorithm` != other.`hashAlgorithm`) return false
        if (`keyAlgorithm` != other.`keyAlgorithm`) return false
        if (`issuerFingerprints` != other.`issuerFingerprints`) return false
        if (`issuerKeyIds` != other.`issuerKeyIds`) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `packet`.contentHashCode()
        result = 31 * result + `version`.hashCode()
        result = 31 * result + `sigType`.hashCode()
        result = 31 * result + `created`.hashCode()
        result = 31 * result + `expiration`.hashCode()
        result = 31 * result + `hashAlgorithm`.hashCode()
        result = 31 * result + `keyAlgorithm`.hashCode()
        result = 31 * result + `issuerFingerprints`.hashCode()
        result = 31 * result + `issuerKeyIds`.hashCode()
        return result
    }
    public companion object
}



/**
 * A decoded picture as 8-bit RGBA rows, top to bottom.
 */

public data class RgbaImage (
    var `width`: kotlin.UInt, 
    var `height`: kotlin.UInt, 
    var `rgba`: kotlin.ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as RgbaImage
        if (`width` != other.`width`) return false
        if (`height` != other.`height`) return false
        if (!`rgba`.contentEquals(other.`rgba`)) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `width`.hashCode()
        result = 31 * result + `height`.hashCode()
        result = 31 * result + `rgba`.contentHashCode()
        return result
    }
    public companion object
}




public data class TlsFetchResult (
    /**
     * The whole response, at most `max_recv + 1` bytes (more means the page is over the profile's limit).
     */
    var `received`: kotlin.ByteArray, 
    /**
     * The server's certificates, leaf first, DER.
     */
    var `certChain`: List<kotlin.ByteArray>, 
    /**
     * IANA name of the negotiated suite (TLS_AES_128_GCM_SHA256), as JSSE reports it.
     */
    var `cipherSuite`: kotlin.String?, 
    /**
     * TLSv1.2 or TLSv1.3.
     */
    var `protocol`: kotlin.String?
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as TlsFetchResult
        if (!`received`.contentEquals(other.`received`)) return false
        if (`certChain` != other.`certChain`) return false
        if (`cipherSuite` != other.`cipherSuite`) return false
        if (`protocol` != other.`protocol`) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `received`.contentHashCode()
        result = 31 * result + `certChain`.hashCode()
        result = 31 * result + (`cipherSuite`?.hashCode() ?: 0)
        result = 31 * result + (`protocol`?.hashCode() ?: 0)
        return result
    }
    public companion object
}




public data class ZkGunzipResult (
    var `bytes`: kotlin.ULong, 
    var `sha256`: kotlin.String
) {
    public companion object
}




public data class ZkNativeInfo (
    var `crateVersion`: kotlin.String, 
    var `features`: List<kotlin.String>, 
    var `tlsn`: kotlin.String?, 
    var `noir`: kotlin.String?, 
    var `bb`: kotlin.String?, 
    var `zkid`: kotlin.String?
) {
    public companion object
}




public data class ZkPdfAnchorInput (
    var `record`: ZkPdfRecord, 
    var `ordinal`: kotlin.UInt
) {
    public companion object
}




public data class ZkPdfAnchorPublic (
    var `record`: ZkPdfRecord, 
    var `ordinal`: kotlin.UInt, 
    var `total`: kotlin.UInt
) {
    public companion object
}




public data class ZkPdfBundle (
    var `composition`: kotlin.String, 
    var `segments`: List<ZkPdfSegmentProof>
) {
    public companion object
}




public data class ZkPdfDigitTable (
    var `font`: kotlin.ByteArray, 
    var `width`: kotlin.UByte, 
    var `codes`: List<kotlin.UInt>
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ZkPdfDigitTable
        if (!`font`.contentEquals(other.`font`)) return false
        if (`width` != other.`width`) return false
        if (`codes` != other.`codes`) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `font`.contentHashCode()
        result = 31 * result + `width`.hashCode()
        result = 31 * result + `codes`.hashCode()
        return result
    }
    public companion object
}




public data class ZkPdfPlan (
    var `composition`: kotlin.String, 
    var `totalSegments`: kotlin.UInt, 
    var `shaSegments`: kotlin.UInt, 
    var `inflateSegments`: kotlin.UInt, 
    var `lexSegments`: kotlin.UInt, 
    var `claimSegments`: kotlin.UInt, 
    var `predicateSegments`: kotlin.UInt, 
    var `estimatedProofBytes`: kotlin.ULong, 
    var `publicInputBytes`: kotlin.ULong
) {
    public companion object
}




public data class ZkPdfPredicateInput (
    var `kind`: kotlin.UByte, 
    var `slot`: kotlin.UInt, 
    var `format`: kotlin.UByte, 
    var `cutoff`: kotlin.UInt
) {
    public companion object
}




public data class ZkPdfProveInput (
    var `composition`: kotlin.String, 
    var `binding`: kotlin.ByteArray, 
    var `windows`: List<ZkPdfWindowInput>, 
    var `anchors`: List<ZkPdfAnchorInput>, 
    var `slots`: List<ZkPdfSlotInput>, 
    var `digitTables`: List<ZkPdfDigitTable>, 
    var `predicates`: List<ZkPdfPredicateInput>, 
    var `assetsDir`: kotlin.String
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ZkPdfProveInput
        if (`composition` != other.`composition`) return false
        if (!`binding`.contentEquals(other.`binding`)) return false
        if (`windows` != other.`windows`) return false
        if (`anchors` != other.`anchors`) return false
        if (`slots` != other.`slots`) return false
        if (`digitTables` != other.`digitTables`) return false
        if (`predicates` != other.`predicates`) return false
        if (`assetsDir` != other.`assetsDir`) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `composition`.hashCode()
        result = 31 * result + `binding`.contentHashCode()
        result = 31 * result + `windows`.hashCode()
        result = 31 * result + `anchors`.hashCode()
        result = 31 * result + `slots`.hashCode()
        result = 31 * result + `digitTables`.hashCode()
        result = 31 * result + `predicates`.hashCode()
        result = 31 * result + `assetsDir`.hashCode()
        return result
    }
    public companion object
}




public data class ZkPdfProveOutput (
    var `bundle`: ZkPdfBundle, 
    var `midOuts`: List<kotlin.ByteArray>, 
    var `anchorOrdinals`: List<kotlin.UInt>, 
    var `anchorTotals`: List<kotlin.UInt>, 
    var `claimRecords`: List<kotlin.ByteArray>, 
    var `claimDigests`: List<kotlin.ByteArray>, 
    var `proveMs`: kotlin.ULong
) {
    public companion object
}




public data class ZkPdfRecord (
    var `font`: kotlin.ByteArray, 
    var `kind`: kotlin.UByte, 
    var `strings`: List<kotlin.ByteArray>
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ZkPdfRecord
        if (!`font`.contentEquals(other.`font`)) return false
        if (`kind` != other.`kind`) return false
        if (`strings` != other.`strings`) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `font`.contentHashCode()
        result = 31 * result + `kind`.hashCode()
        result = 31 * result + `strings`.hashCode()
        return result
    }
    public companion object
}




public data class ZkPdfSegmentProof (
    var `kind`: kotlin.String, 
    var `index`: kotlin.UInt, 
    var `proof`: kotlin.ByteArray, 
    var `publicInputs`: kotlin.ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ZkPdfSegmentProof
        if (`kind` != other.`kind`) return false
        if (`index` != other.`index`) return false
        if (!`proof`.contentEquals(other.`proof`)) return false
        if (!`publicInputs`.contentEquals(other.`publicInputs`)) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `kind`.hashCode()
        result = 31 * result + `index`.hashCode()
        result = 31 * result + `proof`.contentHashCode()
        result = 31 * result + `publicInputs`.contentHashCode()
        return result
    }
    public companion object
}




public data class ZkPdfSlotInput (
    var `slot`: kotlin.UInt, 
    var `beforeAnchor`: kotlin.UInt, 
    var `afterAnchor`: kotlin.UInt, 
    var `salt`: kotlin.ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ZkPdfSlotInput
        if (`slot` != other.`slot`) return false
        if (`beforeAnchor` != other.`beforeAnchor`) return false
        if (`afterAnchor` != other.`afterAnchor`) return false
        if (!`salt`.contentEquals(other.`salt`)) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `slot`.hashCode()
        result = 31 * result + `beforeAnchor`.hashCode()
        result = 31 * result + `afterAnchor`.hashCode()
        result = 31 * result + `salt`.contentHashCode()
        return result
    }
    public companion object
}




public data class ZkPdfSlotPublic (
    var `slot`: kotlin.UInt, 
    var `beforeAnchor`: kotlin.UInt, 
    var `afterAnchor`: kotlin.UInt
) {
    public companion object
}




public data class ZkPdfVerified (
    var `midOuts`: List<kotlin.ByteArray>, 
    var `claimDigests`: List<kotlin.ByteArray>
) {
    public companion object
}




public data class ZkPdfVerifierSpec (
    var `composition`: kotlin.String, 
    var `binding`: kotlin.ByteArray, 
    var `windows`: List<ZkPdfWindowPublic>, 
    var `anchors`: List<ZkPdfAnchorPublic>, 
    var `slots`: List<ZkPdfSlotPublic>, 
    var `digitTables`: List<ZkPdfDigitTable>, 
    var `predicates`: List<ZkPdfPredicateInput>
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ZkPdfVerifierSpec
        if (`composition` != other.`composition`) return false
        if (!`binding`.contentEquals(other.`binding`)) return false
        if (`windows` != other.`windows`) return false
        if (`anchors` != other.`anchors`) return false
        if (`slots` != other.`slots`) return false
        if (`digitTables` != other.`digitTables`) return false
        if (`predicates` != other.`predicates`) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `composition`.hashCode()
        result = 31 * result + `binding`.contentHashCode()
        result = 31 * result + `windows`.hashCode()
        result = 31 * result + `anchors`.hashCode()
        result = 31 * result + `slots`.hashCode()
        result = 31 * result + `digitTables`.hashCode()
        result = 31 * result + `predicates`.hashCode()
        return result
    }
    public companion object
}




public data class ZkPdfWindowInput (
    var `role`: kotlin.String, 
    var `midIn`: kotlin.ByteArray, 
    var `head`: kotlin.ByteArray, 
    var `privateData`: kotlin.ByteArray, 
    var `tail`: kotlin.ByteArray, 
    var `keyStream`: kotlin.ByteArray?
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ZkPdfWindowInput
        if (`role` != other.`role`) return false
        if (!`midIn`.contentEquals(other.`midIn`)) return false
        if (!`head`.contentEquals(other.`head`)) return false
        if (!`privateData`.contentEquals(other.`privateData`)) return false
        if (!`tail`.contentEquals(other.`tail`)) return false
        if (`keyStream` != null) {
            if (other.`keyStream` == null) return false
            if (!`keyStream`.contentEquals(other.`keyStream`)) return false
        }

        return true
    }
    override fun hashCode(): Int {
        var result = `role`.hashCode()
        result = 31 * result + `midIn`.contentHashCode()
        result = 31 * result + `head`.contentHashCode()
        result = 31 * result + `privateData`.contentHashCode()
        result = 31 * result + `tail`.contentHashCode()
        result = 31 * result + (`keyStream`?.contentHashCode() ?: 0)
        return result
    }
    public companion object
}




public data class ZkPdfWindowPublic (
    var `role`: kotlin.String, 
    var `midIn`: kotlin.ByteArray, 
    var `blocks`: kotlin.UInt, 
    var `head`: kotlin.ByteArray, 
    var `tail`: kotlin.ByteArray, 
    var `keyStream`: kotlin.ByteArray?
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ZkPdfWindowPublic
        if (`role` != other.`role`) return false
        if (!`midIn`.contentEquals(other.`midIn`)) return false
        if (`blocks` != other.`blocks`) return false
        if (!`head`.contentEquals(other.`head`)) return false
        if (!`tail`.contentEquals(other.`tail`)) return false
        if (`keyStream` != null) {
            if (other.`keyStream` == null) return false
            if (!`keyStream`.contentEquals(other.`keyStream`)) return false
        }

        return true
    }
    override fun hashCode(): Int {
        var result = `role`.hashCode()
        result = 31 * result + `midIn`.contentHashCode()
        result = 31 * result + `blocks`.hashCode()
        result = 31 * result + `head`.contentHashCode()
        result = 31 * result + `tail`.contentHashCode()
        result = 31 * result + (`keyStream`?.contentHashCode() ?: 0)
        return result
    }
    public companion object
}




public data class ZkRange (
    var `start`: kotlin.UInt, 
    var `end`: kotlin.UInt
) {
    public companion object
}



/**
 * A TLSNotary salted SHA-256 transcript commitment, not a raw plaintext hash.
 */

public data class ZkTlsCommitment (
    var `range`: ZkRange, 
    var `alg`: kotlin.String, 
    var `digest`: kotlin.ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ZkTlsCommitment
        if (`range` != other.`range`) return false
        if (`alg` != other.`alg`) return false
        if (!`digest`.contentEquals(other.`digest`)) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `range`.hashCode()
        result = 31 * result + `alg`.hashCode()
        result = 31 * result + `digest`.contentHashCode()
        return result
    }
    public companion object
}




public data class ZkTlsRequest (
    var `host`: kotlin.String, 
    var `port`: kotlin.UShort, 
    var `request`: kotlin.ByteArray, 
    var `maxSent`: kotlin.UInt, 
    var `maxRecv`: kotlin.UInt, 
    var `mode`: kotlin.String, 
    /**
     * The holder's key for a receipt from the verifier; empty asks for none.
     */
    var `binding`: kotlin.ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ZkTlsRequest
        if (`host` != other.`host`) return false
        if (`port` != other.`port`) return false
        if (!`request`.contentEquals(other.`request`)) return false
        if (`maxSent` != other.`maxSent`) return false
        if (`maxRecv` != other.`maxRecv`) return false
        if (`mode` != other.`mode`) return false
        if (!`binding`.contentEquals(other.`binding`)) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `host`.hashCode()
        result = 31 * result + `port`.hashCode()
        result = 31 * result + `request`.contentHashCode()
        result = 31 * result + `maxSent`.hashCode()
        result = 31 * result + `maxRecv`.hashCode()
        result = 31 * result + `mode`.hashCode()
        result = 31 * result + `binding`.contentHashCode()
        return result
    }
    public companion object
}




public data class ZkTlsReveal (
    var `sent`: List<ZkRange>, 
    var `received`: List<ZkRange>, 
    var `commitSha256`: List<ZkRange>
) {
    public companion object
}




public data class ZkTlsTranscript (
    var `sent`: kotlin.ByteArray, 
    var `received`: kotlin.ByteArray, 
    var `serverName`: kotlin.String, 
    var `certChainDer`: List<kotlin.ByteArray>, 
    var `time`: kotlin.ULong, 
    var `cipherSuite`: kotlin.String, 
    /**
     * The verifier's receipt; empty when none was asked for or given. Empty while the reveal is chosen.
     */
    var `receipt`: kotlin.ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ZkTlsTranscript
        if (!`sent`.contentEquals(other.`sent`)) return false
        if (!`received`.contentEquals(other.`received`)) return false
        if (`serverName` != other.`serverName`) return false
        if (`certChainDer` != other.`certChainDer`) return false
        if (`time` != other.`time`) return false
        if (`cipherSuite` != other.`cipherSuite`) return false
        if (!`receipt`.contentEquals(other.`receipt`)) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `sent`.contentHashCode()
        result = 31 * result + `received`.contentHashCode()
        result = 31 * result + `serverName`.hashCode()
        result = 31 * result + `certChainDer`.hashCode()
        result = 31 * result + `time`.hashCode()
        result = 31 * result + `cipherSuite`.hashCode()
        result = 31 * result + `receipt`.contentHashCode()
        return result
    }
    public companion object
}




public data class ZkTlsVerified (
    var `serverName`: kotlin.String, 
    var `certChainDer`: List<kotlin.ByteArray>, 
    var `time`: kotlin.ULong, 
    var `sent`: kotlin.ByteArray, 
    var `received`: kotlin.ByteArray, 
    var `sentMask`: List<ZkRange>, 
    var `receivedMask`: List<ZkRange>, 
    var `commitments`: List<ZkTlsCommitment>
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ZkTlsVerified
        if (`serverName` != other.`serverName`) return false
        if (`certChainDer` != other.`certChainDer`) return false
        if (`time` != other.`time`) return false
        if (!`sent`.contentEquals(other.`sent`)) return false
        if (!`received`.contentEquals(other.`received`)) return false
        if (`sentMask` != other.`sentMask`) return false
        if (`receivedMask` != other.`receivedMask`) return false
        if (`commitments` != other.`commitments`) return false

        return true
    }
    override fun hashCode(): Int {
        var result = `serverName`.hashCode()
        result = 31 * result + `certChainDer`.hashCode()
        result = 31 * result + `time`.hashCode()
        result = 31 * result + `sent`.contentHashCode()
        result = 31 * result + `received`.contentHashCode()
        result = 31 * result + `sentMask`.hashCode()
        result = 31 * result + `receivedMask`.hashCode()
        result = 31 * result + `commitments`.hashCode()
        return result
    }
    public companion object
}




/**
 * Whether the adapter can be used now.
 */


public enum class BleAdapterState {
    
    POWERED_ON,
    POWERED_OFF,
    UNKNOWN;
    public companion object
}






/**
 * What happened on the connected peripheral since the last call.
 */

public sealed class BleEvent {
    
    public data class Notification(
        val `characteristic`: kotlin.String,
        val `value`: kotlin.ByteArray,
    ) : BleEvent() {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other == null || this::class != other::class) return false

            other as Notification
            if (`characteristic` != other.`characteristic`) return false
            if (!`value`.contentEquals(other.`value`)) return false

            return true
        }
        override fun hashCode(): Int {
            var result = `characteristic`.hashCode()
            result = 31 * result + `value`.contentHashCode()
            return result
        }
    }
    
    
    public data object Disconnected : BleEvent() 
    
    
}







public sealed class ZkException: kotlin.Exception() {
    
    public class InvalidInput(
        public val `reason`: kotlin.String,
    ) : ZkException() {
        override val message: String
            get() = "reason=${ `reason` }"
    }
    
    public class Unsupported(
        public val `reason`: kotlin.String,
    ) : ZkException() {
        override val message: String
            get() = "reason=${ `reason` }"
    }
    
    public class ResourceExhausted(
        public val `reason`: kotlin.String,
    ) : ZkException() {
        override val message: String
            get() = "reason=${ `reason` }"
    }
    
    public class Cancelled(
    ) : ZkException() {
        override val message: String
            get() = ""
    }
    
    public class Internal(
        public val `code`: kotlin.UInt,
    ) : ZkException() {
        override val message: String
            get() = "code=${ `code` }"
    }
    
}





public interface ZkProgress {
    
    /**
     * One-based position in the complete composition, emitted before the segment.
     */
    public fun `onProgress`(`kind`: kotlin.String, `index`: kotlin.UInt, `total`: kotlin.UInt)
    
    public companion object
}





/**
 * Implementations must allow concurrent send/receive and close must unblock both.
 */
public interface ZkTlsChannel {
    
    @Throws(ZkException::class)
    public fun `send`(`data`: kotlin.ByteArray)
    
    @Throws(ZkException::class)
    public fun `receive`(): kotlin.ByteArray
    
    public fun `close`()
    
    public companion object
}





/**
 * Signs the receipt a holder asked for, over what was verified and the holder's binding (its public key). Returns
 * the receipt bytes, or empty to give none. Called only after every check has passed.
 */
public interface ZkTlsReceiptIssuer {
    
    public fun `issue`(`verified`: ZkTlsVerified, `binding`: kotlin.ByteArray): kotlin.ByteArray
    
    public companion object
}





public interface ZkTlsRevealChooser {
    
    public fun `choose`(`transcript`: ZkTlsTranscript): ZkTlsReveal
    
    public companion object
}





























































/**
 * Proof for a blind signature. The committed messages (the holder_secret) stay hidden.
 */
@Throws(ZkException::class)
public expect fun `bbsBlindProofGen`(`publicKeyBytes`: kotlin.ByteArray, `signature`: kotlin.ByteArray, `header`: kotlin.ByteArray, `presentationHeader`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>, `committedMessages`: List<kotlin.ByteArray>, `disclosedIndexes`: List<kotlin.ULong>, `secretProverBlind`: kotlin.ByteArray): kotlin.ByteArray

/**
 * `length_messages` is the number of signer messages (lengthBBSMessages of bbs-2023).
 */
public expect fun `bbsBlindProofVerify`(`publicKeyBytes`: kotlin.ByteArray, `proofBytes`: kotlin.ByteArray, `header`: kotlin.ByteArray, `presentationHeader`: kotlin.ByteArray, `lengthMessages`: kotlin.ULong, `disclosedMessages`: List<kotlin.ByteArray>, `disclosedIndexes`: List<kotlin.ULong>): kotlin.Boolean

@Throws(ZkException::class)
public expect fun `bbsBlindSign`(`secretKeyBytes`: kotlin.ByteArray, `publicKeyBytes`: kotlin.ByteArray, `commitmentWithProof`: kotlin.ByteArray, `header`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>): kotlin.ByteArray

public expect fun `bbsBlindVerify`(`publicKeyBytes`: kotlin.ByteArray, `signature`: kotlin.ByteArray, `header`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>, `committedMessages`: List<kotlin.ByteArray>, `secretProverBlind`: kotlin.ByteArray): kotlin.Boolean

/**
 * Commitment for anonymous holder binding (Blind BBS): committed_messages holds the holder_secret.
 */
@Throws(ZkException::class)
public expect fun `bbsCommit`(`committedMessages`: List<kotlin.ByteArray>): BbsCommitment

/**
 * KeyGen of the BBS draft: a deterministic key pair from at least 32 bytes of key material.
 */
@Throws(ZkException::class)
public expect fun `bbsGenerateKeyPair`(`keyMaterial`: kotlin.ByteArray, `keyInfo`: kotlin.ByteArray): BbsKeyPair

/**
 * Commitment for credential-bound pseudonyms: committed_messages is empty (pseudonym) or holds the holder_secret
 * (holder binding and pseudonym); prover_nym is the holder's part of the nym secret.
 */
@Throws(ZkException::class)
public expect fun `bbsNymCommit`(`committedMessages`: List<kotlin.ByteArray>, `proverNym`: kotlin.ByteArray): BbsCommitment

/**
 * Verification and finalization: checks the signature and returns the nym_secret (prover_nym + signer_nym_entropy).
 */
@Throws(ZkException::class)
public expect fun `bbsNymFinalize`(`publicKeyBytes`: kotlin.ByteArray, `signature`: kotlin.ByteArray, `header`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>, `committedMessages`: List<kotlin.ByteArray>, `proverNym`: kotlin.ByteArray, `signerNymEntropy`: kotlin.ByteArray, `secretProverBlind`: kotlin.ByteArray): kotlin.ByteArray

@Throws(ZkException::class)
public expect fun `bbsNymProofGen`(`publicKeyBytes`: kotlin.ByteArray, `signature`: kotlin.ByteArray, `header`: kotlin.ByteArray, `presentationHeader`: kotlin.ByteArray, `nymSecretBytes`: kotlin.ByteArray, `contextId`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>, `committedMessages`: List<kotlin.ByteArray>, `disclosedIndexes`: List<kotlin.ULong>, `secretProverBlind`: kotlin.ByteArray): BbsNymProof

public expect fun `bbsNymProofVerify`(`publicKeyBytes`: kotlin.ByteArray, `proofBytes`: kotlin.ByteArray, `header`: kotlin.ByteArray, `presentationHeader`: kotlin.ByteArray, `pseudonym`: kotlin.ByteArray, `contextId`: kotlin.ByteArray, `lengthMessages`: kotlin.ULong, `disclosedMessages`: List<kotlin.ByteArray>, `disclosedIndexes`: List<kotlin.ULong>): kotlin.Boolean

@Throws(ZkException::class)
public expect fun `bbsNymSign`(`secretKeyBytes`: kotlin.ByteArray, `publicKeyBytes`: kotlin.ByteArray, `commitmentWithProof`: kotlin.ByteArray, `header`: kotlin.ByteArray, `signerNymEntropy`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>): kotlin.ByteArray

@Throws(ZkException::class)
public expect fun `bbsProofGen`(`publicKeyBytes`: kotlin.ByteArray, `signature`: kotlin.ByteArray, `header`: kotlin.ByteArray, `presentationHeader`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>, `disclosedIndexes`: List<kotlin.ULong>): kotlin.ByteArray

public expect fun `bbsProofVerify`(`publicKeyBytes`: kotlin.ByteArray, `proofBytes`: kotlin.ByteArray, `header`: kotlin.ByteArray, `presentationHeader`: kotlin.ByteArray, `disclosedMessages`: List<kotlin.ByteArray>, `disclosedIndexes`: List<kotlin.ULong>): kotlin.Boolean

/**
 * SkToPk.
 */
@Throws(ZkException::class)
public expect fun `bbsPublicKey`(`secretKeyBytes`: kotlin.ByteArray): kotlin.ByteArray

/**
 * A uniformly random non-zero scalar (prover_nym, signer_nym_entropy).
 */
public expect fun `bbsRandomScalar`(): kotlin.ByteArray

@Throws(ZkException::class)
public expect fun `bbsSign`(`secretKeyBytes`: kotlin.ByteArray, `publicKeyBytes`: kotlin.ByteArray, `header`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>): kotlin.ByteArray

public expect fun `bbsVerify`(`publicKeyBytes`: kotlin.ByteArray, `signature`: kotlin.ByteArray, `header`: kotlin.ByteArray, `messages`: List<kotlin.ByteArray>): kotlin.Boolean

/**
 * Opens the first adapter.
 */
@Throws(ZkException::class)
public expect fun `bleCentralOpen`(): BleCentral

/**
 * The bytes `data` decompresses to. Errors: `too_large` when the output would exceed `limit` bytes, otherwise
 * `invalid: <detail>` for a stream that is malformed, truncated or followed by more bytes (as google/brotli's decoder
 * refuses them). Large-window streams, which RFC 7932 does not define, are refused.
 */
@Throws(ZkException::class)
public expect fun `brotliDecode`(`data`: kotlin.ByteArray, `limit`: kotlin.ULong): kotlin.ByteArray

/**
 * Retrieves `url` with the countermeasures above: at most `options.max_bytes` decoded bytes.
 */
@Throws(ZkException::class)
public expect fun `c2paFetch`(`url`: kotlin.String, `options`: C2paFetchOptions): C2paFetchResult

/**
 * The computer's cameras; empty when it has none or the platform keeps its own camera stack.
 */
public expect fun `cameraList`(): List<CameraInfo>

/**
 * Opens camera `index` at the format closest to `width` x `height`.
 */
@Throws(ZkException::class)
public expect fun `cameraOpen`(`index`: kotlin.UInt, `width`: kotlin.UInt, `height`: kotlin.UInt): CameraStream

@Throws(ZkException::class)
public expect fun `createAgePrepareInput`(`documentsPath`: kotlin.String, `sdJwt`: kotlin.String, `issuerKeyX`: kotlin.String, `issuerKeyY`: kotlin.String): AgePrepareInput

@Throws(ZkException::class)
public expect fun `createAgeShowInput`(`documentsPath`: kotlin.String, `nonce`: kotlin.String, `deviceSignature`: kotlin.String, `claimName`: kotlin.String, `claimFormat`: kotlin.UByte, `cutoff`: kotlin.ULong)

/**
 * AES-GCM with a 16-byte tag (NIST SP 800-38D), a 16, 24 or 32 byte `key` and a 12-byte `nonce`: `encrypt` returns
 * ciphertext || tag; otherwise `data` is ciphertext || tag and a tag that does not check is InvalidInput "gcm_tag".
 */
@Throws(ZkException::class)
public expect fun `cryptoAesGcm`(`encrypt`: kotlin.Boolean, `key`: kotlin.ByteArray, `nonce`: kotlin.ByteArray, `aad`: kotlin.ByteArray, `data`: kotlin.ByteArray): kotlin.ByteArray

/**
 * A block cipher without padding: `cipher` AES (16, 24 or 32 byte key), DESede (16 or 24 byte key), RC2 (1 to 128
 * byte key, effective key size that of the key) or SM4 (16 byte key), `mode` CBC
 * (with `iv`) or ECB; `data` is a whole number of blocks. Mode KW is AES Key Wrap (RFC 3394, default IV): `encrypt`
 * wraps, otherwise `data` is unwrapped and its integrity check must pass.
 */
@Throws(ZkException::class)
public expect fun `cryptoBlockCipher`(`cipher`: kotlin.String, `mode`: kotlin.String, `encrypt`: kotlin.Boolean, `key`: kotlin.ByteArray, `iv`: kotlin.ByteArray?, `data`: kotlin.ByteArray): kotlin.ByteArray

/**
 * The digest of `data`. Names: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA3-224, SHA3-256, SHA3-384,
 * SHA3-512, SM3, KECCAK-256 (case and dashes ignored).
 */
@Throws(ZkException::class)
public expect fun `cryptoDigest`(`algorithm`: kotlin.String, `data`: kotlin.ByteArray): kotlin.ByteArray

/**
 * The uncompressed SEC 1 point `scalar` times `point` (a SEC 1 point) on P-256, P-384 or secp256k1 (OIDs as in
 * [crypto_ecdsa_verify]): plain ECDH (SEC 1 3.3.1) is its X coordinate; protocols that key on the compressed shared
 * point (zkPassport's bridge) need its Y too.
 */
@Throws(ZkException::class)
public expect fun `cryptoEcMultiply`(`curve`: kotlin.String, `scalar`: kotlin.ByteArray, `point`: kotlin.ByteArray): kotlin.ByteArray

/**
 * The uncompressed SEC 1 public point of the private scalar `scalar` on P-256, P-384, P-521, secp256k1 or the SM2
 * curve (OIDs as in [crypto_ecdsa_verify], SM2 1.2.156.10197.1.301).
 */
@Throws(ZkException::class)
public expect fun `cryptoEcPublicKey`(`curve`: kotlin.String, `scalar`: kotlin.ByteArray): kotlin.ByteArray

/**
 * The uncompressed SEC 1 form of a point on a named curve (OID as in [crypto_ecdsa_verify]).
 */
@Throws(ZkException::class)
public expect fun `cryptoEcUncompress`(`curve`: kotlin.String, `point`: kotlin.ByteArray): kotlin.ByteArray

/**
 * ECDSA signature (raw r || s) over an already computed `hash` with the private scalar `scalar` (big-endian, the
 * curve's size), deterministic (RFC 6979). Curves: P-256, P-384, P-521 by OID. The scalar is the one secret this file
 * takes; it goes to constant-time crate code only.
 */
@Throws(ZkException::class)
public expect fun `cryptoEcdsaSign`(`curve`: kotlin.String, `scalar`: kotlin.ByteArray, `hash`: kotlin.ByteArray): kotlin.ByteArray

/**
 * ECDSA over an already computed `hash`. `curve` is the named-curve OID (P-256, P-384, P-521, secp256k1,
 * brainpoolP256r1, brainpoolP384r1); `point` is a SEC 1 point (compressed or not); `signature` is raw r || s.
 */
@Throws(ZkException::class)
public expect fun `cryptoEcdsaVerify`(`curve`: kotlin.String, `point`: kotlin.ByteArray, `hash`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.Boolean

/**
 * Ed25519 (RFC 8032) with the strict checks: canonical encodings, no small-order key or R.
 */
@Throws(ZkException::class)
public expect fun `cryptoEd25519Verify`(`publicKey`: kotlin.ByteArray, `message`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.Boolean

/**
 * ML-DSA (FIPS 204) signature of `message`, pure with an empty context and deterministic, for parameter set `level`
 * 44, 65 or 87, with the key given by its 32-byte `seed` (RFC 9881's seed form; an expanded key alone is refused, as
 * decoding one unchecked can panic). With `sign` false, returns the encoded public key instead.
 */
@Throws(ZkException::class)
public expect fun `cryptoMlDsaSign`(`level`: kotlin.UInt, `seed`: kotlin.ByteArray, `message`: kotlin.ByteArray, `sign`: kotlin.Boolean): kotlin.ByteArray

/**
 * ML-DSA (FIPS 204), pure with an empty context, for parameter set `level` 44, 65 or 87. A key or signature of the
 * wrong length for the set is a signature that does not verify.
 */
@Throws(ZkException::class)
public expect fun `cryptoMlDsaVerify`(`level`: kotlin.UInt, `publicKey`: kotlin.ByteArray, `message`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.Boolean

/**
 * RSASSA-PKCS1-v1_5 over an already computed `hash` made with `digest`; the DigestInfo NULL may be absent.
 */
@Throws(ZkException::class)
public expect fun `cryptoRsaPkcs1Verify`(`modulus`: kotlin.ByteArray, `exponent`: kotlin.ByteArray, `digest`: kotlin.String, `hash`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.Boolean

/**
 * RSASSA-PSS over an already computed `hash`; MGF1 must use the same digest, trailer field 1.
 */
@Throws(ZkException::class)
public expect fun `cryptoRsaPssVerify`(`modulus`: kotlin.ByteArray, `exponent`: kotlin.ByteArray, `digest`: kotlin.String, `mgfDigest`: kotlin.String, `saltLength`: kotlin.UInt, `hash`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.Boolean

/**
 * The uncompressed secp256k1 key that made `signature` (r || s || v, v 0/1 or 27/28) over the 32-byte `hash`, as
 * Ethereum's ecrecover; None when no key recovers.
 */
@Throws(ZkException::class)
public expect fun `cryptoSecp256k1Recover`(`hash`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.ByteArray?

/**
 * SM2 signature (GB/T 32918.2, raw r || s) over the message itself with the private scalar `scalar` and the signer's
 * distinguishing identifier `id` (UTF-8), deterministic (RFC 6979 nonce).
 */
@Throws(ZkException::class)
public expect fun `cryptoSm2Sign`(`scalar`: kotlin.ByteArray, `id`: kotlin.ByteArray, `message`: kotlin.ByteArray): kotlin.ByteArray

/**
 * SM2 (GB/T 32918.2) over the message itself, with the signer's distinguishing identifier `id` (UTF-8).
 */
@Throws(ZkException::class)
public expect fun `cryptoSm2Verify`(`point`: kotlin.ByteArray, `id`: kotlin.ByteArray, `message`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.Boolean

/**
 * Decompresses the gzip file `source` (every member) into `target`, which is created or truncated. Fails with
 * ResourceExhausted once more than `limit` bytes come out; the target is then left for the caller to delete.
 */
@Throws(ZkException::class)
public expect fun `fileGunzip`(`source`: kotlin.String, `target`: kotlin.String, `limit`: kotlin.ULong, `cancel`: ZkCancelToken): ZkGunzipResult

/**
 * Hex SHA-256 of a file, read in chunks.
 */
@Throws(ZkException::class)
public expect fun `fileSha256`(`path`: kotlin.String): kotlin.String

@Throws(ZkException::class)
public expect fun `generateSharedBlinds`(`documentsPath`: kotlin.String, `cancel`: ZkCancelToken): kotlin.String

/**
 * Decodes a JPEG 2000 file (JP2) or bare codestream (J2K) into RGBA.
 */
@Throws(ZkException::class)
public expect fun `jpeg2000Decode`(`data`: kotlin.ByteArray): RgbaImage

public expect fun `nativeInfo`(): ZkNativeInfo

/**
 * Wallet side: blinds [query]; returns `beta` (keep it private) and `blinded_query`.
 */
@Throws(ZkException::class)
public expect fun `oprfBlind`(`query`: kotlin.String): kotlin.String

/**
 * Server side: answers `{"blinded_query": {x, y}}` with `pk`, `response_blinded`, `dlog_e` and `dlog_s`.
 */
@Throws(ZkException::class)
public expect fun `oprfEvaluate`(`secret`: kotlin.String, `requestJson`: kotlin.String): kotlin.String

/**
 * Wallet side: `{query, beta, pk, response_blinded, dlog_e, dlog_s}` to the circuit's `oprf_proof` and `output`,
 * once the proof shows the server used the key behind `pk` (the caller checks `pk` is the project's key).
 */
@Throws(ZkException::class)
public expect fun `oprfFinalize`(`requestJson`: kotlin.String): kotlin.String

/**
 * The public key `{x, y, hash}` of the OPRF secret key [secret] (a nonzero BabyJubJub scalar); `hash` is the
 * `oprf_pk_hash` the disclosure circuits output for it.
 */
@Throws(ZkException::class)
public expect fun `oprfPublicKey`(`secret`: kotlin.String): kotlin.String

/**
 * The `oprf_pk_hash` (0x hex) of a public key `{"x", "y"}`, as a verifier compares it.
 */
@Throws(ZkException::class)
public expect fun `oprfPublicKeyHash`(`pkJson`: kotlin.String): kotlin.String

/**
 * The certificates in one block (armored or binary), each with its binary public part.
 */
public expect fun `pgpCertificates`(`data`: kotlin.ByteArray): List<PgpCertFacts>

/**
 * The certifications and certification revocations of `certificate`'s user IDs by the primary key of `issuer`
 * that verify; none when one of them cannot be checked here.
 */
public expect fun `pgpCertifications`(`certificate`: kotlin.ByteArray, `issuer`: kotlin.ByteArray): List<PgpCertificationFacts>?

/**
 * Decrypts `message` with a session key a card recovered (`algorithm`, 0 for AES-256, and `key`). SEIPD v1 must
 * pass its MDC, SEIPD v2 and GnuPG's AEAD packet their tags; SED without integrity is refused.
 */
@Throws(ZkException::class)
public expect fun `pgpDecrypt`(`message`: kotlin.ByteArray, `algorithm`: kotlin.UByte, `key`: kotlin.ByteArray): PgpPlainFacts

/**
 * Encrypts `data` to `recipients` with AES-256: SEIPD v1 with an MDC, or SEIPD v2 with OCB when any recipient key is
 * v6 (RFC 9580 5.1 forbids v3 PKESKs for v6 keys). `file_name` goes in the literal data, cut to 255 octets on a
 * character boundary. The result is binary.
 */
@Throws(ZkException::class)
public expect fun `pgpEncrypt`(`data`: kotlin.ByteArray, `fileName`: kotlin.String, `recipients`: List<PgpRecipientKey>): kotlin.ByteArray

/**
 * The tag of the first packet of binary data when that packet parses.
 */
public expect fun `pgpFirstPacket`(`data`: kotlin.ByteArray): kotlin.UByte?

/**
 * The literal data of an unencrypted message (plain or signed), or none when it has none.
 */
public expect fun `pgpLiteral`(`message`: kotlin.ByteArray): PgpPlainFacts?

/**
 * `old` and `update` (certificates of the same primary key) joined: every user ID, subkey and signature of both, so
 * that a newer copy that leaves out a revocation cannot remove it.
 */
@Throws(ZkException::class)
public expect fun `pgpMerge`(`old`: kotlin.ByteArray, `update`: kotlin.ByteArray): kotlin.ByteArray

/**
 * Walks one block: signatures, literal data (through compression), certificates, encrypted messages.
 */
public expect fun `pgpRead`(`data`: kotlin.ByteArray): PgpFileFacts

/**
 * Whether the signature (first signature packet of `signature`, armored or binary) by the key `fingerprint` of
 * `certificate` verifies over `content`; none for an algorithm or version the crate does not offer.
 */
public expect fun `pgpVerify`(`certificate`: kotlin.ByteArray, `fingerprint`: kotlin.ByteArray, `signature`: kotlin.ByteArray, `content`: kotlin.ByteArray): kotlin.Boolean?

/**
 * Whether `signature` verifies over `data` with the key packet body `key_body` (a key read from a card); none when
 * rPGP cannot check it.
 */
public expect fun `pgpVerifyKeyBody`(`keyBody`: kotlin.ByteArray, `data`: kotlin.ByteArray, `signature`: kotlin.ByteArray): kotlin.Boolean?

@Throws(ZkException::class)
public expect fun `proveJwt`(`documentsPath`: kotlin.String, `cancel`: ZkCancelToken): OpenAcProofResult

@Throws(ZkException::class)
public expect fun `proveShow`(`documentsPath`: kotlin.String, `cancel`: ZkCancelToken): OpenAcProofResult

@Throws(ZkException::class)
public expect fun `readPublicSignals`(`documentsPath`: kotlin.String, `cancel`: ZkCancelToken): OpenAcPublicSignals

@Throws(ZkException::class)
public expect fun `reblindJwt`(`documentsPath`: kotlin.String, `cancel`: ZkCancelToken): OpenAcProofResult

@Throws(ZkException::class)
public expect fun `reblindShow`(`documentsPath`: kotlin.String, `cancel`: ZkCancelToken): OpenAcProofResult

public expect fun `selfTest`(): kotlin.Boolean

/**
 * Sends `request` to `host:port` over TLS and reads the response until the server closes or more than `max_recv`
 * bytes came. `extra_roots` (DER) are tried only when the platform's trust store refuses the site.
 */
@Throws(ZkException::class)
public expect fun `tlsFetch`(`host`: kotlin.String, `port`: kotlin.UShort, `request`: kotlin.ByteArray, `maxRecv`: kotlin.ULong, `extraRoots`: List<kotlin.ByteArray>, `timeoutMillis`: kotlin.ULong): TlsFetchResult

/**
 * Verifies one zero-knowledge UltraHonk (Poseidon2) proof under `vk` and nothing else: whoever asks decides what the
 * public inputs mean. `legacy` uses the Barretenberg 5 library [zkpassport_legacy_backend] opened. False when the
 * proof does not verify or is malformed; an error when this build cannot tell.
 */
@Throws(ZkException::class)
public expect fun `ultrahonkVerify`(`legacy`: kotlin.Boolean, `vk`: kotlin.ByteArray, `proof`: kotlin.ByteArray, `publicInputs`: kotlin.ByteArray, `crsDir`: kotlin.String?): kotlin.Boolean

@Throws(ZkException::class)
public expect fun `verifyAgePresentation`(`documentsPath`: kotlin.String, `nonce`: kotlin.String, `claimName`: kotlin.String, `claimFormat`: kotlin.UByte, `cutoff`: kotlin.ULong, `expectedIssuerKeyX`: kotlin.String, `expectedIssuerKeyY`: kotlin.String, `cancel`: ZkCancelToken): kotlin.Boolean

/**
 * The event stream (see diw-libxml2/csrc/diw_xml.c) of the UTF-8 XML document `text`; its encoding declaration is
 * ignored, external DTDs and entities are never loaded. Errors: `invalid: <message>` for a document that is not
 * well-formed namespace-aware XML or exceeds libxml2's limits, `too_large` over 2 GiB.
 */
@Throws(ZkException::class)
public expect fun `xmlParse`(`text`: kotlin.ByteArray): kotlin.ByteArray

/**
 * The certificate registry root a packaged certificates file hashes to, and its CSCA keys by country, as JSON.
 */
@Throws(ZkException::class)
public expect fun `zkpassportCertificates`(`packageJson`: kotlin.String): kotlin.String

/**
 * The circuit registry root a manifest hashes to; fails when it differs from the declared root.
 */
@Throws(ZkException::class)
public expect fun `zkpassportCircuitRoot`(`manifestJson`: kotlin.String): kotlin.String

/**
 * The verification key hashes of this project's FaceMatch circuits: `{"version", "circuits": {name: hash}}`.
 */
@Throws(ZkException::class)
public expect fun `zkpassportFacematchCircuits`(): kotlin.String

/**
 * The inputs of a FaceMatch circuit for a document. The request carries `kind` (`self`, `keyattest` or `platform`), the
 * document and service fields of the proof session (`sod`, `dg1`, `dg2`, `salt`, `service_scope`,
 * `service_subscope`, `current_date_timestamp`), `mode` and `app_id`; for `keyattest` also `chain` (base64 DER,
 * leaf first), `client_data`, `signature` and `signer_digest`; for `platform` the chain, `client_data` and
 * `signature`, and `integrity_payload`, `integrity_signature` and `integrity_key`. The answer names the circuit (and holds the
 * self-declared one), its `inputs`, the `committed` inputs and the commitment per `environments`.
 */
@Throws(ZkException::class)
public expect fun `zkpassportFacematchInputs`(`requestJson`: kotlin.String): kotlin.String

/**
 * The Play Integrity nonce for a signed statement: the request carries `client_data` and `signature` (base64, the
 * signature DER as the keystore makes it); the answer `nonce`, for a classic integrity request.
 */
@Throws(ZkException::class)
public expect fun `zkpassportFacematchNonce`(`requestJson`: kotlin.String): kotlin.String

/**
 * The statement of a face comparison for the keystore key to sign. The request carries `sod` and optionally
 * `dg2` (base64), `app_version`, `mode` (`regular` or `strict`), the reference `embedding`, and the `cosine`
 * score and `threshold` as integers; the answer `clientData` and the 32 bytes `toSign` (base64).
 */
@Throws(ZkException::class)
public expect fun `zkpassportFacematchStatement`(`requestJson`: kotlin.String): kotlin.String

/**
 * Version, circuit names, certificate registry root and proof date of a JSON array of proofs.
 */
@Throws(ZkException::class)
public expect fun `zkpassportInspect`(`proofsJson`: kotlin.String): kotlin.String

/**
 * The hash a verifier pins for a Play Integrity verification key: `key` is the point as base64 of x and y (64
 * bytes); the answer is the field's hex, as the platform FaceMatch kind's `integrityKeyHash`. Needs only the
 * light `oprf` feature, so servers on the compatible library can publish it.
 */
@Throws(ZkException::class)
public expect fun `zkpassportIntegrityKeyHash`(`key`: kotlin.String): kotlin.String

/**
 * Opens the Barretenberg 5 library at [library] (a path, or a name the platform loader already loaded) for
 * [zkpassport_verify_legacy]; returns its Barretenberg revision. Later calls return the library opened first.
 */
@Throws(ZkException::class)
public expect fun `zkpassportLegacyBackend`(`library`: kotlin.String): kotlin.String

/**
 * Every check of [zkpassport_verify] except the proofs themselves, for a host without Barretenberg:
 * `{"whenProven": result, "proofs": [{"name", "vk", "proof", "publicInputs"}]}` (base64). `whenProven` is what
 * [zkpassport_verify] answers once every listed proof verifies under its key; the list is empty when a check failed.
 */
@Throws(ZkException::class)
public expect fun `zkpassportPlan`(`requestJson`: kotlin.String): kotlin.String

/**
 * Proves one `prove` command of [ZkPassportProofSession] with the full CRS in `crs_dir`. The key this
 * Barretenberg derives from the command's packaged circuit must hash to `vkey_hash`, the circuit's leaf in a
 * manifest already checked against the circuit registry, before the circuit runs on the chip data: a circuit the
 * registry does not list could make private data public. Circuits keyed by another Barretenberg fail here too.
 * Returns JSON with `proof` (hex of public inputs then proof, as the driver and the bridge expect) and `vkey`.
 */
@Throws(ZkException::class)
public expect fun `zkpassportProve`(`commandJson`: kotlin.String, `vkeyHash`: kotlin.String, `crsDir`: kotlin.String, `cancel`: ZkCancelToken): kotlin.String

/**
 * Checks a bundle and verifies every proof with Barretenberg. `crs_dir` is the zkPDF asset directory when
 * its full CRS is installed, so proving keeps working afterwards; without it only the two CRS points
 * verification needs are loaded. The JSON result carries `verified` and the error codes.
 */
@Throws(ZkException::class)
public expect fun `zkpassportVerify`(`requestJson`: kotlin.String, `crsDir`: kotlin.String?): kotlin.String

/**
 * [zkpassport_verify] for bundles of circuit versions before 0.22.0, with the Barretenberg 5 library that
 * [zkpassport_legacy_backend] opened. Every check other than the proofs themselves is the same.
 */
@Throws(ZkException::class)
public expect fun `zkpassportVerifyLegacy`(`requestJson`: kotlin.String): kotlin.String

@Throws(ZkException::class)
public expect fun `zkpdfCheck`(`input`: ZkPdfProveInput): ZkPdfPlan

/**
 * Everything [zkpdf_verify] checks except the proofs themselves, without Barretenberg or its files: the bundle's
 * shape and its public inputs against the statement. The bundle holds only when every segment's proof also
 * verifies under its circuit's pinned key, which the caller has checked elsewhere ([ultrahonk_verify]).
 */
@Throws(ZkException::class)
public expect fun `zkpdfPolicy`(`spec`: ZkPdfVerifierSpec, `bundle`: ZkPdfBundle): ZkPdfVerified

@Throws(ZkException::class)
public expect fun `zkpdfProve`(`input`: ZkPdfProveInput, `cancel`: ZkCancelToken, `progress`: ZkProgress): ZkPdfProveOutput

@Throws(ZkException::class)
public expect fun `zkpdfVerify`(`spec`: ZkPdfVerifierSpec, `bundle`: ZkPdfBundle, `assetsDir`: kotlin.String): ZkPdfVerified

@Throws(ZkException::class)
public expect fun `zktlsProve`(`channel`: ZkTlsChannel, `request`: ZkTlsRequest, `choose`: ZkTlsRevealChooser, `cancel`: ZkCancelToken, `requestHash`: kotlin.ByteArray, `verifierStaticPublic`: kotlin.ByteArray, `extraRootsDer`: List<kotlin.ByteArray>): ZkTlsTranscript

@Throws(ZkException::class)
public expect fun `zktlsVerify`(`channel`: ZkTlsChannel, `expectedHost`: kotlin.String, `port`: kotlin.UShort, `maxSent`: kotlin.UInt, `maxRecv`: kotlin.UInt, `mode`: kotlin.String, `cancel`: ZkCancelToken, `requestHash`: kotlin.ByteArray, `verifierStaticPrivate`: kotlin.ByteArray, `extraRootsDer`: List<kotlin.ByteArray>, `issuer`: ZkTlsReceiptIssuer): ZkTlsVerified

/**
 * zlib (RFC 1950) compression of `data` at the default level, as java.util.zip.Deflater writes it.
 */
@Throws(ZkException::class)
public expect fun `zlibCompress`(`data`: kotlin.ByteArray): kotlin.ByteArray

/**
 * The zlib stream `data` decompressed, or a gzip one (it starts 1f 8b; members are joined); more than `limit` bytes
 * is ResourceExhausted "too_large", a stream that stops early or is damaged is InvalidInput "truncated".
 */
@Throws(ZkException::class)
public expect fun `zlibDecompress`(`data`: kotlin.ByteArray, `limit`: kotlin.ULong): kotlin.ByteArray

