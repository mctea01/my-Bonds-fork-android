package diw.wallet.app.ios

import diw.wallet.core.ios.secureRandomBytes
import diw.wallet.core.storage.ValueCipher
import kotlinx.cinterop.COpaquePointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.value
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.SecretKey
import platform.CoreFoundation.CFDictionaryAddValue
import platform.CoreFoundation.CFDictionaryCreateMutable
import platform.CoreFoundation.CFMutableDictionaryRef
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.CFTypeRef
import platform.CoreFoundation.CFTypeRefVar
import platform.CoreFoundation.kCFBooleanTrue
import platform.CoreFoundation.kCFTypeDictionaryKeyCallBacks
import platform.CoreFoundation.kCFTypeDictionaryValueCallBacks
import platform.Foundation.CFBridgingRelease
import platform.Foundation.CFBridgingRetain
import platform.Foundation.NSData
import platform.Foundation.NSFileManager
import platform.Foundation.NSFileProtectionCompleteUntilFirstUserAuthentication
import platform.Foundation.NSFileProtectionKey
import platform.Foundation.NSURL
import platform.Foundation.NSURLIsExcludedFromBackupKey
import platform.Foundation.dataWithContentsOfURL
import platform.Foundation.writeToURL
import platform.Security.SecItemAdd
import platform.Security.SecItemCopyMatching
import platform.Security.errSecSuccess
import platform.Security.kSecAttrAccessible
import platform.Security.kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
import platform.Security.kSecAttrAccount
import platform.Security.kSecAttrService
import platform.Security.kSecClass
import platform.Security.kSecClassGenericPassword
import platform.Security.kSecMatchLimit
import platform.Security.kSecMatchLimitOne
import platform.Security.kSecReturnData
import platform.Security.kSecValueData

/**
 * AES-256-GCM for stored values with a random key kept in the keychain (this device only, readable after the first
 * unlock); output is iv(12) || ciphertext || tag. Where the keychain refuses the app (a build signed without
 * entitlements, as for iDroid), the key is kept in a file with data protection next to the storage instead and
 * [inKeychain] is false.
 */
@OptIn(ExperimentalForeignApi::class)
class IosValueCipher(private val fallbackDir: NSURL) : ValueCipher {
    var inKeychain = true
        private set

    private val key: SecretKey by lazy { SecretKey(loadOrCreate()) }

    override suspend fun encrypt(plaintext: ByteArray, aad: ByteArray): ByteArray {
        val iv = secureRandomBytes(12)
        return iv + Crypto.encrypt(Algorithm.A256GCM, key, iv, plaintext, aad)
    }

    override suspend fun decrypt(ciphertext: ByteArray, aad: ByteArray): ByteArray {
        require(ciphertext.size > 12 + 16) { "ciphertext too short" }
        return Crypto.decrypt(Algorithm.A256GCM, key, ciphertext.copyOfRange(0, 12), ciphertext.copyOfRange(12, ciphertext.size), aad)
    }

    private fun loadOrCreate(): ByteArray {
        keychainRead()?.takeIf { it.size == 32 }?.let { return it }
        val file = fallbackDir.URLByAppendingPathComponent(FILE_NAME)!!
        val stored = NSData.dataWithContentsOfURL(file)?.toByteArray()?.takeIf { it.size == 32 }
        if (stored != null) {
            // A key from a run without keychain access stays in its file, so the storage keeps opening.
            inKeychain = false
            return stored
        }
        val fresh = secureRandomBytes(32)
        if (keychainAdd(fresh)) return fresh
        inKeychain = false
        NSFileManager.defaultManager.createDirectoryAtURL(fallbackDir, true, null, null)
        check(fresh.toNSData().writeToURL(file, true)) { "cannot write the storage key" }
        NSFileManager.defaultManager.setAttributes(mapOf<Any?, Any?>(NSFileProtectionKey to NSFileProtectionCompleteUntilFirstUserAuthentication), file.path!!, null)
        file.setResourceValue(true, NSURLIsExcludedFromBackupKey, null)
        return fresh
    }

    @OptIn(ExperimentalForeignApi::class)
    private fun keychainRead(): ByteArray? = memScoped {
        val service = retained(SERVICE)
        val account = retained(ACCOUNT)
        val query = dictionary(
            kSecClass to kSecClassGenericPassword,
            kSecAttrService to service,
            kSecAttrAccount to account,
            kSecReturnData to kCFBooleanTrue,
            kSecMatchLimit to kSecMatchLimitOne,
        )
        CFRelease(service)
        CFRelease(account)
        val result = alloc<CFTypeRefVar>()
        val status = SecItemCopyMatching(query, result.ptr)
        CFRelease(query)
        if (status != errSecSuccess) return@memScoped null
        (CFBridgingRelease(result.value) as? NSData)?.toByteArray()
    }

    @OptIn(ExperimentalForeignApi::class)
    private fun keychainAdd(key: ByteArray): Boolean {
        val service = retained(SERVICE)
        val account = retained(ACCOUNT)
        val data = CFBridgingRetain(key.toNSData())
        val query = dictionary(
            kSecClass to kSecClassGenericPassword,
            kSecAttrService to service,
            kSecAttrAccount to account,
            kSecAttrAccessible to kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData to data,
        )
        CFRelease(service)
        CFRelease(account)
        CFRelease(data)
        val status = SecItemAdd(query, null)
        CFRelease(query)
        return status == errSecSuccess
    }

    /** A CoreFoundation dictionary; it retains its keys and values, the caller releases it. */
    @OptIn(ExperimentalForeignApi::class)
    private fun dictionary(vararg entries: Pair<COpaquePointer?, COpaquePointer?>): CFMutableDictionaryRef? {
        val d = CFDictionaryCreateMutable(null, entries.size.convert(), kCFTypeDictionaryKeyCallBacks.ptr, kCFTypeDictionaryValueCallBacks.ptr)
        for ((k, v) in entries) CFDictionaryAddValue(d, k, v)
        return d
    }

    /** Kotlin strings cross to Objective-C as NSString. */
    private fun retained(text: String): CFTypeRef? = CFBridgingRetain(text)

    private companion object {
        const val SERVICE = "diw.wallet.app.storage"
        const val ACCOUNT = "diw-storage-v1"
        const val FILE_NAME = "storage-key.bin"
    }
}
