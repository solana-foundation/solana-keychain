package com.solana.keychain

import org.bouncycastle.math.ec.rfc8032.Ed25519
import java.math.BigInteger
import java.security.MessageDigest
import java.util.Base64

private val ED25519_SPKI_PREFIX = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)

// BigInteger.TWO is missing on older Android.
private val TWO = BigInteger.valueOf(2)
private val P = TWO.pow(255) - 19.toBigInteger()
private val L = TWO.pow(252) + BigInteger("27742317777372353535851937790883648493")
private val D = ((-121665).toBigInteger() * 121666.toBigInteger().modInverse(P)).mod(P)
private val D2 = (D * TWO).mod(P)
private val SQRT_M1 = TWO.modPow((P - BigInteger.ONE) / 4.toBigInteger(), P)
private val EIGHT = 8.toBigInteger()
private val IDENTITY = Point(BigInteger.ZERO, BigInteger.ONE)
private val BASE =
    Point(
        BigInteger("15112221349535400772501151409588531511454012693041857206046113283949847762202"),
        BigInteger("46316835694926478169428394003475163141307993866256225615783033603165251855960"),
    )

private val PEM_BLOCK = Regex("""(?:^|\n)-----BEGIN ([^\n]*)-----\r?\n(.*?)\n-----END \1-----""", RegexOption.DOT_MATCHES_ALL)

internal fun signatureFromBytes(
    raw: ByteArray,
    provider: String,
): ByteArray {
    if (raw.size != Ed25519.SIGNATURE_SIZE) {
        throw SignerError(
            SignerErrorCode.SIGNING_FAILED,
            "invalid signature length from $provider: expected ${Ed25519.SIGNATURE_SIZE} bytes, got ${raw.size}",
        )
    }
    return raw.copyOf()
}

internal fun verifyEd25519(
    pubkey: ByteArray,
    message: ByteArray,
    signature: ByteArray,
): Boolean {
    if (pubkey.size != Ed25519.PUBLIC_KEY_SIZE || signature.size != Ed25519.SIGNATURE_SIZE) return false
    val a = decodePoint(pubkey) ?: return false
    val r = decodePoint(signature.copyOf(32)) ?: return false
    val s = littleEndian(signature.copyOfRange(32, 64))
    if (s >= L) return false
    val digest =
        MessageDigest.getInstance("SHA-512").run {
            update(signature, 0, 32)
            update(pubkey)
            digest(message)
        }
    val k = littleEndian(digest).mod(L)
    val left = multiply(EIGHT, multiply(s, BASE))
    val right = multiply(EIGHT, add(r, multiply(k, a)))
    return (left.x * right.z - right.x * left.z).mod(P).signum() == 0 &&
        (left.y * right.z - right.y * left.z).mod(P).signum() == 0
}

internal class Point(
    val x: BigInteger,
    val y: BigInteger,
    val z: BigInteger = BigInteger.ONE,
    val t: BigInteger = (x * y).mod(P),
)

// ZIP-215 (https://zips.z.cash/zip-0215): y >= p and a set sign bit on x = 0 are accepted.
internal fun decodePoint(encoded: ByteArray): Point? {
    val y = littleEndian(encoded).clearBit(255).mod(P)
    val x2 = ((y * y - BigInteger.ONE) * (D * y * y + BigInteger.ONE).modInverse(P)).mod(P)
    val candidate = x2.modPow((P + 3.toBigInteger()) / EIGHT, P)
    val root = if ((candidate * candidate - x2).mod(P).signum() == 0) candidate else (candidate * SQRT_M1).mod(P)
    if ((root * root - x2).mod(P).signum() != 0) return null
    return Point(if (root.testBit(0) == (encoded[31] < 0)) root else (P - root).mod(P), y)
}

private fun add(
    a: Point,
    b: Point,
): Point {
    val minus = ((a.y - a.x) * (b.y - b.x)).mod(P)
    val plus = ((a.y + a.x) * (b.y + b.x)).mod(P)
    val c = (D2 * a.t * b.t).mod(P)
    val d = (TWO * a.z * b.z).mod(P)
    val e = plus - minus
    val f = d - c
    val g = d + c
    val h = plus + minus
    return Point((e * f).mod(P), (g * h).mod(P), (f * g).mod(P), (e * h).mod(P))
}

private fun multiply(
    scalar: BigInteger,
    point: Point,
): Point =
    (scalar.bitLength() - 1 downTo 0).fold(IDENTITY) { acc, bit ->
        add(acc, acc).let { if (scalar.testBit(bit)) add(it, point) else it }
    }

private fun littleEndian(bytes: ByteArray) = BigInteger(1, bytes.reversedArray())

internal fun verifySignature(
    pubkey: ByteArray,
    message: ByteArray,
    signature: ByteArray,
) {
    if (!verifyEd25519(pubkey, message, signature)) {
        throw SignerError(
            SignerErrorCode.SIGNING_FAILED,
            "signature verification failed: the returned signature does not match the public key",
        )
    }
}

internal fun extractAndVerifyReturnedSignature(
    returnedTransaction: ByteArray,
    pubkey: ByteArray,
    originalMessage: ByteArray,
    provider: String,
): ByteArray {
    val parsed =
        try {
            parseWireTransaction(returnedTransaction, pubkey)
        } catch (e: SignerError) {
            if (e.code != SignerErrorCode.SERIALIZATION_ERROR) throw e
            throw SignerError(
                SignerErrorCode.SERIALIZATION_ERROR,
                "failed to deserialize signed transaction returned by $provider",
                e,
            )
        }
    val signature = parsed.signatures.getOrNull(parsed.position)
    if (signature == null || signature.all { it == 0.toByte() }) {
        throw SignerError(SignerErrorCode.SIGNING_FAILED, "signed transaction returned by $provider is missing the signer's signature")
    }
    verifySignature(pubkey, originalMessage, signature)
    return signature
}

internal fun publicKeyFromSpkiDer(der: ByteArray): ByteArray? =
    der
        .takeIf {
            it.size == ED25519_SPKI_PREFIX.size + Ed25519.PUBLIC_KEY_SIZE &&
                it.copyOf(ED25519_SPKI_PREFIX.size).contentEquals(ED25519_SPKI_PREFIX)
        }?.copyOfRange(ED25519_SPKI_PREFIX.size, der.size)

internal fun publicKeyFromSpkiPem(pem: String): ByteArray? {
    val body = PEM_BLOCK.find(pem)?.groupValues?.get(2) ?: return null
    val der =
        try {
            Base64.getDecoder().decode(body.filterNot { it.isWhitespace() })
        } catch (e: IllegalArgumentException) {
            return null
        }
    return publicKeyFromSpkiDer(der)
}

internal fun publicKeyFromRawEd25519(raw: ByteArray): ByteArray? = raw.takeIf { it.size == Ed25519.PUBLIC_KEY_SIZE }?.copyOf()
