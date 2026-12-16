package com.solana.keychain

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.math.ec.rfc8032.Ed25519
import java.math.BigInteger
import java.util.Base64
import java.util.HexFormat
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

private const val VERIFY_FAILED = "signature verification failed: the returned signature does not match the public key"
private const val MISSING = "signed transaction returned by test is missing the signer's signature"

private val seed = ByteArray(32) { (it + 1).toByte() }
private val otherSeed = ByteArray(32) { (it + 33).toByte() }
private val publicKey = Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
private val otherKey = Ed25519PrivateKeyParameters(otherSeed, 0).generatePublicKey().encoded
private val message = byteArrayOf(2, 0, 0, 3) + otherKey + publicKey + ByteArray(32) + ByteArray(32) + byteArrayOf(0)
private val spki = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00) + publicKey

private fun sign(
    seed: ByteArray,
    bytes: ByteArray,
) = Ed25519Signer().run {
    init(true, Ed25519PrivateKeyParameters(seed, 0))
    update(bytes, 0, bytes.size)
    generateSignature()
}

private fun returned(signature: ByteArray) = byteArrayOf(2) + ByteArray(64) + signature + message

private fun assertRefused(
    code: SignerErrorCode,
    detail: String,
    block: () -> Unit,
) = assertFailsWith<SignerError> { block() }.let { assertEquals(code to detail, it.code to it.detail) }

class SignaturesTest {
    @Test
    fun `wrong length`() {
        listOf(0, 63, 65).forEach { size ->
            assertRefused(SignerErrorCode.SIGNING_FAILED, "invalid signature length from test: expected 64 bytes, got $size") {
                signatureFromBytes(ByteArray(size), "test")
            }
        }
        val raw = ByteArray(64) { 1 }
        val signature = signatureFromBytes(raw, "test")
        raw.fill(0)
        assertContentEquals(ByteArray(64) { 1 }, signature)
    }

    @Test
    fun `other key`() {
        val foreign = sign(otherSeed, message)
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) {
            extractAndVerifyReturnedSignature(returned(foreign), publicKey, message, "test")
        }
        assertRefused(
            SignerErrorCode.SIGNING_FAILED,
            VERIFY_FAILED,
        ) { signWireTransaction(byteArrayOf(0) + message, publicKey) { foreign } }
    }

    @Test
    fun `other bytes`() {
        val tampered = message.copyOf().also { it[it.size - 1] = 1 }
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) {
            extractAndVerifyReturnedSignature(returned(sign(seed, message)), publicKey, tampered, "test")
        }
        assertRefused(SignerErrorCode.SIGNING_FAILED, VERIFY_FAILED) {
            signWireTransaction(byteArrayOf(0) + message, publicKey) { sign(seed, tampered) }
        }
    }

    @Test
    fun `unsigned slot`() {
        assertRefused(SignerErrorCode.SIGNING_FAILED, MISSING) {
            extractAndVerifyReturnedSignature(returned(ByteArray(64)), publicKey, message, "test")
        }
        assertRefused(SignerErrorCode.SIGNING_FAILED, MISSING) {
            extractAndVerifyReturnedSignature(byteArrayOf(0) + message, publicKey, message, "test")
        }
    }

    @Test
    fun `malformed`() {
        assertRefused(SignerErrorCode.SERIALIZATION_ERROR, "failed to deserialize signed transaction returned by test") {
            extractAndVerifyReturnedSignature(byteArrayOf(0xFF.toByte(), 0x01, 0x02), publicKey, message, "test")
        }
    }

    @Test
    fun `good signature`() {
        val signature = sign(seed, message)
        assertContentEquals(signature, extractAndVerifyReturnedSignature(returned(signature), publicKey, message, "test"))
        val signed = signWireTransaction(byteArrayOf(0) + message, publicKey) { sign(seed, it) }
        assertContentEquals(returned(signature), Base64.getDecoder().decode(signed.encodedTransaction))
        assertContentEquals(signature, signed.signature)
        assertFalse(signed.isComplete)
    }

    @Test
    fun `zip215 vectors`() {
        val zcash = "Zcash".toByteArray()
        listOf(
            "0100000000000000000000000000000000000000000000000000000000000000" to
                "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000" to
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f0000000000000000000000000000000000000000000000000000000000000000",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a" to
                "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" to
                "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000080" to
                "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ).forEach { (hexKey, hexSignature) ->
            val key = HexFormat.of().parseHex(hexKey)
            val signature = HexFormat.of().parseHex(hexSignature)
            assertTrue(verifyEd25519(key, zcash, signature))
            assertFalse(Ed25519.verify(signature, 0, key, 0, zcash, 0, zcash.size))
        }
        val identity = HexFormat.of().parseHex("01".padEnd(64, '0'))
        val offCurve = HexFormat.of().parseHex("02".padEnd(64, '0'))
        assertNotNull(decodePoint(identity))
        assertNull(decodePoint(offCurve))
    }

    @Test
    fun `not a required signer`() {
        assertRefused(SignerErrorCode.SIGNING_FAILED, "pubkey is not a required signer of the transaction") {
            extractAndVerifyReturnedSignature(returned(sign(seed, message)), ByteArray(32) { 9 }, message, "test")
        }
    }

    @Test
    fun `unreduced s`() {
        val signature = sign(seed, message)
        val order = BigInteger.TWO.pow(252) + BigInteger("27742317777372353535851937790883648493")
        val unreduced = (BigInteger(1, signature.copyOfRange(32, 64).reversedArray()) + order).toByteArray()
        val tampered = signature.copyOf(32) + ByteArray(32) { unreduced.getOrElse(unreduced.size - 1 - it) { 0 } }
        assertTrue(verifyEd25519(publicKey, message, signature))
        assertFalse(verifyEd25519(publicKey, message, tampered))
    }

    @Test
    fun `spki der`() {
        assertContentEquals(publicKey, publicKeyFromSpkiDer(spki))
        assertNull(publicKeyFromSpkiDer(spki.copyOf().also { it[8] = 0x71 }))
        assertNull(publicKeyFromSpkiDer(spki.copyOf(40)))
    }

    @Test
    fun `spki pem`() {
        val pem = { key: ByteArray ->
            "-----BEGIN PUBLIC KEY-----\n${Base64.getEncoder().encodeToString(spki.copyOf(12) + key)}\n-----END PUBLIC KEY-----\n"
        }
        assertContentEquals(publicKey, publicKeyFromSpkiPem(pem(publicKey)))
        assertContentEquals(publicKey, publicKeyFromSpkiPem("issued by kms\n" + pem(publicKey)))
        assertContentEquals(publicKey, publicKeyFromSpkiPem(pem(publicKey) + "trailing"))
        assertContentEquals(otherKey, publicKeyFromSpkiPem(pem(otherKey) + pem(publicKey)))
        assertNull(publicKeyFromSpkiPem("not a pem"))
        assertNull(publicKeyFromSpkiPem("-----BEGIN PUBLIC KEY-----\n@@@@\n-----END PUBLIC KEY-----\n"))
    }

    @Test
    fun `raw key`() {
        val raw = publicKey.copyOf()
        val key = publicKeyFromRawEd25519(raw)
        raw.fill(0)
        assertContentEquals(publicKey, key)
        assertNull(publicKeyFromRawEd25519(publicKey.copyOf(31)))
    }
}
