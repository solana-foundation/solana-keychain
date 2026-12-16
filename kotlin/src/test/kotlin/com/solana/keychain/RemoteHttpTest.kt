package com.solana.keychain

import org.junit.jupiter.api.assertTimeoutPreemptively
import java.net.InetAddress
import java.net.ServerSocket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.time.Duration
import java.time.temporal.ChronoUnit
import java.util.Optional
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

private fun assertRefused(
    code: SignerErrorCode,
    detail: String,
    block: () -> Unit,
) = assertFailsWith<SignerError> { block() }.let { assertEquals(code to detail, it.code to it.detail) }

private fun builder(url: String) = HttpRequest.newBuilder(URI(url))

private fun reply(
    status: String,
    headers: String = "",
    body: String = "",
) = "HTTP/1.1 $status\r\n${headers}Content-Length: ${body.length}\r\n\r\n$body"

private fun serve(
    response: String,
    stall: Boolean = false,
): Int {
    val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
    thread(isDaemon = true) {
        server.use {
            it.accept().use { socket ->
                val request = socket.getInputStream().bufferedReader()
                do {
                    val line = request.readLine()
                } while (!line.isNullOrEmpty())
                socket.getOutputStream().write(response.toByteArray())
                if (stall) request.read()
            }
        }
    }
    return server.localPort
}

private fun RemoteHttp.fetch(port: Int) = exchange(request(builder("http://127.0.0.1:$port/")), "test")

class RemoteHttpTest {
    @Test
    fun `http refused`() {
        assertRefused(SignerErrorCode.CONFIG_ERROR, "non-HTTPS request blocked: signer requests must use https") {
            RemoteHttp().send(builder("http://example.com"), "test")
        }
    }

    @Test
    fun `no redirects`() {
        val http = RemoteHttp()
        assertEquals(HttpClient.Redirect.NEVER, http.client.followRedirects())
        listOf("301 Moved Permanently", "302 Found", "303 See Other", "307 Temporary Redirect", "308 Permanent Redirect").forEach {
            assertRefused(SignerErrorCode.HTTP_ERROR, "HTTP redirect blocked: remote signer APIs must respond directly") {
                http.fetch(serve(reply(it, "Location: https://example.com/\r\n")))
            }
        }
        assertEquals(304, http.fetch(serve(reply("304 Not Modified", "Location: https://example.com/\r\n"))).status)
        assertEquals(300, http.fetch(serve(reply("300 Multiple Choices", body = "pick"))).status)
    }

    @Test
    fun `timeouts`() {
        val defaults = RemoteHttp()
        assertEquals(Optional.of(Duration.ofSeconds(5)), defaults.client.connectTimeout())
        assertEquals(Optional.of(Duration.ofSeconds(30)), defaults.request(builder("https://example.com")).timeout())
        val configured = RemoteHttp(Duration.ofSeconds(1), Duration.ofSeconds(2))
        assertEquals(Optional.of(Duration.ofSeconds(1)), configured.client.connectTimeout())
        assertEquals(Optional.of(Duration.ofSeconds(2)), configured.request(builder("https://example.com")).timeout())
        val nonPositive = RemoteHttp(Duration.ZERO, Duration.ofSeconds(-1))
        assertEquals(Optional.of(Duration.ofSeconds(5)), nonPositive.client.connectTimeout())
        assertEquals(Optional.of(Duration.ofSeconds(30)), nonPositive.request(builder("https://example.com")).timeout())
        val huge = RemoteHttp(ChronoUnit.FOREVER.duration, ChronoUnit.FOREVER.duration)
        assertEquals(Optional.of(Duration.ofDays(1)), huge.client.connectTimeout())
        assertEquals(Optional.of(Duration.ofDays(1)), huge.request(builder("https://example.com")).timeout())
        val stalled = serve("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab", stall = true)
        assertTimeoutPreemptively(Duration.ofSeconds(10)) {
            assertRefused(SignerErrorCode.HTTP_ERROR, "failed to read test response body") {
                RemoteHttp(requestTimeout = Duration.ofMillis(500)).fetch(stalled)
            }
        }
    }

    @Test
    fun `body capped`() {
        val http = RemoteHttp()
        assertEquals(MAX_RESPONSE_BYTES, http.fetch(serve(reply("200 OK", body = "a".repeat(MAX_RESPONSE_BYTES)))).body.size)
        assertRefused(SignerErrorCode.SERIALIZATION_ERROR, "test response exceeded maximum size") {
            http.fetch(serve(reply("200 OK", body = "a".repeat(MAX_RESPONSE_BYTES + 1))))
        }
        assertRefused(SignerErrorCode.HTTP_ERROR, "failed to read test response body") {
            http.fetch(serve("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab"))
        }
        assertRefused(SignerErrorCode.HTTP_ERROR, "request to test api failed") { http.send(builder("https://127.0.0.1:1/"), "test") }
        val silent = serve("", stall = true)
        Thread.currentThread().interrupt()
        assertRefused(SignerErrorCode.HTTP_ERROR, "request to test api failed") {
            http.send(builder("https://127.0.0.1:$silent/"), "test")
        }
        assertTrue(Thread.interrupted())
    }

    @Test
    fun `remote api error`() {
        val body = " bad\u0000\u0007\t\n${Char(0x2028)}${Char(0x2029)}${Char(0xFEFF)}request\r\n"
        val error = remoteApiError("create transaction", 500, body.toByteArray())
        assertEquals(SignerErrorCode.REMOTE_API_ERROR, error.code)
        assertEquals("create transaction 500: bad request", error.detail)
        assertEquals("Remote API error", error.message)
        assertEquals("op 400: [empty remote response]", remoteApiError("op", 400, " \u0001 ".toByteArray()).detail)
        assertEquals("op 502: ${"é".repeat(256)} [truncated]", remoteApiError("op", 502, "é".repeat(257).toByteArray()).detail)
        assertEquals("op 502: ${"é".repeat(256)}", remoteApiError("op", 502, "é".repeat(256).toByteArray()).detail)
    }
}
