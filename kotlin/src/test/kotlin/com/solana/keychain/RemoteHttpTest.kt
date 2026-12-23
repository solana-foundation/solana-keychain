package com.solana.keychain

import org.junit.jupiter.api.assertTimeoutPreemptively
import org.junit.jupiter.api.io.TempDir
import java.net.InetAddress
import java.net.ServerSocket
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.time.Duration
import java.time.temporal.ChronoUnit
import java.util.concurrent.CountDownLatch
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

private fun assertRefused(
    code: SignerErrorCode,
    detail: String,
    block: () -> Unit,
) = assertFailsWith<SignerError> { block() }.let { assertEquals(code to detail, it.code to it.detail) }

private fun get(url: String) = RemoteRequest(URI(url))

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

private fun trickle(): Int {
    val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
    thread(isDaemon = true) {
        server.use {
            it.accept().use { socket ->
                val out = socket.getOutputStream()
                out.write("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n".toByteArray())
                runCatching {
                    repeat(1000) {
                        out.write('a'.code)
                        out.flush()
                        Thread.sleep(50)
                    }
                }
            }
        }
    }
    return server.localPort
}

private fun RemoteHttp.fetch(port: Int) = exchange(get("http://127.0.0.1:$port/"), "test")

private fun RemoteHttp.timeouts() = open(get("https://example.com")).let { it.connectTimeout to it.readTimeout }

private fun selfSigned(dir: Path): SSLContext {
    val file = dir.resolve("localhost.p12").toString()
    val keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString()
    val options = "-genkeypair -alias test -keyalg EC -dname CN=localhost -ext SAN=dns:localhost -storetype PKCS12 -storepass changeit"
    assertEquals(0, ProcessBuilder(listOf(keytool) + options.split(" ") + listOf("-keystore", file)).inheritIO().start().waitFor())
    val password = "changeit".toCharArray()
    val store = KeyStore.getInstance("PKCS12").apply { Files.newInputStream(Path.of(file)).use { load(it, password) } }
    val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, password) }
    val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
    return SSLContext.getInstance("TLS").apply { init(keys.keyManagers, trust.trustManagers, null) }
}

private fun workersBusy() =
    Thread.getAllStackTraces().any { (thread, stack) ->
        thread.name == "keychain-remote-http" && stack.any { it.className.startsWith("com.solana.keychain.RemoteHttp") }
    }

class RemoteHttpTest {
    // The last byte lands just before the deadline, so the read in progress has most of its own readTimeout left.
    @Test
    fun `no worker after deadline`(
        @TempDir dir: Path,
    ) {
        val tls = selfSigned(dir)
        val server = tls.serverSocketFactory.createServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val release = CountDownLatch(1)
        thread(isDaemon = true) {
            server.use {
                it.accept().use { socket ->
                    val request = socket.getInputStream().bufferedReader()
                    do {
                        val line = request.readLine()
                    } while (!line.isNullOrEmpty())
                    val out = socket.getOutputStream()
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n".toByteArray())
                    out.flush()
                    Thread.sleep(2_500)
                    out.write('a'.code)
                    out.flush()
                    release.await()
                }
            }
        }
        val platform = HttpsURLConnection.getDefaultSSLSocketFactory()
        HttpsURLConnection.setDefaultSSLSocketFactory(tls.socketFactory)
        try {
            val started = System.nanoTime()
            assertRefused(SignerErrorCode.HTTP_ERROR, "failed to read test response body") {
                RemoteHttp(requestTimeout = Duration.ofSeconds(3)).send(get("https://localhost:${server.localPort}/"), "test")
            }
            while (workersBusy()) {
                assertTrue(System.nanoTime() - started < Duration.ofMillis(4_500).toNanos(), "worker outlived the deadline")
                Thread.sleep(20)
            }
        } finally {
            HttpsURLConnection.setDefaultSSLSocketFactory(platform)
            release.countDown()
        }
    }

    @Test
    fun `http refused`() {
        assertRefused(SignerErrorCode.CONFIG_ERROR, "non-HTTPS request blocked: signer requests must use https") {
            RemoteHttp().send(get("http://example.com"), "test")
        }
    }

    @Test
    fun `no redirects`() {
        val http = RemoteHttp()
        assertFalse(http.open(get("https://example.com")).instanceFollowRedirects)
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
        assertEquals(5_000 to 30_000, RemoteHttp().timeouts())
        assertEquals(1_000 to 2_000, RemoteHttp(Duration.ofSeconds(1), Duration.ofSeconds(2)).timeouts())
        assertEquals(5_000 to 30_000, RemoteHttp(Duration.ZERO, Duration.ofSeconds(-1)).timeouts())
        assertEquals(86_400_000 to 86_400_000, RemoteHttp(ChronoUnit.FOREVER.duration, ChronoUnit.FOREVER.duration).timeouts())
        assertEquals(1 to 1, RemoteHttp(Duration.ofNanos(1), Duration.ofNanos(1)).timeouts())
        val stalled = serve("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab", stall = true)
        assertTimeoutPreemptively(Duration.ofSeconds(10)) {
            assertRefused(SignerErrorCode.HTTP_ERROR, "failed to read test response body") {
                RemoteHttp(requestTimeout = Duration.ofMillis(500)).fetch(stalled)
            }
        }
        // Bytes keep arriving inside readTimeout, so only the overall deadline can stop this one.
        val slow = trickle()
        assertTimeoutPreemptively(Duration.ofSeconds(5)) {
            assertRefused(SignerErrorCode.HTTP_ERROR, "failed to read test response body") {
                RemoteHttp(requestTimeout = Duration.ofMillis(500)).fetch(slow)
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
        assertRefused(SignerErrorCode.HTTP_ERROR, "request to test api failed") { http.send(get("https://127.0.0.1:1/"), "test") }
        val silent = serve("", stall = true)
        Thread.currentThread().interrupt()
        assertRefused(SignerErrorCode.HTTP_ERROR, "request to test api failed") {
            http.send(get("https://127.0.0.1:$silent/"), "test")
        }
        assertTrue(Thread.interrupted())
    }

    @Test
    fun `post body and headers`() {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val seen = StringBuilder()
        thread(isDaemon = true) {
            server.use {
                it.accept().use { socket ->
                    val input = socket.getInputStream()
                    while (!seen.endsWith("ping")) seen.append(input.read().toChar())
                    socket.getOutputStream().write(reply("400 Bad Request", body = "nope").toByteArray())
                }
            }
        }
        val request =
            RemoteRequest(URI("http://127.0.0.1:${server.localPort}/sign"), "POST", mapOf("X-Test" to "yes"), "ping".toByteArray())
        val response = RemoteHttp().exchange(request, "test")
        assertEquals(400 to "nope", response.status to String(response.body))
        assertTrue(seen.startsWith("POST /sign HTTP/1.1"))
        assertTrue(seen.contains("X-Test: yes"))
    }

    @Test
    fun `remote api error`() {
        val error = remoteApiError("create transaction", 500)
        assertEquals(SignerErrorCode.REMOTE_API_ERROR, error.code)
        assertEquals("create transaction failed with status 500", error.detail)
        assertEquals("Remote API error", error.message)
    }
}
