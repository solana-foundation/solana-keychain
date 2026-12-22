package com.solana.keychain

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.Socket
import java.net.URI
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory

internal const val MAX_RESPONSE_BYTES = 1 shl 20
private const val READ_CHUNK_BYTES = 8192
private val DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(5)
private val DEFAULT_REQUEST_TIMEOUT = Duration.ofSeconds(30)
private val MAX_TIMEOUT = Duration.ofDays(1)
private val FOLLOWED_REDIRECTS = setOf(301, 302, 303, 307, 308)
private val WORKERS: ExecutorService =
    Executors.newCachedThreadPool { task -> Thread(task, "keychain-remote-http").apply { isDaemon = true } }

internal class RemoteRequest(
    val uri: URI,
    val method: String = "GET",
    val headers: Map<String, String> = emptyMap(),
    val body: ByteArray? = null,
)

internal class RemoteResponse(
    val status: Int,
    val body: ByteArray,
)

// java.net.http is not on Android, so this stays on HttpURLConnection.
internal class RemoteHttp(
    connectTimeout: Duration = DEFAULT_CONNECT_TIMEOUT,
    requestTimeout: Duration = DEFAULT_REQUEST_TIMEOUT,
) {
    private val connectTimeout = positiveOr(connectTimeout, DEFAULT_CONNECT_TIMEOUT)
    private val requestTimeout = positiveOr(requestTimeout, DEFAULT_REQUEST_TIMEOUT)

    internal fun open(request: RemoteRequest): HttpURLConnection {
        val connection = request.uri.toURL().openConnection() as HttpURLConnection
        connection.instanceFollowRedirects = false
        connection.useCaches = false
        connection.connectTimeout = millis(connectTimeout)
        connection.readTimeout = millis(requestTimeout)
        connection.requestMethod = request.method
        request.headers.forEach { (name, value) -> connection.setRequestProperty(name, value) }
        return connection
    }

    fun send(
        request: RemoteRequest,
        provider: String,
    ): RemoteResponse {
        if (!"https".equals(request.uri.scheme, ignoreCase = true)) {
            throw SignerError(SignerErrorCode.CONFIG_ERROR, "non-HTTPS request blocked: signer requests must use https")
        }
        return exchange(request, provider)
    }

    internal fun exchange(
        request: RemoteRequest,
        provider: String,
    ): RemoteResponse {
        val deadline = System.nanoTime() + requestTimeout.toNanos()
        val connection =
            try {
                open(request)
            } catch (e: IOException) {
                throw SignerError(SignerErrorCode.HTTP_ERROR, "request to $provider api failed", e)
            }
        val sockets = (connection as? HttpsURLConnection)?.let { SocketTracker(it.sslSocketFactory).also(it::setSSLSocketFactory) }
        val reading = AtomicBoolean(false)
        // readTimeout bounds one read, not the exchange, so the caller waits on a worker and closes its sockets at the deadline.
        val task = WORKERS.submit(Callable { perform(connection, request, provider, deadline, reading) })
        try {
            return task.get(requestTimeout.toNanos(), TimeUnit.NANOSECONDS)
        } catch (e: ExecutionException) {
            throw e.cause as? SignerError ?: SignerError(SignerErrorCode.HTTP_ERROR, "request to $provider api failed", e.cause)
        } catch (e: TimeoutException) {
            abandon(task, connection, sockets)
            val detail = if (reading.get()) "failed to read $provider response body" else "request to $provider api failed"
            throw SignerError(SignerErrorCode.HTTP_ERROR, detail, e)
        } catch (e: InterruptedException) {
            abandon(task, connection, sockets)
            Thread.currentThread().interrupt()
            throw SignerError(SignerErrorCode.HTTP_ERROR, "request to $provider api failed", e)
        }
    }
}

private fun perform(
    connection: HttpURLConnection,
    request: RemoteRequest,
    provider: String,
    deadline: Long,
    reading: AtomicBoolean,
): RemoteResponse {
    try {
        val status =
            try {
                request.body?.let { body ->
                    connection.doOutput = true
                    connection.outputStream.use { it.write(body) }
                }
                connection.responseCode
            } catch (e: IOException) {
                throw SignerError(SignerErrorCode.HTTP_ERROR, "request to $provider api failed", e)
            }
        if (status in FOLLOWED_REDIRECTS && !connection.getHeaderField("Location").isNullOrEmpty()) {
            throw SignerError(SignerErrorCode.HTTP_ERROR, "HTTP redirect blocked: remote signer APIs must respond directly")
        }
        reading.set(true)
        val bytes =
            try {
                (if (status >= HttpURLConnection.HTTP_BAD_REQUEST) connection.errorStream else connection.inputStream)
                    ?.use { readCapped(it, deadline) } ?: ByteArray(0)
            } catch (e: IOException) {
                throw SignerError(SignerErrorCode.HTTP_ERROR, "failed to read $provider response body", e)
            }
        if (bytes.size > MAX_RESPONSE_BYTES) {
            throw SignerError(SignerErrorCode.SERIALIZATION_ERROR, "$provider response exceeded maximum size")
        }
        // HttpURLConnection returns a body cut short of its Content-Length as if it were complete.
        if (hasBody(request.method, status) && bytes.size < (connection.getHeaderField("Content-Length")?.toLongOrNull() ?: 0)) {
            throw SignerError(SignerErrorCode.HTTP_ERROR, "failed to read $provider response body")
        }
        return RemoteResponse(status, bytes)
    } finally {
        connection.disconnect()
    }
}

// Closing the socket ends a read in progress at once. disconnect() alone waits for that read, so neither runs on the caller's thread.
private fun abandon(
    task: Future<*>,
    connection: HttpURLConnection,
    sockets: SocketTracker?,
) {
    task.cancel(true)
    WORKERS.execute {
        sockets?.close()
        connection.disconnect()
    }
}

// HttpURLConnection does not expose its socket; the factory that opens it does.
private class SocketTracker(
    private val factory: SSLSocketFactory,
) : SSLSocketFactory() {
    private val opened = mutableListOf<Socket>()
    private var closed = false

    @Synchronized
    fun close() {
        closed = true
        opened.forEach { runCatching { it.close() } }
    }

    @Synchronized
    private fun track(socket: Socket): Socket {
        opened += socket
        if (closed) socket.close()
        return socket
    }

    override fun getDefaultCipherSuites(): Array<String> = factory.defaultCipherSuites

    override fun getSupportedCipherSuites(): Array<String> = factory.supportedCipherSuites

    override fun createSocket(): Socket = track(factory.createSocket())

    override fun createSocket(
        socket: Socket,
        host: String,
        port: Int,
        autoClose: Boolean,
    ): Socket = track(factory.createSocket(socket, host, port, autoClose))

    override fun createSocket(
        host: String,
        port: Int,
    ): Socket = track(factory.createSocket(host, port))

    override fun createSocket(
        host: String,
        port: Int,
        local: InetAddress,
        localPort: Int,
    ): Socket = track(factory.createSocket(host, port, local, localPort))

    override fun createSocket(
        host: InetAddress,
        port: Int,
    ): Socket = track(factory.createSocket(host, port))

    override fun createSocket(
        host: InetAddress,
        port: Int,
        local: InetAddress,
        localPort: Int,
    ): Socket = track(factory.createSocket(host, port, local, localPort))
}

private fun hasBody(
    method: String,
    status: Int,
): Boolean =
    method != "HEAD" && status >= HttpURLConnection.HTTP_OK && status != HttpURLConnection.HTTP_NO_CONTENT &&
        status != HttpURLConnection.HTTP_NOT_MODIFIED

private fun readCapped(
    body: InputStream,
    deadline: Long,
): ByteArray {
    val bytes = ByteArrayOutputStream()
    val chunk = ByteArray(READ_CHUNK_BYTES)
    while (bytes.size() <= MAX_RESPONSE_BYTES) {
        if (System.nanoTime() >= deadline) throw IOException("request deadline passed")
        val read = body.read(chunk, 0, minOf(chunk.size, MAX_RESPONSE_BYTES + 1 - bytes.size()))
        if (read < 0) break
        bytes.write(chunk, 0, read)
    }
    return bytes.toByteArray()
}

// The provider's response body stays out of the error: it is untrusted and may carry key material.
internal fun remoteApiError(
    opContext: String,
    status: Int,
): SignerError = SignerError(SignerErrorCode.REMOTE_API_ERROR, "$opContext failed with status $status")

private fun positiveOr(
    value: Duration,
    default: Duration,
): Duration = value.takeUnless { it.isNegative || it.isZero }?.coerceAtMost(MAX_TIMEOUT) ?: default

// HttpURLConnection reads a zero timeout as "wait forever".
private fun millis(timeout: Duration): Int = timeout.toMillis().coerceAtLeast(1).toInt()
