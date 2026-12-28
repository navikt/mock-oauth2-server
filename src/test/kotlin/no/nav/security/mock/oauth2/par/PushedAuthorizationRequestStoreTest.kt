package no.nav.security.mock.oauth2.par

import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldStartWith
import org.junit.jupiter.api.Test
import java.time.Duration
import java.time.Instant

internal class PushedAuthorizationRequestStoreTest {
    private var now: Instant = Instant.parse("2026-01-01T00:00:00Z")
    private val store = PushedAuthorizationRequestStore(lifetime = Duration.ofSeconds(60), now = { now }, limit = 2)

    @Test
    fun `pushed request should be found under a unique request_uri`() {
        val requestUri = push()

        requestUri shouldStartWith "urn:ietf:params:oauth:request_uri:"
        requestUri shouldNotBe push()
        store.find(requestUri).shouldNotBeNull().clientId shouldBe "client1"
    }

    @Test
    fun `pushed request should expire after its lifetime`() {
        val requestUri = push()

        now = now.plusSeconds(59)
        store.find(requestUri).shouldNotBeNull()

        now = now.plusSeconds(1)
        store.find(requestUri).shouldBeNull()
        store.consume(requestUri).shouldBeNull()
    }

    @Test
    fun `pushed request should only be consumed once`() {
        val requestUri = push()

        store.consume(requestUri).shouldNotBeNull()
        store.consume(requestUri).shouldBeNull()
        store.find(requestUri).shouldBeNull()
    }

    @Test
    fun `oldest pushed request should be dropped when the limit is exceeded`() {
        val oldest = push()
        val second = push()
        val third = push()

        store.find(oldest).shouldBeNull()
        store.find(second).shouldNotBeNull()
        store.find(third).shouldNotBeNull()
    }

    private fun push() = store.push("client_id=client1", "client1", "default")
}
