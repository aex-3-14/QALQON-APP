package uz.qalqon.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import javax.net.ssl.SSLPeerUnverifiedException

class Quad9DohThrottleTest {

    @Test
    fun suppressesBurstFailuresWithinCooldownAndReportsSuppressedCountAfterCooldown() {
        val throttle = Quad9Doh.FailureLogThrottle(cooldownNs = 15_000_000_000L)
        val t0 = 1_000_000_000L

        assertEquals(0, throttle.recordFailure(t0))
        assertNull(throttle.recordFailure(t0 + 10_000_000L))
        assertNull(throttle.recordFailure(t0 + 27_000_000L))

        // After the 15s cooldown expires, next failure logs and reports the 2 suppressed ones.
        assertEquals(2, throttle.recordFailure(t0 + 15_000_000_000L))
        assertNull(throttle.recordFailure(t0 + 15_500_000_000L))
    }

    @Test
    fun resetAllowsImmediateLoggingOnNextOutage() {
        val throttle = Quad9Doh.FailureLogThrottle(cooldownNs = 15_000_000_000L)
        val t0 = 1_000_000_000L

        assertEquals(0, throttle.recordFailure(t0))
        assertNull(throttle.recordFailure(t0 + 5_000_000L))

        throttle.reset()
        assertEquals(0, throttle.recordFailure(t0 + 10_000_000L))
    }

    @Test
    fun classifiesExpectedTransportFailuresVsUnexpectedErrors() {
        assertTrue(Quad9Doh.isExpectedTransportFailure(ConnectException("Network is unreachable")))
        assertTrue(Quad9Doh.isExpectedTransportFailure(SocketTimeoutException("connect timed out")))
        assertTrue(Quad9Doh.isExpectedTransportFailure(IOException("stream reset")))
        assertFalse(Quad9Doh.isExpectedTransportFailure(SSLPeerUnverifiedException("Hostname not verified")))
        assertFalse(Quad9Doh.isExpectedTransportFailure(IllegalStateException("Unexpected protocol")))
    }

    @Test
    fun summarizeFailureFormatsRootCauseCleanly() {
        val wrapped = RuntimeException("outer", ConnectException("Failed to connect to /9.9.9.9:443"))
        assertEquals("ConnectException: Failed to connect to /9.9.9.9:443", Quad9Doh.summarizeFailure(wrapped))
        assertEquals("IOException", Quad9Doh.summarizeFailure(IOException("")))
    }
}
