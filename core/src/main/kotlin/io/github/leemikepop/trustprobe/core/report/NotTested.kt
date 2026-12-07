package io.github.leemikepop.trustprobe.core.report

import io.github.leemikepop.trustprobe.core.EngineEvent
import io.github.leemikepop.trustprobe.core.ForwardReason

/**
 * Destinations a session saw but could not test, by why. Each list is distinct, in time order,
 * and leaves out hosts that have a verdict.
 *
 * - [notTls]: a TLS port (443) carrying something that is not TLS, such as an app's own
 *   encrypted protocol. Forwarded untouched; there is no certificate to judge.
 * - [otherPorts]: TCP to a port that is not probed. Forwarded untouched.
 * - [quic]: UDP to a TLS port, dropped so the app falls back to TLS over TCP.
 */
data class NotTested(
    val notTls: List<String>,
    val otherPorts: List<String>,
    val quic: List<String>,
) {
    val isEmpty: Boolean get() = notTls.isEmpty() && otherPorts.isEmpty() && quic.isEmpty()

    companion object {
        fun of(r: Report): NotTested {
            val withVerdict = r.hosts.map { it.host }.toSet()
            fun forwarded(reason: ForwardReason) = r.events
                .filter { it is EngineEvent.Forwarded && it.reason == reason }
                .map { it.host }
                .filter { it !in withVerdict }
                .distinct()
            val quic = r.events.filterIsInstance<EngineEvent.QuicDropped>()
                .map { it.host }
                .filter { it !in withVerdict }
                .distinct()
            return NotTested(forwarded(ForwardReason.NOT_TLS), forwarded(ForwardReason.NON_TLS_PORT), quic)
        }
    }
}
