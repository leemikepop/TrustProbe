package io.github.leemikepop.trustprobe.core.report

import io.github.leemikepop.trustprobe.core.EngineEvent
import io.github.leemikepop.trustprobe.core.ForwardReason
import io.github.leemikepop.trustprobe.core.evidence.RequestEvidence
import io.github.leemikepop.trustprobe.core.evidence.RequestEvidenceParser
import io.github.leemikepop.trustprobe.core.probe.HostVerdict
import io.github.leemikepop.trustprobe.core.probe.InconclusiveReason
import io.github.leemikepop.trustprobe.core.probe.OutcomeKind
import io.github.leemikepop.trustprobe.core.probe.ProbeCase
import io.github.leemikepop.trustprobe.core.probe.ProbeResult
import io.github.leemikepop.trustprobe.core.probe.RejectStage
import io.github.leemikepop.trustprobe.core.probe.Severity
import io.github.leemikepop.trustprobe.core.probe.Verdict
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportRendererTest {
    private fun result(case: ProbeCase, kind: OutcomeKind, evidence: RequestEvidence? = null) = ProbeResult(
        case, kind,
        if (kind == OutcomeKind.REJECTED) RejectStage.ALERT_OR_CLOSE_DURING_HANDSHAKE else null,
        null, "TLSv1.3", evidence, 120,
    )

    private fun probed(host: String, at: Long, case: ProbeCase, kind: OutcomeKind, ev: RequestEvidence? = null) =
        EngineEvent.Probed(host, at, result(case, kind, ev))

    private fun build(events: List<EngineEvent>, label: String = "Demo") =
        ReportBuilder.build("com.example", label, 1_700_000_000_000, 1_700_000_042_000, events)

    @Test
    fun buildsHostVerdictsFromEvents() {
        val report = build(
            listOf(
                EngineEvent.Forwarded("10.0.0.1", 1, ForwardReason.NO_SNI),
                probed("api.example.com", 2, ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.REJECTED),
                EngineEvent.Forwarded("plain.example.com", 3, ForwardReason.NOT_TLS),
                EngineEvent.QuicDropped("quic.example.com", 4),
            ),
        )
        assertEquals(listOf("10.0.0.1", "api.example.com"), report.hosts.map { it.host })
        val noSni = report.hosts.single { it.host == "10.0.0.1" }
        assertEquals(Verdict.INCONCLUSIVE, noSni.verdict)
        assertEquals(InconclusiveReason.NO_SNI, noSni.reason)
        assertEquals(Verdict.PASS, report.hosts.single { it.host == "api.example.com" }.verdict)
        assertEquals(2, report.hosts.size)
        assertEquals(Verdict.PASS, report.appVerdict)
        val md = ReportRenderer.markdown(report)
        assertTrue(md.contains("- Not TLS on a TLS port (1): plain.example.com"))
        assertTrue(md.contains("- QUIC dropped (1): quic.example.com"))
    }

    @Test
    fun passByCloseAfterHandshakeHasANote() {
        val closed = result(ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.REJECTED).copy(rejectStage = RejectStage.CLOSED_AFTER_HANDSHAKE)
        val report = build(
            listOf(
                EngineEvent.Probed("pinned.example.com", 1, closed),
                probed("plain.example.com", 2, ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.REJECTED),
            ),
        )
        assertEquals(listOf(true, false), report.hosts.map { it.closedAfterHandshake })
        val rows = ReportRenderer.markdown(report).lines().filter { it.startsWith("| ") && it.contains("example.com") }
        val note = "handshake completed, then closed without sending data (post-handshake check such as pinning, or an idle close)"
        assertTrue(rows.single { it.contains("pinned") }.contains("| PASS |"))
        assertTrue(rows.single { it.contains("pinned") }.contains(note))
        assertFalse(rows.single { it.contains("plain") }.contains(note))
    }

    @Test
    fun storedHostVerdictWithoutTheNoteStillDecodes() {
        val old = """{"host":"a.com","verdict":"PASS","severity":null,"reason":null,"casesRun":["T2_UNTRUSTED_CA"],"selfSignedUntested":true,"hostnameUntested":false}"""
        assertFalse(Json.decodeFromString(HostVerdict.serializer(), old).closedAfterHandshake)
    }

    @Test
    fun summaryCountsInconclusiveHosts() {
        val report = build(
            listOf(
                probed("v.com", 1, ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.ACCEPTED),
                probed("p.com", 2, ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.REJECTED),
                probed("i.com", 3, ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.TIMEOUT),
                EngineEvent.Forwarded("10.0.0.1:443", 4, ForwardReason.NO_SNI),
            ),
        )
        assertTrue(ReportRenderer.markdown(report).contains("**VULNERABLE**, 1 of 4 hosts vulnerable, 2 inconclusive."))
    }

    @Test
    fun hostsOrderedByVerdict() {
        val report = build(
            listOf(
                probed("z-pass.com", 1, ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.REJECTED),
                probed("a-pass.com", 2, ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.REJECTED),
                probed("m-inc.com", 3, ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.TIMEOUT),
                probed("z-vuln.com", 4, ProbeCase.T3_WRONG_HOST, OutcomeKind.ACCEPTED),
                probed("b-vuln.com", 5, ProbeCase.T1_SELF_SIGNED, OutcomeKind.ACCEPTED),
            ),
        )
        assertEquals(listOf("b-vuln.com", "z-vuln.com", "m-inc.com", "a-pass.com", "z-pass.com"), report.hosts.map { it.host })
        assertEquals(Verdict.VULNERABLE, report.appVerdict)
    }

    @Test
    fun markdownContainsTableAndEvidence() {
        val ev = RequestEvidenceParser.parse("GET /v1/me?x=1 HTTP/1.1\r\nHost: bad.example.com\r\nX-Token: abcdefgh12345\r\n\r\n".toByteArray())
        val md = ReportRenderer.markdown(build(listOf(probed("bad.example.com", 1, ProbeCase.T3_WRONG_HOST, OutcomeKind.ACCEPTED, ev))))
        assertTrue(md.startsWith("# TrustProbe report: Demo"))
        assertTrue(md.contains("| Host | Verdict | Severity / reason | Cases run | Notes |"))
        assertTrue(md.contains("| bad.example.com | VULNERABLE | ${Severity.ACCEPTS_ANY_CERT.name} | T3_WRONG_HOST |"))
        assertTrue(md.contains("2023-11-14T22:13:20Z"))
        assertTrue(md.contains("(42s)"))
        assertTrue(md.contains("## Evidence"))
        assertTrue(md.contains("- Method: GET"))
        assertTrue(md.contains("- Host: bad.example.com"))
        assertTrue(md.contains("X-Token: abcd"))
        assertFalse(md.contains("abcdefgh12345"))
    }

    @Test
    fun jsonRoundTrips() {
        val ev = RequestEvidenceParser.parse("GET / HTTP/1.1\r\nHost: a.com\r\n\r\n".toByteArray())
        val report = build(
            listOf(
                probed("a.com", 1, ProbeCase.T1_SELF_SIGNED, OutcomeKind.ACCEPTED, ev),
                EngineEvent.Forwarded("b.com", 2, ForwardReason.HOST_DONE),
                EngineEvent.QuicDropped("c.com", 3),
            ),
        )
        val text = ReportRenderer.json(report)
        assertEquals(report, Json.decodeFromString(Report.serializer(), text))
    }

    @Test
    fun exportsNeverContainRawHeaderValue() {
        val secret = "s3cr3t-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789"
        val ev = RequestEvidenceParser.parse(
            "POST /login?token=$secret HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $secret\r\n\r\n".toByteArray(),
        )
        val report = build(listOf(probed("api.example.com", 1, ProbeCase.T3_WRONG_HOST, OutcomeKind.ACCEPTED, ev)))
        val md = ReportRenderer.markdown(report)
        val json = ReportRenderer.json(report)
        assertTrue(md.contains("Authorization"))
        assertFalse(md.contains(secret))
        assertFalse(json.contains(secret))
        assertFalse(md.contains("ABCDEFGHIJ"))
        assertFalse(json.contains("ABCDEFGHIJ"))
    }

    @Test
    fun markdownEscapesTableCells() {
        val md = ReportRenderer.markdown(build(listOf(probed("evil|host\nname.com", 1, ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.REJECTED)), "Ap|p\nX"))
        assertTrue(md.contains("| evil\\|host name.com | PASS |"))
        assertEquals("# TrustProbe report: Ap\\|p X", md.lines().first())
        val row = md.lines().single { it.startsWith("| evil") }
        assertEquals(6, row.replace("\\|", "").count { it == '|' })
    }

    @Test
    fun markdownNeutralisesInjection() {
        val nasty = "<img src=x onerror=alert(1)>`code`[a](http://evil) # end\\"
        val ev = RequestEvidence(
            "HTTP/1.1", nasty, nasty, "# $nasty",
            listOf(io.github.leemikepop.trustprobe.core.evidence.RedactedHeader(nasty, nasty, 5)), 10,
        )
        val md = ReportRenderer.markdown(
            build(listOf(probed(nasty, 1, ProbeCase.T3_WRONG_HOST, OutcomeKind.ACCEPTED, ev)), nasty),
        )
        assertFalse(md.contains("<img"))
        assertFalse(md.contains("](http"))
        assertFalse(md.contains(" "))
        assertFalse(Regex("(?<!\\\\)`").containsMatchIn(md))
        assertFalse(md.lines().any { it.startsWith("# ") && !it.startsWith("# TrustProbe report: ") })
        val rows = md.lines().filter { it.startsWith("| ") }
        assertEquals(3, rows.size)
        for (row in rows) assertEquals(6, row.replace("\\\\", "").replace("\\|", "").count { it == '|' })
    }

    @Test
    fun detailIsCappedAndNotRendered() {
        val detail = "a".repeat(500) + "\n" + "b".repeat(500)
        val r = result(ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.ERROR).copy(detail = detail)
        val report = build(listOf(EngineEvent.Probed("h.com", 1, r)))
        val decoded = Json.decodeFromString(Report.serializer(), ReportRenderer.json(report))
        val got = (decoded.events.single() as EngineEvent.Probed).result.detail!!
        assertTrue(got.length <= 200)
        assertTrue(got.none { it < ' ' })
        assertFalse(ReportRenderer.markdown(report).contains("aaaaaaaaaa"))
    }

    @Test
    fun outOfOrderEventsAreSortedBeforeVerdicts() {
        fun ev(path: String) = RequestEvidenceParser.parse("GET $path HTTP/1.1\r\nHost: h.com\r\n\r\n".toByteArray())
        val report = build(
            listOf(
                probed("h.com", 5, ProbeCase.T3_WRONG_HOST, OutcomeKind.ACCEPTED, ev("/late")),
                probed("h.com", 1, ProbeCase.T1_SELF_SIGNED, OutcomeKind.ACCEPTED, ev("/early")),
                probed("h.com", 3, ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.REJECTED),
            ),
        )
        assertEquals(
            listOf(ProbeCase.T1_SELF_SIGNED, ProbeCase.T2_UNTRUSTED_CA, ProbeCase.T3_WRONG_HOST),
            report.hosts.single().casesRun,
        )
        assertEquals(listOf(1L, 3L, 5L), report.events.map { it.atMillis })
        val md = ReportRenderer.markdown(report)
        assertTrue(md.contains("- Path: /early"))
        assertFalse(md.contains("/late"))
    }

    @Test
    fun evidenceSkipsAcceptedResultsWithoutEvidence() {
        val ev = RequestEvidenceParser.parse("GET /second HTTP/1.1\r\nHost: h.com\r\n\r\n".toByteArray())
        val md = ReportRenderer.markdown(
            build(
                listOf(
                    probed("h.com", 1, ProbeCase.T1_SELF_SIGNED, OutcomeKind.ACCEPTED, null),
                    probed("h.com", 2, ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.ACCEPTED, ev),
                ),
            ),
        )
        assertTrue(md.contains("- Path: /second"))
    }

    @Test
    fun notTestedCountsDistinctHostsWithoutVerdict() {
        val md = ReportRenderer.markdown(
            build(
                listOf(
                    EngineEvent.Forwarded("x.com", 1, ForwardReason.NOT_TLS),
                    EngineEvent.Forwarded("x.com", 2, ForwardReason.NOT_TLS),
                    EngineEvent.Forwarded("y.com", 3, ForwardReason.NON_TLS_PORT),
                    EngineEvent.QuicDropped("x.com", 4),
                    EngineEvent.QuicDropped("q.com", 5),
                    probed("p.com", 6, ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.REJECTED),
                    EngineEvent.Forwarded("p.com", 7, ForwardReason.NOT_TLS),
                    EngineEvent.QuicDropped("p.com", 8),
                ),
            ),
        )
        assertTrue(md.contains("## Not tested"))
        assertTrue(md.contains("- Not TLS on a TLS port (1): x.com"))
        assertTrue(md.contains("- Other ports, forwarded untested (1): y.com"))
        assertTrue(md.contains("- QUIC dropped (2): x.com, q.com"))
    }

    @Test
    fun notTestedGroupsDestinationsByReasonInTimeOrder() {
        val report = build(
            listOf(
                EngineEvent.Forwarded("149.154.167.222:443", 1, ForwardReason.NOT_TLS),
                EngineEvent.Forwarded("192.168.1.1:853", 2, ForwardReason.NON_TLS_PORT),
                EngineEvent.Forwarded("91.108.56.195:443", 3, ForwardReason.NOT_TLS),
                EngineEvent.Forwarded("149.154.167.222:443", 4, ForwardReason.NOT_TLS),
                EngineEvent.Forwarded("10.0.0.1:443", 5, ForwardReason.NO_SNI),
                EngineEvent.Forwarded("done.example.com", 6, ForwardReason.HOST_DONE),
                EngineEvent.QuicDropped("142.250.1.1:443", 7),
            ),
        )
        assertEquals(
            NotTested(
                notTls = listOf("149.154.167.222:443", "91.108.56.195:443"),
                otherPorts = listOf("192.168.1.1:853"),
                quic = listOf("142.250.1.1:443"),
            ),
            NotTested.of(report),
        )
    }

    @Test
    fun reportWithOnlyNonTlsTrafficSaysWhyItIsEmpty() {
        val md = ReportRenderer.markdown(
            build(
                listOf(
                    EngineEvent.Forwarded("149.154.167.222:443", 1, ForwardReason.NOT_TLS),
                    EngineEvent.Forwarded("192.168.1.1:853", 2, ForwardReason.NON_TLS_PORT),
                ),
            ),
        )
        assertTrue(md.contains(ReportRenderer.ONLY_NON_TLS_NOTE))
        assertTrue(md.contains("- Not TLS on a TLS port (1): 149.154.167.222:443"))
    }

    @Test
    fun noOnlyNonTlsNoteWhenAHostWasTested() {
        val md = ReportRenderer.markdown(
            build(
                listOf(
                    EngineEvent.Forwarded("149.154.167.222:443", 1, ForwardReason.NOT_TLS),
                    probed("api.example.com", 2, ProbeCase.T2_UNTRUSTED_CA, OutcomeKind.REJECTED),
                ),
            ),
        )
        assertFalse(md.contains(ReportRenderer.ONLY_NON_TLS_NOTE))
    }

    @Test
    fun longNotTestedListsAreCappedAndEscaped() {
        val events = (1..25).map { EngineEvent.Forwarded("10.0.0.$it:443", it.toLong(), ForwardReason.NOT_TLS) } +
            EngineEvent.QuicDropped("evil|host", 30)
        val md = ReportRenderer.markdown(build(events))
        assertTrue(md.contains("- Not TLS on a TLS port (25): 10.0.0.1:443, "))
        assertTrue(md.contains("10.0.0.20:443, and 5 more"))
        assertFalse(md.contains("10.0.0.21:443"))
        assertTrue(md.contains("evil\\|host"))
    }

    @Test
    fun negativeDurationIsClampedToZero() {
        val md = ReportRenderer.markdown(ReportBuilder.build("p", "L", 5_000, 1_000, emptyList()))
        assertTrue(md.contains("(0s)"))
    }
}
