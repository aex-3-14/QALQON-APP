package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.qalqon.app.updates.ThreatStore
import java.io.File
import java.security.MessageDigest

class OwnApkScanTest {
    private val pkg = "uz.qalqon.security"
    private val cert = byteArrayOf(1, 2, 3)
    private val other = byteArrayOf(3, 2, 1)
    private val certSha = sha256(cert)
    private val otherSha = sha256(other)

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }

    @Test
    fun requiresExactPackageAndAllCurrentSigners() {
        fun matches(name: String?, signers: List<ByteArray>, expected: List<String> = listOf(certSha)) =
            ScanEngine.matchesOwnSigningIdentity(pkg, expected, name, signers)

        assertEquals("uz.qalqon.security", ScanEngine.OFFICIAL_PACKAGE_NAME)
        assertEquals(
            listOf("60700213be07130d5e2f11ec24ec5b6412d042724fbfef1266b85888fe4fba30"),
            ScanEngine.OFFICIAL_SIGNING_CERT_SHA256
        )

        assertTrue(matches(pkg, listOf(cert.clone())))
        assertTrue(matches(pkg, listOf(other, cert), listOf(certSha, otherSha)))
        assertFalse(matches("other.package", listOf(cert)))
        assertFalse(matches(null, listOf(cert)))
        assertFalse(matches(pkg, listOf(other)))
        assertFalse(matches(pkg, emptyList()))
        assertFalse(matches(pkg, emptyList(), emptyList()))
        assertFalse(matches(pkg, listOf(cert), listOf("")))
        assertFalse(matches(pkg, listOf(byteArrayOf()), listOf(sha256(byteArrayOf()))))
        assertFalse(matches(pkg, listOf(cert, other)))
        assertFalse(matches(pkg, listOf(cert), listOf(certSha, otherSha)))
    }

    @Test
    fun verifiedDownloadSkipsHeuristicsButNeverOverridesAMaliciousHash() {
        val apk = File.createTempFile("QALQON-", ".apk")
        try {
            val dex = SyntheticDexBuilder.build(
                classes = listOf(SyntheticDexBuilder.ClassDefSpec("Ltest/Main;", insns = listOf(0x000e))),
                methods = emptyList()
            )
            SyntheticDexBuilder.writeApk(apk, dexEntries = mapOf("classes.dex" to dex))
            fun scan(signer: ByteArray, match: ThreatStore.MatchSource = ThreatStore.MatchSource.NONE) =
                ScanEngine.scanDownloadedFileInternal(
                    file = apk,
                    matchHash = { match },
                    manifestProvider = {
                        ScanEngine.ApkManifestInfo(pkg, setOf("android.permission.REQUEST_INSTALL_PACKAGES"), true)
                    },
                    verifyOwnApk = { _, name ->
                        ScanEngine.matchesOwnSigningIdentity(pkg, listOf(certSha), name, listOf(signer))
                    }
                )

            val differentSigner = scan(other)
            assertEquals(Verdict.SUSPICIOUS, differentSigner.verdict)
            assertTrue(differentSigner.primaryReason().contains("Accessibility control"))
            val own = scan(cert)
            assertEquals(Verdict.CLEAN, own.verdict)
            assertEquals(ScanEngine.sha256(apk), own.sha256)
            assertEquals(Verdict.MALICIOUS, scan(cert, ThreatStore.MatchSource.DROIDWARE).verdict)
        } finally {
            apk.delete()
        }
    }
}
