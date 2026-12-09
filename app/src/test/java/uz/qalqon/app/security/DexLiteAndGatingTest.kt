package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.qalqon.app.updates.ThreatStore
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

internal object SyntheticDexBuilder {
    data class MethodRefSpec(val ownerDesc: String, val methodName: String)
    data class ClassDefSpec(
        val classDesc: String,
        val superDesc: String? = "Ljava/lang/Object;",
        val interfaceDescs: List<String> = emptyList(),
        val insns: List<Int> = emptyList()
    )

    private fun writeUleb128(out: ByteArrayOutputStream, value: Int) {
        var v = value
        while (true) {
            val b = v and 0x7f
            v = v ushr 7
            if (v == 0) {
                out.write(b)
                break
            } else {
                out.write(b or 0x80)
            }
        }
    }

    fun build(
        classes: List<ClassDefSpec>,
        methods: List<MethodRefSpec>,
        extraStrings: List<String> = emptyList()
    ): ByteArray {
        val strings = LinkedHashList<String>()
        fun addStr(s: String): Int = strings.indexOfOrAdd(s)

        val types = LinkedHashList<String>()
        fun addType(desc: String): Int {
            addStr(desc)
            return types.indexOfOrAdd(desc)
        }

        // Ensure at least one method_id exists if any class emits code.
        val effectiveMethods = if (methods.isEmpty() && classes.any { it.insns.isNotEmpty() }) {
            listOf(MethodRefSpec("Ljava/lang/Object;", "<init>"))
        } else {
            methods
        }

        for (m in effectiveMethods) {
            addType(m.ownerDesc)
            addStr(m.methodName)
        }
        for (c in classes) {
            addType(c.classDesc)
            c.superDesc?.let { addType(it) }
            c.interfaceDescs.forEach { addType(it) }
        }
        for (s in extraStrings) addStr(s)

        val stringIdsOff = 112
        val typeIdsOff = stringIdsOff + strings.size * 4
        val methodIdsOff = typeIdsOff + types.size * 4
        val classDefsOff = methodIdsOff + effectiveMethods.size * 8
        val dataStart = classDefsOff + classes.size * 32

        val dataStream = ByteArrayOutputStream()
        fun dataOffset(): Int = dataStart + dataStream.size()
        fun writeU16(v: Int) {
            dataStream.write(v and 0xff)
            dataStream.write((v ushr 8) and 0xff)
        }
        fun writeI32(v: Int) {
            dataStream.write(v and 0xff)
            dataStream.write((v ushr 8) and 0xff)
            dataStream.write((v ushr 16) and 0xff)
            dataStream.write((v ushr 24) and 0xff)
        }

        val stringDataOffs = IntArray(strings.size)
        for ((idx, s) in strings.items().withIndex()) {
            stringDataOffs[idx] = dataOffset()
            val utf8 = s.toByteArray(Charsets.UTF_8)
            writeUleb128(dataStream, s.length)
            dataStream.write(utf8)
            dataStream.write(0)
        }

        val ifaceOffs = IntArray(classes.size)
        val classDataOffs = IntArray(classes.size)
        for ((idx, c) in classes.withIndex()) {
            if (c.interfaceDescs.isNotEmpty()) {
                ifaceOffs[idx] = dataOffset()
                writeI32(c.interfaceDescs.size)
                for (iface in c.interfaceDescs) {
                    writeU16(types.indexOf(iface))
                }
            }
            if (c.insns.isNotEmpty()) {
                val codeOff = dataOffset()
                writeU16(1) // registers
                writeU16(0) // ins
                writeU16(1) // outs
                writeU16(0) // tries
                writeI32(0) // debug_info_off
                writeI32(c.insns.size)
                for (unit in c.insns) writeU16(unit)

                classDataOffs[idx] = dataOffset()
                writeUleb128(dataStream, 0) // static_fields_size
                writeUleb128(dataStream, 0) // instance_fields_size
                writeUleb128(dataStream, 1) // direct_methods_size
                writeUleb128(dataStream, 0) // virtual_methods_size
                writeUleb128(dataStream, 0) // method_idx_diff = 0
                writeUleb128(dataStream, 1) // access_flags = PUBLIC
                writeUleb128(dataStream, codeOff)
            }
        }

        val dataBytes = dataStream.toByteArray()
        val totalSize = dataStart + dataBytes.size
        val out = ByteArray(totalSize)
        val b = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)

        "dex\n035\u0000".toByteArray().copyInto(out)
        b.putInt(32, totalSize)
        b.putInt(36, 112)
        b.putInt(56, strings.size); b.putInt(60, stringIdsOff)
        b.putInt(64, types.size); b.putInt(68, typeIdsOff)
        b.putInt(88, effectiveMethods.size); b.putInt(92, methodIdsOff)
        b.putInt(96, classes.size); b.putInt(100, classDefsOff)

        for (i in strings.items().indices) b.putInt(stringIdsOff + i * 4, stringDataOffs[i])
        for ((i, desc) in types.items().withIndex()) b.putInt(typeIdsOff + i * 4, strings.indexOf(desc))
        for ((i, m) in effectiveMethods.withIndex()) {
            val base = methodIdsOff + i * 8
            b.putShort(base, types.indexOf(m.ownerDesc).toShort())
            b.putShort(base + 2, 0)
            b.putInt(base + 4, strings.indexOf(m.methodName))
        }
        for ((i, c) in classes.withIndex()) {
            val base = classDefsOff + i * 32
            b.putInt(base, types.indexOf(c.classDesc))
            b.putInt(base + 4, 1)
            b.putInt(base + 8, c.superDesc?.let { types.indexOf(it) } ?: -1)
            b.putInt(base + 12, ifaceOffs[i])
            b.putInt(base + 24, classDataOffs[i])
        }
        dataBytes.copyInto(out, dataStart)
        return out
    }

    fun stringIndexIn(
        classes: List<ClassDefSpec>,
        methods: List<MethodRefSpec>,
        extraStrings: List<String>,
        target: String
    ): Int {
        val strings = LinkedHashList<String>()
        val effectiveMethods = if (methods.isEmpty() && classes.any { it.insns.isNotEmpty() }) {
            listOf(MethodRefSpec("Ljava/lang/Object;", "<init>"))
        } else methods
        for (m in effectiveMethods) {
            strings.indexOfOrAdd(m.ownerDesc)
            strings.indexOfOrAdd(m.methodName)
        }
        for (c in classes) {
            strings.indexOfOrAdd(c.classDesc)
            c.superDesc?.let { strings.indexOfOrAdd(it) }
            c.interfaceDescs.forEach { strings.indexOfOrAdd(it) }
        }
        for (s in extraStrings) strings.indexOfOrAdd(s)
        return strings.indexOf(target)
    }

    fun writeApk(file: File, includeManifest: Boolean = true, dexEntries: Map<String, ByteArray> = emptyMap()) {
        ZipOutputStream(file.outputStream()).use { zip ->
            if (includeManifest) {
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(byteArrayOf(3, 0, 8, 0))
                zip.closeEntry()
            }
            for ((name, bytes) in dexEntries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
            if (dexEntries.isEmpty()) {
                zip.putNextEntry(ZipEntry("resources.arsc"))
                zip.write(byteArrayOf(2, 0, 12, 0))
                zip.closeEntry()
            }
        }
    }

    private class LinkedHashList<T> {
        private val list = ArrayList<T>()
        private val map = HashMap<T, Int>()
        val size: Int get() = list.size
        fun indexOfOrAdd(item: T): Int = map.getOrPut(item) {
            val idx = list.size
            list.add(item)
            idx
        }
        fun indexOf(item: T): Int = map.getValue(item)
        fun items(): List<T> = list
    }
}

class DexLiteAndGatingTest {

    @Test
    fun detectsInheritedSuperclassAndInterfaceCalls() {
        val dex = SyntheticDexBuilder.build(
            classes = listOf(
                SyntheticDexBuilder.ClassDefSpec("Lcom/evil/MidSms;", superDesc = "Landroid/telephony/SmsManager;"),
                SyntheticDexBuilder.ClassDefSpec(
                    "Lcom/evil/SubSms;",
                    superDesc = "Lcom/evil/MidSms;",
                    insns = listOf(0x006e, 0, 0, 0x006e, 1, 0, 0x000e)
                ),
                SyntheticDexBuilder.ClassDefSpec(
                    "Lcom/evil/CustomAcc;",
                    superDesc = "Ljava/lang/Object;",
                    interfaceDescs = listOf("Landroid/accessibilityservice/AccessibilityService;")
                ),
                SyntheticDexBuilder.ClassDefSpec(
                    "Lcom/evil/AccRunner;",
                    superDesc = "Ljava/lang/Object;",
                    interfaceDescs = listOf("Lcom/evil/CustomAcc;")
                )
            ),
            methods = listOf(
                SyntheticDexBuilder.MethodRefSpec("Lcom/evil/SubSms;", "sendTextMessage"),
                SyntheticDexBuilder.MethodRefSpec("Lcom/evil/AccRunner;", "performGlobalAction")
            )
        )

        val report = DexLite.analyze(dex)
        assertTrue(report.complete)
        assertTrue("sms-send" in report.inheritedInvoked)
        assertTrue("accessibility-control" in report.inheritedInvoked)
        assertTrue("sms-send" in report.references)
        assertTrue("accessibility-control" in report.references)
        assertFalse("sms-send" in report.invoked)
    }

    @Test
    fun capsInheritanceCyclesAndDepthWithoutHanging() {
        val cycleClasses = listOf(
            SyntheticDexBuilder.ClassDefSpec("Lcom/test/CycleA;", superDesc = "Lcom/test/CycleB;"),
            SyntheticDexBuilder.ClassDefSpec(
                "Lcom/test/CycleB;",
                superDesc = "Lcom/test/CycleA;",
                insns = listOf(0x006e, 0, 0, 0x000e)
            )
        )
        val cycleReport = DexLite.analyze(
            SyntheticDexBuilder.build(
                classes = cycleClasses,
                methods = listOf(SyntheticDexBuilder.MethodRefSpec("Lcom/test/CycleA;", "sendTextMessage"))
            )
        )
        assertTrue(cycleReport.complete)
        assertFalse("sms-send" in cycleReport.inheritedInvoked)

        // Build a 20-hop inheritance chain exceeding MAX_HIERARCHY_DEPTH (16).
        val deepClasses = ArrayList<SyntheticDexBuilder.ClassDefSpec>()
        deepClasses += SyntheticDexBuilder.ClassDefSpec("Lcom/deep/C0;", superDesc = "Landroid/telephony/SmsManager;")
        for (i in 1..20) {
            deepClasses += SyntheticDexBuilder.ClassDefSpec(
                classDesc = "Lcom/deep/C$i;",
                superDesc = "Lcom/deep/C${i - 1};",
                insns = if (i == 20) listOf(0x006e, 0, 0, 0x000e) else emptyList()
            )
        }
        val deepReport = DexLite.analyze(
            SyntheticDexBuilder.build(
                classes = deepClasses,
                methods = listOf(SyntheticDexBuilder.MethodRefSpec("Lcom/deep/C20;", "sendTextMessage"))
            )
        )
        assertTrue(deepReport.complete)
        assertFalse("20-deep chain must stop at depth cap", "sms-send" in deepReport.inheritedInvoked)
    }

    @Test
    fun detectsIndirectReflectionDynamicDexAndSensitiveConstStringTargets() {
        val classes = listOf(
            SyntheticDexBuilder.ClassDefSpec(
                "Lcom/evil/Reflector;",
                insns = listOf(
                    0x001a, 0, // const-string patched below
                    0x0071, 0, 0, // Class.forName
                    0x006e, 1, 0, // Method.invoke
                    0x006e, 2, 0, // DexFile.loadDex
                    0x000e
                )
            )
        )
        val methods = listOf(
            SyntheticDexBuilder.MethodRefSpec("Ljava/lang/Class;", "forName"),
            SyntheticDexBuilder.MethodRefSpec("Ljava/lang/reflect/Method;", "invoke"),
            SyntheticDexBuilder.MethodRefSpec("Ldalvik/system/DexFile;", "loadDex")
        )
        val extraStrings = listOf("android.telephony.SmsManager")
        val targetStrIdx = SyntheticDexBuilder.stringIndexIn(classes, methods, extraStrings, "android.telephony.SmsManager")
        val patchedClasses = listOf(
            classes.first().copy(
                insns = listOf(
                    0x001a, targetStrIdx,
                    0x0071, 0, 0,
                    0x006e, 1, 0,
                    0x006e, 2, 0,
                    0x000e
                )
            )
        )
        val report = DexLite.analyze(SyntheticDexBuilder.build(patchedClasses, methods, extraStrings))
        assertTrue(report.complete)
        assertTrue("reflection" in report.indirectInvoked)
        assertTrue("dynamic-code" in report.indirectInvoked)
        assertTrue("reflection-target" in report.indirectInvoked)
    }

    @Test
    fun failSafeParsingHandlesCorruptInterfacesTableAndMalformedBytes() {
        assertFalse(DexLite.analyze(byteArrayOf(1, 2, 3, 4)).complete)

        // Valid DEX with an out-of-bounds interfaces_off on class 0: must stay fail-safe.
        val dex = SyntheticDexBuilder.build(
            classes = listOf(
                SyntheticDexBuilder.ClassDefSpec(
                    "Lcom/safe/App;",
                    superDesc = "Ljava/lang/Object;",
                    insns = listOf(0x0071, 0, 0, 0x000e)
                )
            ),
            methods = listOf(SyntheticDexBuilder.MethodRefSpec("Ljava/lang/Class;", "forName"))
        )
        val b = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN)
        val classDefsOff = b.getInt(100)
        b.putInt(classDefsOff + 12, dex.size + 500) // corrupt interfaces_off

        val report = DexLite.analyze(dex)
        assertTrue(report.complete)
        assertTrue("reflection" in report.indirectInvoked)
    }

    @Test
    fun dexSignalsScoreZeroWithoutDangerousManifestPermissionsAndEscalateOnlyWithDangerousPerms() {
        val noPerms = HeuristicPolicy.evaluateDexSignals(
            permissions = setOf("android.permission.INTERNET"),
            hasAccessibilityService = false,
            inheritedInvoked = setOf("sms-send", "accessibility-control"),
            indirectInvoked = setOf("reflection", "dynamic-code", "reflection-target")
        )
        assertEquals(0, noPerms.scoreBonus)
        assertFalse(noPerms.escalate)
        assertTrue(noPerms.reasons.isEmpty())

        // Overlay-only + reflection remains non-escalating so overlay-only Review tier is preserved.
        val overlayOnly = HeuristicPolicy.evaluateDexSignals(
            permissions = setOf("android.permission.SYSTEM_ALERT_WINDOW"),
            hasAccessibilityService = false,
            inheritedInvoked = emptySet(),
            indirectInvoked = setOf("reflection")
        )
        assertFalse(overlayOnly.escalate)
        assertEquals(15, overlayOnly.scoreBonus)

        // End-to-end ScanEngine.scanPackageApks verification with synthetic APK files.
        val tempDir = createTempDirCompat()
        try {
            val classes = listOf(
                SyntheticDexBuilder.ClassDefSpec(
                    "Lcom/test/SubService;",
                    superDesc = "Landroid/accessibilityservice/AccessibilityService;",
                    insns = listOf(0x006e, 0, 0, 0x006e, 1, 0, 0x006e, 2, 0, 0x000e)
                )
            )
            val methods = listOf(
                SyntheticDexBuilder.MethodRefSpec("Lcom/test/SubService;", "performGlobalAction"),
                SyntheticDexBuilder.MethodRefSpec("Ldalvik/system/DexClassLoader;", "loadClass"),
                SyntheticDexBuilder.MethodRefSpec("Ljava/lang/reflect/Method;", "invoke")
            )
            val apk = File(tempDir, "base.apk")
            SyntheticDexBuilder.writeApk(apk, dexEntries = mapOf("classes.dex" to SyntheticDexBuilder.build(classes, methods)))

            val benignResult = ScanEngine.scanPackageApks(
                label = "com.example.benign",
                apkFiles = listOf(apk),
                forceDexInspection = true,
                hashFile = { "a".repeat(64) },
                matchHash = { ThreatStore.MatchSource.NONE },
                manifestProvider = {
                    ScanEngine.ApkManifestInfo("com.example.benign", setOf("android.permission.INTERNET"), false)
                }
            ).result
            assertEquals(Verdict.UNKNOWN, benignResult.verdict)
            assertEquals(0, benignResult.score)

            val dangerousInstallResult = ScanEngine.scanPackageApks(
                label = "com.example.dropper",
                apkFiles = listOf(apk),
                forceDexInspection = true,
                hashFile = { "b".repeat(64) },
                matchHash = { ThreatStore.MatchSource.NONE },
                manifestProvider = {
                    ScanEngine.ApkManifestInfo(
                        "com.example.dropper",
                        setOf("android.permission.REQUEST_INSTALL_PACKAGES"),
                        false
                    )
                }
            ).result
            assertEquals(Verdict.SUSPICIOUS, dangerousInstallResult.verdict)
            assertTrue(dangerousInstallResult.score >= 75)

            val dangerousAccResult = ScanEngine.scanPackageApks(
                label = "com.example.acc",
                apkFiles = listOf(apk),
                forceDexInspection = true,
                hashFile = { "c".repeat(64) },
                matchHash = { ThreatStore.MatchSource.NONE },
                manifestProvider = {
                    ScanEngine.ApkManifestInfo("com.example.acc", emptySet(), hasAccessibilityService = true)
                }
            ).result
            assertEquals(Verdict.SUSPICIOUS, dangerousAccResult.verdict)
            assertTrue(dangerousAccResult.score >= 75)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    private fun createTempDirCompat(): File =
        java.nio.file.Files.createTempDirectory("qalqon_dex_test").toFile()
}
