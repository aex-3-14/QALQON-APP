package uz.qalqon.app.security

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Pure, read-only Android binary XML (AXML) parser for AndroidManifest.xml.
 * Extracts package name, requested permissions, and Accessibility service declarations
 * strictly in memory with bounded allocations and fail-safe bounds checks.
 */
internal object BinaryManifestParser {
    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_TYPE = 0x0003
    private const val RES_XML_RESOURCE_MAP_TYPE = 0x0180
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102

    private const val FLAG_UTF8 = 0x0100
    private const val TYPE_STRING = 0x03

    private const val ATTR_RES_NAME = 0x01010003
    private const val ATTR_RES_PERMISSION = 0x01010006
    private const val ACCESSIBILITY_SERVICE_PERM = "android.permission.BIND_ACCESSIBILITY_SERVICE"

    const val MAX_MANIFEST_BYTES = 2 * 1024 * 1024
    private const val MAX_STRING_COUNT = 100_000
    private const val MAX_CHUNKS = 20_000
    private const val MAX_ATTRS_PER_TAG = 256

    fun parse(bytes: ByteArray): ScanEngine.ApkManifestInfo? = runCatching {
        if (bytes.size < 8 || bytes.size > MAX_MANIFEST_BYTES) return null
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val rootType = buf.getShort(0).toInt() and 0xFFFF
        val rootHeaderSize = buf.getShort(2).toInt() and 0xFFFF
        val rootSize = buf.getInt(4)
        if (rootType != RES_XML_TYPE || rootHeaderSize < 8 || rootSize < rootHeaderSize || rootSize > bytes.size) {
            return null
        }

        var strings: List<String> = emptyList()
        var resourceMap: IntArray = IntArray(0)
        var packageName: String? = null
        val permissions = LinkedHashSet<String>()
        var hasAccessibilityService = false
        var sawManifestTag = false

        var offset = rootHeaderSize
        var chunks = 0
        while (offset + 8 <= rootSize && chunks++ < MAX_CHUNKS) {
            val type = buf.getShort(offset).toInt() and 0xFFFF
            val headerSize = buf.getShort(offset + 2).toInt() and 0xFFFF
            val chunkSize = buf.getInt(offset + 4)
            if (chunkSize < 8 || headerSize < 8 || headerSize > chunkSize || offset.toLong() + chunkSize > rootSize) {
                break
            }
            when (type) {
                RES_STRING_POOL_TYPE -> {
                    if (strings.isEmpty()) {
                        strings = parseStringPool(bytes, buf, offset, chunkSize) ?: return null
                    }
                }
                RES_XML_RESOURCE_MAP_TYPE -> {
                    val count = (chunkSize - headerSize) / 4
                    if (count in 1..MAX_STRING_COUNT) {
                        resourceMap = IntArray(count) { idx ->
                            buf.getInt(offset + headerSize + idx * 4)
                        }
                    }
                }
                RES_XML_START_ELEMENT_TYPE -> {
                    if (offset + 36 <= offset + chunkSize) {
                        val nameIdx = buf.getInt(offset + 20)
                        val attrStart = buf.getShort(offset + 24).toInt() and 0xFFFF
                        val attrSize = buf.getShort(offset + 26).toInt() and 0xFFFF
                        val attrCount = buf.getShort(offset + 28).toInt() and 0xFFFF
                        val tagName = strings.getOrNull(nameIdx)
                        val attrsBase = offset + 16 + attrStart
                        if (tagName != null && attrSize >= 20 && attrCount <= MAX_ATTRS_PER_TAG &&
                            attrsBase.toLong() + attrCount.toLong() * attrSize <= offset.toLong() + chunkSize
                        ) {
                            if (tagName == "manifest") sawManifestTag = true
                            for (i in 0 until attrCount) {
                                val aOff = attrsBase + i * attrSize
                                val attrNameIdx = buf.getInt(aOff + 4)
                                val rawValIdx = buf.getInt(aOff + 8)
                                val valType = (buf.getInt(aOff + 12) ushr 24) and 0xFF
                                val valData = buf.getInt(aOff + 16)
                                val strVal = when {
                                    rawValIdx >= 0 -> strings.getOrNull(rawValIdx)
                                    valType == TYPE_STRING -> strings.getOrNull(valData)
                                    else -> null
                                } ?: continue
                                val attrName = strings.getOrNull(attrNameIdx)
                                val attrResId = if (attrNameIdx in resourceMap.indices) resourceMap[attrNameIdx] else 0
                                when (tagName) {
                                    "manifest" -> {
                                        if (attrName == "package") {
                                            packageName = strVal.trim().takeIf { it.isNotEmpty() }
                                        }
                                    }
                                    "uses-permission", "uses-permission-sdk-23" -> {
                                        if (attrResId == ATTR_RES_NAME || attrName == "name") {
                                            strVal.trim().takeIf { it.isNotEmpty() }?.let { permissions.add(it) }
                                        }
                                    }
                                    "service" -> {
                                        if ((attrResId == ATTR_RES_PERMISSION || attrName == "permission") &&
                                            strVal.trim() == ACCESSIBILITY_SERVICE_PERM
                                        ) {
                                            hasAccessibilityService = true
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            offset += chunkSize
        }

        if (!sawManifestTag) return null
        ScanEngine.ApkManifestInfo(
            packageName = packageName,
            requestedPermissions = permissions,
            hasAccessibilityService = hasAccessibilityService
        )
    }.getOrNull()

    private fun parseStringPool(bytes: ByteArray, buf: ByteBuffer, offset: Int, chunkSize: Int): List<String>? {
        if (chunkSize < 28) return null
        val stringCount = buf.getInt(offset + 8)
        val flags = buf.getInt(offset + 16)
        val stringsStart = buf.getInt(offset + 20)
        if (stringCount < 0 || stringCount > MAX_STRING_COUNT) return null
        val offsetsStart = offset + 28
        if (offsetsStart.toLong() + stringCount.toLong() * 4L > offset.toLong() + chunkSize) return null
        val dataBase = offset.toLong() + stringsStart
        val chunkEnd = offset.toLong() + chunkSize
        if (dataBase < offsetsStart || dataBase > chunkEnd) return null
        val isUtf8 = (flags and FLAG_UTF8) != 0
        val out = ArrayList<String>(stringCount)
        for (i in 0 until stringCount) {
            val relOff = buf.getInt(offsetsStart + i * 4).toLong() and 0xFFFFFFFFL
            var pos = (dataBase + relOff).toInt()
            if (pos < dataBase || pos >= chunkEnd) {
                out.add("")
                continue
            }
            val decoded = if (isUtf8) {
                // Skip UTF-16 char length (1 or 2 bytes)
                if (pos >= chunkEnd) "" else {
                    val b0 = bytes[pos++].toInt() and 0xFF
                    if ((b0 and 0x80) != 0 && pos < chunkEnd) pos++
                    if (pos >= chunkEnd) "" else {
                        val b1 = bytes[pos++].toInt() and 0xFF
                        val byteLen = if ((b1 and 0x80) != 0) {
                            if (pos >= chunkEnd) 0 else ((b1 and 0x7F) shl 8) or (bytes[pos++].toInt() and 0xFF)
                        } else b1
                        if (byteLen < 0 || pos.toLong() + byteLen > chunkEnd) ""
                        else String(bytes, pos, byteLen, Charsets.UTF_8)
                    }
                }
            } else {
                if (pos + 2 > chunkEnd) "" else {
                    val u0 = buf.getShort(pos).toInt() and 0xFFFF
                    pos += 2
                    val charLen = if ((u0 and 0x8000) != 0) {
                        if (pos + 2 > chunkEnd) 0 else {
                            val u1 = buf.getShort(pos).toInt() and 0xFFFF
                            pos += 2
                            ((u0 and 0x7FFF) shl 16) or u1
                        }
                    } else u0
                    val byteLen = charLen.toLong() * 2L
                    if (charLen < 0 || pos.toLong() + byteLen > chunkEnd) ""
                    else String(bytes, pos, byteLen.toInt(), Charsets.UTF_16LE)
                }
            }
            out.add(decoded)
        }
        return out
    }
}
