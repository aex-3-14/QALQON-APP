package uz.qalqon.app.security

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Read-only, bounded DEX metadata + invoke instruction inspection. No decompilation.
 * Referenced methods are NOT assumed to have executed. Invalid/capped files are partial.
 */
internal object DexLite {
    private const val MAX_HIERARCHY_DEPTH = 16
    private const val MAX_HIERARCHY_VISITS = 64
    private const val MAX_INTERFACES_PER_CLASS = 64
    private const val MAX_HIERARCHY_CLASSES = 75_000
    private const val MAX_UNRESOLVED_INVOKES = 512

    enum class Status { COMPLETE, LIMITED, FAILED }
    data class Report(val references: Set<String>, val invoked: Set<String>,
                      val methodCount: Int, val inspectedCodeItems: Int, val complete: Boolean,
                      val note: String = "",
                      val status: Status = if (complete) Status.COMPLETE else Status.FAILED,
                      val inheritedInvoked: Set<String> = emptySet(),
                      val indirectInvoked: Set<String> = emptySet(),
                      val classParents: Map<String, List<String>> = emptyMap(),
                      val unresolvedInvokedMethods: Set<Pair<String, String>> = emptySet())
    private class Bounds(message: String) : RuntimeException(message)
    private class LimitReached(message: String) : RuntimeException(message)
    private fun check(ok: Boolean, message: String) { if (!ok) throw Bounds(message) }
    private fun isIndirectCategory(cat: String): Boolean = cat == "reflection" || cat == "dynamic-code"
    private fun isSensitiveTargetString(value: String): Boolean {
        val lower = value.lowercase()
        return lower.contains("android.telephony.smsmanager") ||
            lower.contains("sendtextmessage") ||
            lower.contains("sendmultiparttextmessage") ||
            lower.contains("performglobalaction") ||
            lower.contains("dispatchgesture") ||
            lower.contains("dexclassloader") ||
            lower.contains("inmemorydexclassloader") ||
            lower.contains("dalvik.system.dexfile") ||
            lower.contains("devicepolicymanager") ||
            lower.contains("packageinstaller") ||
            lower.contains("mediaprojection")
    }
    private fun category(owner: String, name: String): String? {
        val klass = owner.replace('/', '.').lowercase()
        val method = name.lowercase()
        return when {
            klass.contains("smsmanager") && (method.contains("send") || method.contains("getdefault")) -> "sms-send"
            klass.contains("telephony.sms") && (method.contains("getmessage") || method.contains("getbody")) -> "sms-read"
            klass.contains("telephonymanager") && (method.contains("getcallstate") || method.contains("getsimstate")) -> "phone-operations"
            klass.contains("telecom.telecommanager") && (method.contains("accept") || method.contains("endcall") || method.contains("placecall")) -> "phone-operations"
            klass.contains("accessibilityservice") && (method.contains("performglobalaction") || method.contains("dispatchgesture")) -> "accessibility-control"
            klass.contains("accessibilitynodeinfo") && method == "performaction" -> "accessibility-control"
            klass.contains("dexclassloader") || klass.contains("inmemorydexclassloader") ||
                klass.contains("pathclassloader") || klass.contains("delegatelastclassloader") ||
                (klass.contains("basedexclassloader") && (method.contains("findclass") || method.contains("loadclass"))) ||
                (klass.contains("dalvik.system.dexfile") && (method == "loaddex" || method == "loadclass" || method == "<init>")) -> "dynamic-code"
            (klass.contains("java.lang.runtime") && method == "exec") ||
                (klass.contains("processbuilder") && method == "start") -> "process-exec"
            (klass.contains("java.lang.system") || klass.contains("java.lang.runtime")) &&
                (method == "load" || method == "loadlibrary") -> "native-load"
            (klass.contains("java.lang.classloader") && (method == "loadclass" || method == "findclass")) ||
                ((klass.contains("java.lang.class;") || klass == "java.lang.class") && (
                    method == "forname" || method == "getmethod" || method == "getdeclaredmethod" ||
                        method == "getconstructor" || method == "getdeclaredconstructor" || method == "newinstance"
                    )) ||
                (klass.contains("java.lang.reflect.method") && method == "invoke") ||
                (klass.contains("java.lang.reflect.constructor") && method == "newinstance") ||
                (klass.contains("java.lang.invoke.methodhandle") && (method == "invoke" || method == "invokeexact")) ||
                (klass.contains("java.lang.invoke.methodhandles\$lookup") && (
                    method == "findvirtual" || method == "findstatic" || method == "findspecial" || method == "findconstructor"
                    )) -> "reflection"
            (klass.contains("httpurlconnection") && method.contains("connect")) ||
                (klass.contains("okhttp") && method.contains("newcall")) ||
                (klass.contains("java.net.socket") && method == "connect") -> "network"
            klass.contains("telephonymanager") && (method.contains("getdeviceid") || method.contains("getimei")) -> "device-id"
            klass.contains("contentresolver") && (method == "query" || method == "insert") -> "content-provider"
            klass.contains("packageinstaller") && (method == "commit" || method == "createsession") -> "install-api"
            klass.contains("notificationlistenerservice") &&
                (method.contains("getactivenotifications") || method.contains("cancelnotification")) -> "notification-access"
            klass.contains("mediaprojection") && method.contains("createvirtualdisplay") -> "screen-capture"
            klass.contains("devicepolicymanager") &&
                (method == "locknow" || method == "wipedata" || method == "resetpassword") -> "device-admin"
            else -> null
        }
    }

    internal fun resolveInheritedCategory(
        owner: String,
        name: String,
        parentsMap: Map<String, List<String>>,
        maxDepth: Int = MAX_HIERARCHY_DEPTH,
        maxVisits: Int = MAX_HIERARCHY_VISITS
    ): String? {
        val initialParents = parentsMap[owner] ?: return null
        if (initialParents.isEmpty()) return null
        val visited = HashSet<String>(minOf(maxVisits, 16))
        visited.add(owner)
        val queue = ArrayDeque<Pair<String, Int>>()
        for (p in initialParents) {
            if (visited.add(p)) queue.addLast(p to 1)
        }
        var visits = 0
        while (queue.isNotEmpty() && visits < maxVisits) {
            val (current, depth) = queue.removeFirst()
            visits++
            category(current, name)?.let { return it }
            if (depth < maxDepth) {
                parentsMap[current]?.forEach { parent ->
                    if (visited.add(parent)) queue.addLast(parent to (depth + 1))
                }
            }
        }
        return null
    }

    /**
     * Incrementally merges per-DEX reports so multi-DEX APKs never keep multiple
     * 75k-entry class-hierarchy maps alive simultaneously.
     */
    internal class ReportAccumulator {
        private val references = linkedSetOf<String>()
        private val invoked = linkedSetOf<String>()
        private val inheritedInvoked = linkedSetOf<String>()
        private val indirectInvoked = linkedSetOf<String>()
        private val mergedParents = LinkedHashMap<String, List<String>>()
        private val unresolved = linkedSetOf<Pair<String, String>>()
        private var methodCount = 0
        private var inspectedCodeItems = 0
        private var allComplete = true
        private var anyFailed = false
        private var anyLimited = false
        private var firstNote = ""

        fun add(r: Report) {
            references.addAll(r.references)
            invoked.addAll(r.invoked)
            inheritedInvoked.addAll(r.inheritedInvoked)
            indirectInvoked.addAll(r.indirectInvoked)
            methodCount += r.methodCount
            inspectedCodeItems += r.inspectedCodeItems
            if (!r.complete) allComplete = false
            if (r.status == Status.FAILED) anyFailed = true
            if (r.status == Status.LIMITED) anyLimited = true
            if (firstNote.isEmpty() && r.note.isNotBlank()) firstNote = r.note
            for ((k, parents) in r.classParents) {
                val existing = mergedParents[k]
                if (existing == null) {
                    if (mergedParents.size < MAX_HIERARCHY_CLASSES) {
                        mergedParents[k] = parents
                    }
                } else if (parents.isNotEmpty()) {
                    var mutable: MutableList<String>? = null
                    for (p in parents) {
                        val cur = mutable
                        if (p !in existing && (cur == null || p !in cur)) {
                            val list = cur ?: ArrayList<String>(existing.size + parents.size).also {
                                it.addAll(existing)
                                mutable = it
                            }
                            list.add(p)
                        }
                    }
                    if (mutable != null) mergedParents[k] = mutable
                }
            }
            for (u in r.unresolvedInvokedMethods) {
                if (unresolved.size < MAX_UNRESOLVED_INVOKES * 4) unresolved.add(u)
            }
        }

        fun build(): Report {
            if (methodCount == 0 && inspectedCodeItems == 0 && references.isEmpty() &&
                invoked.isEmpty() && allComplete && !anyFailed && !anyLimited
            ) {
                return Report(emptySet(), emptySet(), 0, 0, true, status = Status.COMPLETE)
            }
            for ((owner, name) in unresolved) {
                resolveInheritedCategory(owner, name, mergedParents)?.let { cat ->
                    inheritedInvoked += cat
                    if (isIndirectCategory(cat)) indirectInvoked += cat
                }
            }
            val status = when {
                anyFailed && !anyLimited && inspectedCodeItems == 0 -> Status.FAILED
                !allComplete || anyFailed || anyLimited -> Status.LIMITED
                else -> Status.COMPLETE
            }
            return Report(
                references = references,
                invoked = invoked,
                methodCount = methodCount,
                inspectedCodeItems = inspectedCodeItems,
                complete = allComplete && !anyFailed && !anyLimited,
                note = firstNote,
                status = status,
                inheritedInvoked = inheritedInvoked,
                indirectInvoked = indirectInvoked,
                classParents = mergedParents,
                unresolvedInvokedMethods = unresolved
            )
        }
    }

    internal fun mergeReports(reports: List<Report>): Report {
        if (reports.isEmpty()) return Report(emptySet(), emptySet(), 0, 0, true, status = Status.COMPLETE)
        val acc = ReportAccumulator()
        for (r in reports) acc.add(r)
        return acc.build()
    }

    fun analyze(raw: ByteArray, maxCodeItems: Int = 12_000, maxInstructions: Int = 1_000_000): Report {
        val references = linkedSetOf<String>()
        val invoked = linkedSetOf<String>()
        val inheritedInvoked = linkedSetOf<String>()
        val indirectInvoked = linkedSetOf<String>()
        val classParents = LinkedHashMap<String, List<String>>()
        val unresolvedInvoked = linkedSetOf<Pair<String, String>>()
        var methods = 0
        var examined = 0
        return try {
            val b = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
            fun u16(offset: Int): Int { check(offset >= 0 && offset.toLong() + 2 <= raw.size, "DEX truncated u16"); return b.getShort(offset).toInt() and 65535 }
            fun i32(offset: Int): Int { check(offset >= 0 && offset.toLong() + 4 <= raw.size, "DEX truncated u32"); return b.getInt(offset) }
            fun section(countOff: Int, startOff: Int, unit: Int, limit: Int): Pair<Int, Int> {
                val count = i32(countOff); val offset = i32(startOff)
                check(count >= 0 && offset >= 0 && offset.toLong() + count.toLong() * unit <= raw.size,
                    "Malformed DEX section")
                if (count > limit) throw LimitReached("DEX section limit reached")
                return count to offset
            }
            check(raw.size >= 112 && raw[0] == 'd'.code.toByte() && raw[1] == 'e'.code.toByte() &&
                raw[2] == 'x'.code.toByte() && raw[3] == '\n'.code.toByte(), "Not a DEX file")
            check(i32(32) == raw.size, "DEX file size mismatch")
            val (strings, stringOff) = section(56, 60, 4, 350_000)
            val (types, typeOff) = section(64, 68, 4, 90_000)
            val (methodIds, methodOff) = section(88, 92, 8, 100_000)
            val (classes, classOff) = section(96, 100, 32, 75_000)
            methods = methodIds
            val deadline = System.nanoTime() + 750_000_000L
            fun uleb(from: Int): Pair<Int, Int> {
                var pos = from; var value = 0L; var shift = 0
                repeat(5) {
                    check(pos in raw.indices, "Malformed ULEB128")
                    val digit = raw[pos++].toInt() and 255
                    value = value or ((digit and 127).toLong() shl shift)
                    if ((digit and 128) == 0) { check(value <= Int.MAX_VALUE, "ULEB overflow"); return value.toInt() to pos }
                    shift += 7
                }
                throw Bounds("Oversized ULEB128")
            }
            val stringMemo = HashMap<Int, String>()
            fun string(id: Int): String {
                check(id in 0 until strings, "Invalid DEX string index")
                stringMemo[id]?.let { return it }
                val start = i32(stringOff + id * 4)
                val (_, p) = uleb(start)
                var end = p
                while (end < raw.size && end - p < 1024 && raw[end] != 0.toByte()) end++
                check(end < raw.size, "Unterminated DEX string")
                val value = String(raw, p, end - p, Charsets.UTF_8)
                if (stringMemo.size < 18_000) stringMemo[id] = value
                return value
            }
            fun typeName(typeIndex: Int): String? {
                if (typeIndex !in 0 until types) return null
                return runCatching { string(i32(typeOff + typeIndex * 4)) }.getOrNull()
            }
            // Build class hierarchy map (superclass + interfaces) fail-safely before method inspection.
            for (idx in 0 until classes) {
                if (classParents.size >= MAX_HIERARCHY_CLASSES) break
                if (idx % 2048 == 0 && System.nanoTime() >= deadline) throw LimitReached("DEX hierarchy time budget reached")
                val defOff = classOff + idx * 32
                val classIdx = i32(defOff)
                val classDesc = typeName(classIdx) ?: continue
                val parents = ArrayList<String>(4)
                val superIdx = i32(defOff + 8)
                if (superIdx != -1) {
                    val superDesc = typeName(superIdx)
                    if (superDesc != null && superDesc != "Ljava/lang/Object;" && superDesc != classDesc) {
                        parents.add(superDesc)
                    }
                }
                val interfacesOff = i32(defOff + 12)
                if (interfacesOff > 0 && interfacesOff.toLong() + 4L <= raw.size) {
                    runCatching {
                        val ifaceCount = i32(interfacesOff)
                        if (ifaceCount > 0) {
                            val safeCount = minOf(ifaceCount, MAX_INTERFACES_PER_CLASS)
                            if (interfacesOff.toLong() + 4L + safeCount.toLong() * 2L <= raw.size) {
                                for (i in 0 until safeCount) {
                                    val ifaceDesc = typeName(u16(interfacesOff + 4 + i * 2))
                                    if (ifaceDesc != null && ifaceDesc != classDesc && ifaceDesc !in parents) {
                                        parents.add(ifaceDesc)
                                    }
                                }
                            }
                        }
                    }
                }
                if (parents.isNotEmpty()) classParents[classDesc] = parents
            }
            fun methodDescriptor(index: Int): Pair<String, String>? {
                if (index !in 0 until methodIds) return null
                val at = methodOff + index * 8
                val owner = typeName(u16(at)) ?: return null
                val name = string(i32(at + 4))
                return owner to name
            }
            // Memoize methodId -> category kind (0=unknown, 1=none, 2=direct, 3=inherited)
            // so inspectCode avoids re-decoding strings, lowercasing, and repeating BFS per invoke.
            val catKind = ByteArray(methodIds)
            val catValue = HashMap<Int, String>()
            fun classifyMethod(index: Int): Byte {
                if (index !in 0 until methodIds) return 1
                val cached = catKind[index]
                if (cached.toInt() != 0) return cached
                val desc = methodDescriptor(index)
                if (desc == null) {
                    catKind[index] = 1
                    return 1
                }
                val (owner, name) = desc
                val direct = category(owner, name)
                if (direct != null) {
                    catKind[index] = 2
                    catValue[index] = direct
                    return 2
                }
                val inherited = resolveInheritedCategory(owner, name, classParents)
                if (inherited != null) {
                    catKind[index] = 3
                    catValue[index] = inherited
                    return 3
                }
                catKind[index] = 1
                return 1
            }
            // Reference table is cheap to enumerate, but is weaker than an invoke instruction.
            for (id in 0 until methodIds) {
                if (id % 2048 == 0 && System.nanoTime() >= deadline) throw LimitReached("DEX metadata time budget reached")
                val kind = classifyMethod(id)
                if (kind == 2.toByte() || kind == 3.toByte()) {
                    catValue[id]?.let { references += it }
                }
            }
            var instructionCount = 0
            fun unitLength(at: Int, last: Int): Int {
                val word = u16(at); val opcode = word and 255
                if (opcode == 0 && word != 0) {
                    val size = when (word ushr 8) {
                        1 -> 4L + 2L * u16(at + 2) // packed-switch payload
                        2 -> 2L + 4L * u16(at + 2) // sparse-switch payload
                        3 -> 4L + ((i32(at + 4).toLong() and 0xffffffffL) * u16(at + 2) + 1) / 2 // fill-array payload
                        else -> throw Bounds("Unknown DEX payload")
                    }
                    check(size in 1..Int.MAX_VALUE && at.toLong() + size * 2 <= last, "DEX payload exceeds code")
                    return size.toInt()
                }
                return when (opcode) {
                    0x02,0x05,0x08,0x13,0x15,0x16,0x19,0x1a,0x1c,0x1f,0x20,0x22,0x23,
                    0x29,0xfe,0xff -> 2
                    0x03,0x06,0x09,0x14,0x17,0x1b,0x24,0x25,0x26,0x2a,0x2b,0x2c,
                    0xfc,0xfd -> 3
                    0x18 -> 5
                    in 0x2d..0x3d, in 0x44..0x6d, in 0x90..0xaf, in 0xd0..0xe2 -> 2
                    in 0x6e..0x72, in 0x74..0x78 -> 3
                    0xfa,0xfb -> 4
                    in 0x00..0x12, in 0x1d..0x1e,0x21,0x27,0x28,
                    in 0x7b..0x8f, in 0xb0..0xcf -> 1
                    else -> throw Bounds("Unknown DEX opcode 0x${opcode.toString(16)}")
                }
            }
            fun inspectCode(off: Int) {
                check(off >= 0 && off.toLong() + 16 <= raw.size, "Invalid code_item")
                val count = i32(off + 12)
                check(count >= 0 && off.toLong() + 16 + count.toLong() * 2 <= raw.size,
                    "DEX code_item out of bounds")
                if (count > maxInstructions) throw LimitReached("DEX instruction budget reached")
                val end = off + 16 + count * 2
                var pos = off + 16
                var sawReflection = false
                var sawSensitiveString = false
                while (pos < end) {
                    if (++instructionCount > maxInstructions) throw LimitReached("DEX instruction budget reached")
                    if (instructionCount % 4096 == 0 && System.nanoTime() >= deadline) throw LimitReached("DEX time budget reached")
                    val opcode = u16(pos) and 255
                    val width = unitLength(pos, end)
                    check(pos.toLong() + width * 2 <= end, "Truncated instruction")
                    when (opcode) {
                        0x1a -> {
                            val strIdx = u16(pos + 2)
                            if (strIdx in 0 until strings) {
                                val text = runCatching { string(strIdx) }.getOrNull()
                                if (text != null && isSensitiveTargetString(text)) sawSensitiveString = true
                            }
                        }
                        0x1b -> {
                            val strIdx = i32(pos + 2)
                            if (strIdx in 0 until strings) {
                                val text = runCatching { string(strIdx) }.getOrNull()
                                if (text != null && isSensitiveTargetString(text)) sawSensitiveString = true
                            }
                        }
                        in 0x6e..0x72, in 0x74..0x78, 0xfa, 0xfb -> {
                            if (opcode == 0xfa || opcode == 0xfb) {
                                indirectInvoked += "reflection"
                                sawReflection = true
                            }
                            val methodIdx = u16(pos + 2)
                            if (methodIdx in 0 until methodIds) {
                                when (classifyMethod(methodIdx).toInt()) {
                                    2 -> {
                                        val direct = catValue[methodIdx]
                                        if (direct != null) {
                                            invoked += direct
                                            if (isIndirectCategory(direct)) indirectInvoked += direct
                                            if (direct == "reflection") sawReflection = true
                                        }
                                    }
                                    3 -> {
                                        val inherited = catValue[methodIdx]
                                        if (inherited != null) {
                                            inheritedInvoked += inherited
                                            if (isIndirectCategory(inherited)) indirectInvoked += inherited
                                            if (inherited == "reflection") sawReflection = true
                                        }
                                    }
                                    else -> if (unresolvedInvoked.size < MAX_UNRESOLVED_INVOKES) {
                                        val desc = methodDescriptor(methodIdx)
                                        if (desc != null) {
                                            val (owner, name) = desc
                                            if (owner.startsWith("L") &&
                                                !owner.startsWith("Ljava/") &&
                                                !owner.startsWith("Lkotlin/")
                                            ) {
                                                unresolvedInvoked.add(owner to name)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    pos += width * 2
                }
                if (sawReflection && sawSensitiveString) {
                    indirectInvoked += "reflection-target"
                }
            }
            for (idx in 0 until classes) {
                if (System.nanoTime() >= deadline) throw LimitReached("DEX class budget reached")
                val classDataOff = i32(classOff + idx * 32 + 24)
                if (classDataOff == 0) continue
                var p = classDataOff
                val sizes = IntArray(4)
                for (i in 0..3) { val x = uleb(p); sizes[i] = x.first; p = x.second }
                if (sizes.sumOf { it.toLong() } > 100_000) throw LimitReached("DEX class-data limits reached")
                for (which in 0..3) {
                    var methodIndex = 0
                    repeat(sizes[which]) {
                        val delta = uleb(p); p = delta.second
                        methodIndex += delta.first
                        val flags = uleb(p); p = flags.second
                        if (which >= 2) {
                            val code = uleb(p); p = code.second
                            check(methodIndex in 0 until methodIds, "DEX method index out of bounds")
                            if (code.first != 0) {
                                if (++examined > maxCodeItems) throw LimitReached("DEX code-item budget reached")
                                inspectCode(code.first)
                            }
                        }
                    }
                }
            }
            Report(
                references = references,
                invoked = invoked,
                methodCount = methods,
                inspectedCodeItems = examined,
                complete = true,
                status = Status.COMPLETE,
                inheritedInvoked = inheritedInvoked,
                indirectInvoked = indirectInvoked,
                classParents = classParents,
                unresolvedInvokedMethods = unresolvedInvoked
            )
        } catch (e: LimitReached) {
            Report(
                references = references,
                invoked = invoked,
                methodCount = methods,
                inspectedCodeItems = examined,
                complete = false,
                note = e.message.orEmpty().take(90),
                status = Status.LIMITED,
                inheritedInvoked = inheritedInvoked,
                indirectInvoked = indirectInvoked,
                classParents = classParents,
                unresolvedInvokedMethods = unresolvedInvoked
            )
        } catch (e: Exception) {
            Report(
                references = references,
                invoked = invoked,
                methodCount = methods,
                inspectedCodeItems = examined,
                complete = false,
                note = e.message.orEmpty().take(90),
                status = Status.FAILED,
                inheritedInvoked = inheritedInvoked,
                indirectInvoked = indirectInvoked,
                classParents = classParents,
                unresolvedInvokedMethods = unresolvedInvoked
            )
        }
    }
}
