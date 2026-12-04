package diw.wallet.core.document.c2pa

import diw.wallet.core.i18n.ct
import diw.wallet.core.document.c2pa.C2paBytes as B
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlin.io.encoding.Base64

/**
 * The binary containers of C2PA 2.5 Appendix A bound with a data hash: Standard MIDI Files (A.3.6), BlockFact
 * .facti/.facta/.factv (A.3.13), Parquet (A.3.14), ONNX (A.3.15) and SafeTensors (A.3.16). The store goes where each
 * section puts it and its exclusion is exactly what the section names: the store bytes of the MIDI event and the
 * BlockFact block, the Base64 value of the Parquet, ONNX and SafeTensors entry.
 */
internal object C2paData {
    const val KEY = "c2pa:manifest"

    // ---------------------------------------------------------------- Standard MIDI File (A.3.6)

    internal object Midi {
        private val ID = byteArrayOf(0x00, 0x43, 0x32)

        fun isMidi(b: ByteArray): Boolean = b.size >= 14 && B.at(b, 0, "MThd") && B.u32(b, 4) >= 6

        class Chunk(val type: String, val start: Int, val dataStart: Int, val end: Int)

        /** An event: where its delta-time starts, the delta, where the event itself starts and ends, and a meta event's type and data. */
        class Event(val start: Int, val delta: Long, val eventStart: Int, val end: Int, val meta: Int, val dataStart: Int, val dataEnd: Int)

        fun chunks(b: ByteArray): List<Chunk> {
            val out = ArrayList<Chunk>()
            var i = 0
            while (i + 8 <= b.size) {
                val len = B.u32(b, i + 4)
                if (i + 8 + len > b.size) C2paContainers.fail("MIDI chunk at $i")
                out.add(Chunk(B.ascii(b, i, 4), i, i + 8, (i + 8 + len).toInt()))
                i = (i + 8 + len).toInt()
            }
            return out
        }

        private fun varint(b: ByteArray, from: Int): Pair<Long, Int> {
            var v = 0L
            var i = from
            repeat(4) {
                if (i >= b.size) C2paContainers.fail("MIDI truncated")
                val x = B.u8(b, i++)
                v = (v shl 7) or (x and 0x7F).toLong()
                if (x and 0x80 == 0) return v to i
            }
            C2paContainers.fail("MIDI variable-length quantity")
        }

        fun vlq(v: Long): ByteArray {
            val groups = ArrayList<Int>()
            var x = v
            do { groups.add((x and 0x7F).toInt()); x = x ushr 7 } while (x > 0)
            return ByteArray(groups.size) { k -> (groups[groups.size - 1 - k] or if (k < groups.size - 1) 0x80 else 0).toByte() }
        }

        /** The events of a track up to and including its End of Track event. */
        fun events(b: ByteArray, track: Chunk): List<Event> {
            val out = ArrayList<Event>()
            var i = track.dataStart
            var running = -1
            while (i < track.end) {
                val start = i
                val (delta, j) = varint(b, i)
                i = j
                val evStart = i
                val s = B.u8(b, i)
                var meta = -1
                var ds = -1
                var de = -1
                when {
                    s == 0xFF -> {
                        meta = B.u8(b, i + 1)
                        val (len, k) = varint(b, i + 2)
                        ds = k; de = (k + len).toInt(); i = de; running = -1
                    }
                    s == 0xF0 || s == 0xF7 -> { val (len, k) = varint(b, i + 1); i = (k + len).toInt(); running = -1 }
                    else -> {
                        val status = if (s and 0x80 != 0) { i++; s.also { running = it } } else running
                        if (status < 0x80 || status >= 0xF0) C2paContainers.fail("MIDI status at $evStart")
                        i += if (status and 0xF0 == 0xC0 || status and 0xF0 == 0xD0) 1 else 2
                    }
                }
                if (i > track.end) C2paContainers.fail("MIDI event past its track")
                out.add(Event(start, delta, evStart, i, meta, ds, de))
                if (meta == 0x2F) break
            }
            return out
        }

        private fun tracks(b: ByteArray): List<Chunk> = chunks(b).filter { it.type == "MTrk" }

        /** The designated track: the sole one (format 0), the last (format 1) or the first (format 2). */
        private fun designated(b: ByteArray, tracks: List<Chunk>): Chunk? = when (B.u16(b, 8)) {
            1 -> tracks.lastOrNull()
            else -> tracks.firstOrNull()
        }

        private fun isC2pa(b: ByteArray, e: Event) = e.meta == 0x7F && e.dataEnd - e.dataStart >= 3 && B.at(b, e.dataStart, "\u0000C2")

        fun locate(b: ByteArray): Pair<ByteArray, C2paRange>? {
            val tracks = tracks(b)
            val hits = tracks.flatMap { t -> events(b, t).filter { isC2pa(b, it) }.map { t to it } }
            val (track, e) = hits.singleOrNull() ?: return null
            if (track !== designated(b, tracks)) return null
            val s = e.dataStart + 3
            return b.copyOfRange(s, e.dataEnd) to C2paRange(s.toLong(), (e.dataEnd - s).toLong())
        }

        fun cannotEmbed(b: ByteArray): String? = runCatching {
            val t = designated(b, tracks(b)) ?: return ct("core_c2pa_sidecar_midi")
            if (events(b, t).lastOrNull()?.meta != 0x2F) ct("core_c2pa_sidecar_midi") else null
        }.getOrElse { ct("core_c2pa_sidecar_midi") }

        private fun withLength(track: ByteArray, delta: Int): ByteArray = track.also { B.put32(it, 4, B.u32(it, 4) + delta) }

        fun strip(b: ByteArray): ByteArray {
            var out = b
            for (t in tracks(b).sortedByDescending { it.start }) {
                val events = events(out, t)
                val drop = events.withIndex().filter { isC2pa(out, it.value) }
                if (drop.isEmpty()) continue
                var track = out.copyOfRange(t.start, t.end)
                for ((k, e) in drop.sortedByDescending { it.value.start }) {
                    val next = events.getOrNull(k + 1)
                    val s = e.start - t.start
                    if (e.delta > 0 && next != null) {
                        // The removed event's delta-time moves to the next event, so the timing stays the same.
                        val (nd, ne) = varint(out, next.start)
                        val merged = vlq(nd + e.delta)
                        track = B.splice(track, s, ne - e.start, merged)
                        track = withLength(track, merged.size - (ne - e.start))
                    } else {
                        track = B.splice(track, s, e.end - e.start, ByteArray(0))
                        track = withLength(track, -(e.end - e.start))
                    }
                }
                out = B.splice(out, t.start, t.end - t.start, track)
            }
            return out
        }

        fun embed(base: ByteArray, store: ByteArray): C2paLayout {
            cannotEmbed(base)?.let { C2paContainers.fail(it) }
            val t = designated(base, tracks(base))!!
            val eot = events(base, t).last()
            val head = byteArrayOf(0) + byteArrayOf(0xFF.toByte(), 0x7F) + vlq(3L + store.size) + ID
            val insert = head + store + vlq(eot.delta) + base.copyOfRange(eot.eventStart, eot.end)
            val out = B.splice(base, eot.start, eot.end - eot.start, insert)
            B.put32(out, t.start + 4, B.u32(out, t.start + 4) + insert.size - (eot.end - eot.start))
            return C2paLayout(out, C2paRange((eot.start + head.size).toLong(), store.size.toLong()))
        }
    }

    // ---------------------------------------------------------------- BlockFact (A.3.13)

    internal object BlockFact {
        class Block(val type: String, val start: Int, val dataStart: Int, val end: Int)

        /** Where the extension block count is (null when the file ends after the media payload) and the blocks. */
        class Layout(val countAt: Int, val hasCount: Boolean, val blocks: List<Block>)

        fun parse(b: ByteArray): Layout? = runCatching {
            if (b.size < 8 || B.u8(b, 0) != 0xFA) return null
            val n = B.u32(b, 4)
            if (8 + n > b.size) return null
            val meta = Json.parseToJsonElement(b.copyOfRange(8, (8 + n).toInt()).decodeToString()) as? JsonObject ?: return null
            if ((meta["format_version"] as? JsonPrimitive)?.longOrNull != 2L) return null
            val m = (meta["media_length"] as? JsonPrimitive)?.longOrNull ?: return null
            val p = 8 + n + m
            if (m < 0 || p > b.size) return null
            if (p == b.size.toLong()) return Layout(p.toInt(), false, emptyList())
            if (p + 2 > b.size) return null
            val count = B.u16(b, p.toInt())
            var i = p.toInt() + 2
            val blocks = ArrayList<Block>()
            repeat(count) {
                if (i + 8 > b.size) return null
                val len = B.u32(b, i + 4)
                if (i + 8 + len > b.size) return null
                blocks.add(Block(B.ascii(b, i, 4), i, i + 8, (i + 8 + len).toInt()))
                i = (i + 8 + len).toInt()
            }
            if (i != b.size) return null
            Layout(p.toInt(), true, blocks)
        }.getOrNull()

        fun isBlockFact(b: ByteArray): Boolean = b.size >= 8 && B.u8(b, 0) == 0xFA && parse(b) != null

        fun mediaType(b: ByteArray): String = when (b.getOrNull(1)?.toInt()?.toChar()) {
            'A' -> "audio/vnd.blockfact.facta"
            'V' -> "video/vnd.blockfact.factv"
            else -> "image/vnd.blockfact.facti"
        }

        fun locate(b: ByteArray): Pair<ByteArray, C2paRange>? {
            val x = parse(b)?.blocks?.filter { it.type == "C2PA" }?.singleOrNull() ?: return null
            return b.copyOfRange(x.dataStart, x.end) to C2paRange(x.dataStart.toLong(), (x.end - x.dataStart).toLong())
        }

        fun strip(b: ByteArray): ByteArray {
            val l = parse(b) ?: return b
            val drop = l.blocks.filter { it.type == "C2PA" }
            if (drop.isEmpty()) return b
            var out = b
            for (x in drop.sortedByDescending { it.start }) out = B.splice(out, x.start, x.end - x.start, ByteArray(0))
            val count = l.blocks.size - drop.size
            out[l.countAt] = (count ushr 8).toByte(); out[l.countAt + 1] = count.toByte()
            return out
        }

        fun embed(base: ByteArray, store: ByteArray): C2paLayout {
            val l = parse(base) ?: C2paContainers.fail("BlockFact layout")
            val count = l.blocks.size + 1
            if (count > 0xFFFF) C2paContainers.fail("BlockFact block count")
            val head = if (l.hasCount) base.copyOf().also { it[l.countAt] = (count ushr 8).toByte(); it[l.countAt + 1] = count.toByte() } else base + B.be16(count)
            val block = "C2PA".encodeToByteArray() + B.be32(store.size.toLong())
            return C2paLayout(head + block + store, C2paRange((head.size + block.size).toLong(), store.size.toLong()))
        }
    }

    // ---------------------------------------------------------------- Parquet (A.3.14), Thrift compact footer

    internal object Parquet {
        fun isParquet(b: ByteArray): Boolean = b.size >= 12 && B.at(b, 0, "PAR1") && (B.at(b, b.size - 4, "PAR1") || B.at(b, b.size - 4, "PARE"))

        /** A field of a Thrift struct: id, compact type and the bytes of its value. */
        class Field(val id: Int, val type: Int, val start: Int, val end: Int)

        private class Reader(val b: ByteArray, var i: Int, val end: Int) {
            fun u8(): Int { if (i >= end) C2paContainers.fail("Parquet footer truncated"); return B.u8(b, i++) }
            fun varint(): Long {
                var v = 0L
                var shift = 0
                while (true) {
                    val x = u8()
                    v = v or ((x and 0x7F).toLong() shl shift)
                    if (x and 0x80 == 0) return v
                    shift += 7
                    if (shift > 63) C2paContainers.fail("Parquet varint")
                }
            }
            fun skip(n: Long) { if (n < 0 || i + n > end) C2paContainers.fail("Parquet footer truncated"); i += n.toInt() }

            fun value(type: Int, element: Boolean) {
                when (type) {
                    1, 2 -> if (element) skip(1)
                    3 -> skip(1)
                    4, 5, 6 -> varint()
                    7 -> skip(8)
                    8 -> skip(varint())
                    9, 10 -> { val h = u8(); var n = (h ushr 4).toLong(); if (n == 15L) n = varint(); repeat(n.toInt()) { value(h and 0x0F, true) } }
                    11 -> { val n = varint(); if (n > 0) { val kv = u8(); repeat(n.toInt()) { value(kv ushr 4, true); value(kv and 0x0F, true) } } }
                    12 -> fields()
                    13 -> skip(16)
                    else -> C2paContainers.fail("Thrift type $type")
                }
            }

            /** The fields of a struct up to its stop byte (consumed). */
            fun fields(): List<Field> {
                val out = ArrayList<Field>()
                var last = 0
                while (true) {
                    val h = u8()
                    if (h == 0) return out
                    val type = h and 0x0F
                    val d = h ushr 4
                    val id = if (d == 0) varint().let { ((it ushr 1) xor -(it and 1)).toInt() } else last + d
                    val s = i
                    value(type, false)
                    out.add(Field(id, type, s, i))
                    last = id
                }
            }
        }

        private class Footer(val start: Int, val fields: List<Field>)

        private fun footer(b: ByteArray): Footer {
            if (!isParquet(b) || !B.at(b, b.size - 4, "PAR1")) C2paContainers.fail("Parquet footer")
            val len = B.le32(b, b.size - 8)
            val start = b.size - 8 - len
            if (start < 4) C2paContainers.fail("Parquet footer length")
            val r = Reader(b, start.toInt(), b.size - 8)
            val fields = r.fields()
            if (r.i != b.size - 8) C2paContainers.fail("Parquet footer length")
            return Footer(start.toInt(), fields)
        }

        /** A KeyValue of key_value_metadata: its bytes, key, and where its value's bytes are. */
        private class Entry(val start: Int, val end: Int, val key: String?, val valueStart: Int, val valueEnd: Int)

        private fun entries(b: ByteArray, f: Field): List<Entry> {
            val r = Reader(b, f.start, f.end)
            val h = r.u8()
            var n = (h ushr 4).toLong()
            if (n == 15L) n = r.varint()
            if (h and 0x0F != 12) C2paContainers.fail("key_value_metadata")
            return (0 until n.toInt()).map {
                val s = r.i
                val kv = r.fields()
                fun text(id: Int): Pair<Int, Int>? = kv.firstOrNull { it.id == id && it.type == 8 }?.let { fld ->
                    val rr = Reader(b, fld.start, fld.end)
                    val len = rr.varint()
                    rr.i to (rr.i + len.toInt())
                }
                val k = text(1)
                val v = text(2)
                Entry(s, r.i, k?.let { (a, z) -> b.copyOfRange(a, z).decodeToString() }, v?.first ?: -1, v?.second ?: -1)
            }
        }

        fun locate(b: ByteArray): Pair<ByteArray, C2paRange>? {
            val f = footer(b).fields.firstOrNull { it.id == 5 && it.type == 9 } ?: return null
            val e = entries(b, f).filter { it.key == KEY }.singleOrNull()?.takeIf { it.valueStart >= 0 } ?: return null
            val jumbf = Base64.Default.decode(b.copyOfRange(e.valueStart, e.valueEnd).decodeToString())
            return jumbf to C2paRange(e.valueStart.toLong(), (e.valueEnd - e.valueStart).toLong())
        }

        fun cannotEmbed(b: ByteArray): String? = when {
            B.at(b, b.size - 4, "PARE") -> ct("core_c2pa_sidecar_parquet_encrypted")
            runCatching { footer(b) }.isFailure -> ct("core_c2pa_sidecar_parquet")
            else -> null
        }

        private fun uvarint(v: Long): ByteArray {
            val out = ArrayList<Byte>()
            var x = v
            while (x >= 0x80) { out.add(((x and 0x7F) or 0x80).toByte()); x = x ushr 7 }
            out.add(x.toByte())
            return out.toByteArray()
        }

        private fun fieldHeader(prev: Int, id: Int, type: Int): ByteArray {
            val d = id - prev
            return if (d in 1..15) byteArrayOf(((d shl 4) or type).toByte())
            else byteArrayOf(type.toByte()) + uvarint(((id shl 1) xor (id shr 31)).toLong() and 0xFFFFFFFFL)
        }

        private fun listHeader(n: Int): ByteArray = if (n < 15) byteArrayOf(((n shl 4) or 12).toByte()) else byteArrayOf(0xFC.toByte()) + uvarint(n.toLong())

        /** The footer rebuilt from its fields, key_value_metadata holding [kept] entries and [added] last. */
        private fun rebuild(b: ByteArray, fields: List<Field>, kept: List<ByteArray>?, added: ByteArray?): Pair<ByteArray, Int> {
            val parts = ArrayList<ByteArray>()
            var prev = 0
            var size = 0
            var valueAt = -1
            fun add(x: ByteArray) { parts.add(x); size += x.size }
            val items = (kept.orEmpty() + listOfNotNull(added))
            var placed = items.isEmpty()
            fun putKv() {
                add(fieldHeader(prev, 5, 9))
                prev = 5
                add(listHeader(items.size))
                for (x in kept.orEmpty()) add(x)
                if (added != null) { valueAt = size; add(added) }
                placed = true
            }
            for (f in fields) {
                if (f.id == 5 && f.type == 9) { if (!placed) putKv(); continue }
                if (!placed && f.id > 5) putKv()
                add(fieldHeader(prev, f.id, f.type))
                prev = f.id
                add(b.copyOfRange(f.start, f.end))
            }
            if (!placed) putKv()
            add(byteArrayOf(0))
            return C2paCbor.concat(parts) to valueAt
        }

        private fun keyValue(value: String): Pair<ByteArray, Int> {
            val k = KEY.encodeToByteArray()
            val v = value.encodeToByteArray()
            val head = byteArrayOf(0x18) + uvarint(k.size.toLong()) + k + byteArrayOf(0x18) + uvarint(v.size.toLong())
            return (head + v + byteArrayOf(0)) to head.size
        }

        private fun kept(b: ByteArray, fields: List<Field>): List<ByteArray>? =
            fields.firstOrNull { it.id == 5 && it.type == 9 }?.let { f -> entries(b, f).filter { it.key != KEY }.map { b.copyOfRange(it.start, it.end) } }

        fun strip(b: ByteArray): ByteArray {
            val ft = runCatching { footer(b) }.getOrElse { return b }
            val f = ft.fields.firstOrNull { it.id == 5 && it.type == 9 } ?: return b
            if (entries(b, f).none { it.key == KEY }) return b
            val (footer, _) = rebuild(b, ft.fields, kept(b, ft.fields), null)
            return b.copyOfRange(0, ft.start) + footer + B.le32b(footer.size.toLong()) + "PAR1".encodeToByteArray()
        }

        fun embed(base: ByteArray, store: ByteArray): C2paLayout {
            cannotEmbed(base)?.let { C2paContainers.fail(it) }
            val ft = footer(base)
            val encoded = Base64.Default.encode(store)
            val (kv, inner) = keyValue(encoded)
            val (footer, at) = rebuild(base, ft.fields, kept(base, ft.fields), kv)
            val out = base.copyOfRange(0, ft.start) + footer + B.le32b(footer.size.toLong()) + "PAR1".encodeToByteArray()
            return C2paLayout(out, C2paRange((ft.start + at + inner).toLong(), encoded.length.toLong()))
        }
    }

    // ---------------------------------------------------------------- ONNX (A.3.15), protobuf ModelProto

    internal object Onnx {
        class Field(val number: Long, val wire: Int, val start: Int, val payloadStart: Int, val end: Int)

        private fun varint(b: ByteArray, from: Int, end: Int): Pair<Long, Int> {
            var v = 0L
            var shift = 0
            var i = from
            while (true) {
                if (i >= end) throw IllegalArgumentException("protobuf truncated")
                val x = B.u8(b, i++)
                v = v or ((x and 0x7F).toLong() shl shift)
                if (x and 0x80 == 0) return v to i
                shift += 7
                if (shift > 63) throw IllegalArgumentException("protobuf varint")
            }
        }

        /** The fields of a message from [from] to [to]; throws when the bytes are not a well-formed message. */
        fun fields(b: ByteArray, from: Int = 0, to: Int = b.size): List<Field> {
            val out = ArrayList<Field>()
            var i = from
            while (i < to) {
                val s = i
                val (tag, j) = varint(b, i, to)
                val number = tag ushr 3
                val wire = (tag and 7).toInt()
                if (number == 0L) throw IllegalArgumentException("protobuf field 0")
                var ps = j
                val e = when (wire) {
                    0 -> varint(b, j, to).second
                    1 -> j + 8
                    2 -> { val (len, k) = varint(b, j, to); ps = k; if (len < 0 || len > to - k) throw IllegalArgumentException("protobuf length"); k + len.toInt() }
                    5 -> j + 4
                    else -> throw IllegalArgumentException("protobuf wire type $wire")
                }
                if (e > to) throw IllegalArgumentException("protobuf truncated")
                out.add(Field(number, wire, s, ps, e))
                i = e
            }
            return out
        }

        /** A ModelProto: it parses whole, with ir_version (1, varint) and a graph (7) that parses whole as a message. */
        fun isOnnx(b: ByteArray): Boolean = b.size > 4 && runCatching {
            val f = fields(b)
            val graph = f.filter { it.number == 7L && it.wire == 2 }
            f.any { it.number == 1L && it.wire == 0 } && graph.size == 1 && fields(b, graph[0].payloadStart, graph[0].end).isNotEmpty()
        }.getOrDefault(false)

        /** The key of a metadata_props entry and where its value is. */
        private fun entry(b: ByteArray, f: Field): Triple<String?, Int, Int>? {
            if (f.number != 14L || f.wire != 2) return null
            val inner = runCatching { fields(b, f.payloadStart, f.end) }.getOrNull() ?: return null
            val key = inner.lastOrNull { it.number == 1L && it.wire == 2 }?.let { b.copyOfRange(it.payloadStart, it.end).decodeToString() }
            val v = inner.lastOrNull { it.number == 2L && it.wire == 2 }
            return Triple(key, v?.payloadStart ?: -1, v?.end ?: -1)
        }

        private fun isC2pa(b: ByteArray, f: Field) = entry(b, f)?.first == KEY

        fun locate(b: ByteArray): Pair<ByteArray, C2paRange>? {
            val hit = fields(b).mapNotNull { entry(b, it) }.filter { it.first == KEY }.singleOrNull() ?: return null
            if (hit.second < 0) return null
            val jumbf = Base64.Default.decode(b.copyOfRange(hit.second, hit.third).decodeToString())
            return jumbf to C2paRange(hit.second.toLong(), (hit.third - hit.second).toLong())
        }

        fun strip(b: ByteArray): ByteArray {
            val fields = runCatching { fields(b) }.getOrElse { return b }
            if (fields.none { isC2pa(b, it) }) return b
            return C2paCbor.concat(fields.filter { !isC2pa(b, it) }.map { b.copyOfRange(it.start, it.end) })
        }

        private fun len(v: Long): ByteArray {
            val out = ArrayList<Byte>()
            var x = v
            while (x >= 0x80) { out.add(((x and 0x7F) or 0x80).toByte()); x = x ushr 7 }
            out.add(x.toByte())
            return out.toByteArray()
        }

        /** The model with a metadata_props entry c2pa:manifest appended (the reference SDK's placement). */
        fun embed(base: ByteArray, store: ByteArray): C2paLayout {
            runCatching { fields(base) }.getOrElse { C2paContainers.fail("ONNX ModelProto") }
            val key = KEY.encodeToByteArray()
            val value = Base64.Default.encode(store).encodeToByteArray()
            val head = byteArrayOf(0x0A) + len(key.size.toLong()) + key + byteArrayOf(0x12) + len(value.size.toLong())
            val entry = head + value
            val tag = byteArrayOf(0x72) + len(entry.size.toLong())
            return C2paLayout(base + tag + entry, C2paRange((base.size + tag.size + head.size).toLong(), value.size.toLong()))
        }
    }

    // ---------------------------------------------------------------- SafeTensors (A.3.16)

    internal object SafeTensors {
        /** Minimal JSON scanning over the header (one character per byte), for byte offsets of keys and values. */
        private class Scan(val t: String) {
            fun ws(i: Int): Int { var k = i; while (k < t.length && t[k] in " \t\r\n") k++; return k }

            /** The end (after the closing quote) of the string starting at [i]. */
            fun string(i: Int): Int {
                if (t.getOrNull(i) != '"') throw IllegalArgumentException("JSON string")
                var k = i + 1
                while (k < t.length) {
                    when (t[k]) { '\\' -> k += 2; '"' -> return k + 1; else -> k++ }
                }
                throw IllegalArgumentException("JSON string")
            }

            fun value(i: Int): Int = when (t.getOrNull(i)) {
                '"' -> string(i)
                '{' -> container(i, '}', true)
                '[' -> container(i, ']', false)
                null -> throw IllegalArgumentException("JSON value")
                else -> { var k = i; while (k < t.length && t[k] !in ",}] \t\r\n") k++; if (k == i) throw IllegalArgumentException("JSON value"); k }
            }

            /** The members of the object at [i]: (key start, key end, value start, value end); and the object's end. */
            fun members(i: Int): Pair<List<IntArray>, Int> {
                if (t.getOrNull(i) != '{') throw IllegalArgumentException("JSON object")
                val out = ArrayList<IntArray>()
                var k = ws(i + 1)
                if (t.getOrNull(k) == '}') return out to k + 1
                while (true) {
                    val ks = k
                    val ke = string(k)
                    k = ws(ke)
                    if (t.getOrNull(k) != ':') throw IllegalArgumentException("JSON object")
                    val vs = ws(k + 1)
                    val ve = value(vs)
                    out.add(intArrayOf(ks, ke, vs, ve))
                    k = ws(ve)
                    when (t.getOrNull(k)) {
                        ',' -> k = ws(k + 1)
                        '}' -> return out to k + 1
                        else -> throw IllegalArgumentException("JSON object")
                    }
                }
            }

            private fun container(i: Int, close: Char, obj: Boolean): Int {
                if (obj) return members(i).second
                var k = ws(i + 1)
                if (t.getOrNull(k) == close) return k + 1
                while (true) {
                    k = ws(value(k))
                    when (t.getOrNull(k)) { ',' -> k = ws(k + 1); close -> return k + 1; else -> throw IllegalArgumentException("JSON array") }
                }
            }

            fun key(m: IntArray) = t.substring(m[0] + 1, m[1] - 1)
        }

        private class Header(val text: String, val end: Int, val top: List<IntArray>, val meta: IntArray?, val metaMembers: List<IntArray>)

        /** The header from offset 8 to the end of its JSON object (whatever the length field says). */
        private fun header(b: ByteArray): Header {
            val n = B.le64(b, 0)
            if (n < 2 || n > b.size - 8L) throw IllegalArgumentException("SafeTensors header length")
            val t = C2paText.text(b.copyOfRange(8, b.size.coerceAtMost((8 + n + 4096).coerceAtMost(Int.MAX_VALUE.toLong()).toInt())))
            val s = Scan(t)
            val (top, end) = s.members(s.ws(0))
            val meta = top.filter { s.key(it) == "__metadata__" && t[it[2]] == '{' }
            if (meta.size > 1) throw IllegalArgumentException("two __metadata__")
            val mm = meta.firstOrNull()?.let { s.members(it[2]).first }.orEmpty()
            return Header(t, end, top, meta.firstOrNull(), mm)
        }

        fun isSafeTensors(b: ByteArray): Boolean = b.size >= 10 && B.u8(b, 8) == '{'.code && B.le64(b, 0) in 2L..(b.size - 8L) &&
            runCatching { header(b) }.isSuccess

        /** True when the 8-byte length equals the JSON header with its trailing white space (C2PA 14.12.1.6). */
        fun lengthConsistent(b: ByteArray): Boolean = runCatching {
            val h = header(b)
            val n = B.le64(b, 0).toInt()
            n >= h.end && h.text.substring(h.end, n).all { it in " \t\r\n" }
        }.getOrDefault(false)

        private fun c2pa(h: Header): List<IntArray> = h.metaMembers.filter { Scan(h.text).key(it) == KEY && h.text[it[2]] == '"' }

        fun locate(b: ByteArray): Pair<ByteArray, C2paRange>? {
            val h = header(b)
            val m = c2pa(h).singleOrNull() ?: return null
            val value = h.text.substring(m[2] + 1, m[3] - 1)
            return Base64.Default.decode(value) to C2paRange((8 + m[2] + 1).toLong(), value.length.toLong())
        }

        /** [t] without the member [m] of an object and the comma that joins it to a neighbour. */
        private fun removeMember(t: String, m: IntArray, s: Scan): String {
            val after = s.ws(m[3])
            if (t.getOrNull(after) == ',') return t.removeRange(m[0], s.ws(after + 1))
            var before = m[0] - 1
            while (before >= 0 && t[before] in " \t\r\n") before--
            return if (before >= 0 && t[before] == ',') t.removeRange(before, m[3]) else t.removeRange(m[0], m[3])
        }

        /** The file with header text [h] (padded with spaces to keep the data 8-byte aligned) before the data at [dataAt]. */
        private fun assemble(b: ByteArray, h: String, dataAt: Int): ByteArray {
            val trimmed = h.trimEnd(' ')
            val pad = (8 - (trimmed.length % 8)) % 8
            val text = trimmed + " ".repeat(pad)
            val out = ByteArray(8) + C2paText.bytes(text) + b.copyOfRange(dataAt, b.size)
            for (i in 0 until 8) out[i] = (text.length.toLong() ushr (8 * i)).toByte()
            return out
        }

        fun strip(b: ByteArray): ByteArray {
            val h = runCatching { header(b) }.getOrElse { return b }
            val hits = c2pa(h)
            if (hits.isEmpty()) return b
            val n = B.le64(b, 0).toInt()
            var t = h.text.substring(0, n)
            val s = Scan(t)
            for (m in hits.sortedByDescending { it[0] }) t = removeMember(t, m, s)
            // An __metadata__ object left empty goes too.
            val again = header(ByteArray(8).also { for (i in 0 until 8) it[i] = (t.length.toLong() ushr (8 * i)).toByte() } + C2paText.bytes(t))
            val meta = again.meta
            if (meta != null && again.metaMembers.isEmpty()) t = removeMember(t, meta, Scan(t))
            return assemble(b, t, 8 + n)
        }

        fun embed(base: ByteArray, store: ByteArray): C2paLayout {
            val h = runCatching { header(base) }.getOrElse { C2paContainers.fail("SafeTensors header") }
            if (!lengthConsistent(base)) C2paContainers.fail("SafeTensors header length")
            val n = B.le64(base, 0).toInt()
            val t = h.text.substring(0, n)
            val encoded = Base64.Default.encode(store)
            val member = "\"$KEY\":\"$encoded\""
            val (at, insert, inner) = if (h.meta != null) {
                val open = h.meta[2] + 1
                Triple(open, member + if (h.metaMembers.isNotEmpty()) "," else "", member.length - encoded.length - 1)
            } else {
                val open = t.indexOf('{') + 1
                val prefix = "\"__metadata__\":{"
                Triple(open, prefix + member + "}" + if (h.top.isNotEmpty()) "," else "", prefix.length + member.length - encoded.length - 1)
            }
            val out = assemble(base, t.substring(0, at) + insert + t.substring(at), 8 + n)
            return C2paLayout(out, C2paRange((8 + at + inner).toLong(), encoded.length.toLong()))
        }
    }
}
