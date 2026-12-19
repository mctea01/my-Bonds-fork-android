package diw.wallet.core.util

/**
 * A bzip2 decoder (the format of bzip2 1.0, as OpenPGP compressed data algorithm 3 uses it): Huffman and MTF decoding,
 * the inverse Burrows-Wheeler transform and the run-length stages, with block and stream CRCs checked. Concatenated
 * streams are read one after another. Randomised blocks (the fallback of some encoders, Bouncy Castle among them, on
 * highly repetitive input) are de-randomised.
 */
object Bzip2 {
    private const val MAX_GROUPS = 6
    private const val GROUP_SIZE = 50
    private const val MAX_CODE_LEN = 20
    private const val RUNA = 0
    private const val RUNB = 1

    class Bzip2Exception(message: String) : IllegalArgumentException(message)

    private class Bits(val data: ByteArray) {
        var pos = 0L
        val size = data.size * 8L

        fun bit(): Int {
            if (pos >= size) throw Bzip2Exception("Truncated bzip2 data")
            val b = (data[(pos ushr 3).toInt()].toInt() ushr (7 - (pos and 7).toInt())) and 1
            pos++
            return b
        }

        fun bits(n: Int): Int {
            var v = 0
            repeat(n) { v = (v shl 1) or bit() }
            return v
        }

        fun long(n: Int): Long {
            var v = 0L
            repeat(n) { v = (v shl 1) or bit().toLong() }
            return v
        }

        val remaining: Long get() = size - pos
    }

    private val CRC = IntArray(256).also { t ->
        for (i in 0 until 256) {
            var c = i shl 24
            repeat(8) { c = if (c and 0x80000000.toInt() != 0) (c shl 1) xor 0x04C11DB7 else c shl 1 }
            t[i] = c
        }
    }

    /** The table of bzip2 0.9.0 block randomisation (BZ2_rNums), which later encoders still use as a fallback. */
    private val R_NUMS = shortArrayOf(
        619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491,
        741, 242, 949, 214, 733, 859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436,
        278, 496, 867, 210, 399, 680, 480, 51, 878, 465, 811, 169, 869, 675, 611, 697,
        867, 561, 862, 687, 507, 283, 482, 129, 807, 591, 733, 623, 150, 238, 59, 379,
        684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476, 693, 425, 174, 647,
        73, 122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874, 474,
        882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604,
        958, 533, 221, 400, 386, 867, 600, 782, 382, 596, 414, 171, 516, 375, 682, 485,
        911, 276, 98, 553, 163, 354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186,
        263, 647, 537, 686, 600, 224, 469, 68, 770, 919, 190, 373, 294, 822, 808, 206,
        184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715, 67, 618, 276, 204, 918,
        873, 777, 604, 560, 951, 160, 578, 722, 79, 804, 96, 409, 713, 940, 652, 934,
        970, 447, 318, 353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99,
        820, 908, 609, 772, 154, 274, 580, 184, 79, 626, 630, 742, 653, 282, 762, 623,
        680, 81, 927, 626, 789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250,
        170, 774, 972, 275, 999, 639, 495, 78, 352, 126, 857, 956, 358, 619, 580, 124,
        737, 594, 701, 612, 669, 112, 134, 694, 363, 992, 809, 743, 168, 974, 944, 375,
        748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988, 739, 511, 655, 814, 334,
        249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268,
        926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700,
        946, 670, 656, 610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502,
        894, 679, 243, 440, 680, 879, 194, 572, 640, 724, 926, 56, 204, 700, 707, 151,
        457, 449, 797, 195, 791, 558, 945, 679, 297, 59, 87, 824, 713, 663, 412, 693,
        342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329, 343, 97, 430, 751,
        497, 314, 983, 374, 822, 928, 140, 206, 73, 263, 980, 736, 876, 478, 430, 305,
        170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827,
        150, 790, 288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831,
        547, 261, 524, 462, 293, 465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758,
        745, 193, 768, 550, 608, 933, 378, 286, 215, 979, 792, 961, 61, 688, 793, 644,
        986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645, 210, 389, 550, 919, 135,
        780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713, 857, 265,
        203, 50, 668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638
    )

    /** The decompressed bytes of [data]; throws [Bzip2Exception] on bad data or when more than [maxBytes] come out. */
    fun decode(data: ByteArray, maxBytes: Long = Long.MAX_VALUE): ByteArray {
        val bits = Bits(data)
        val out = ByteSink(maxOf(64, minOf(data.size.toLong() * 4, 1L shl 24).toInt()))
        var total = 0L
        var first = true
        while (true) {
            // Byte-aligned stream header "BZh1".."BZh9"; anything after the last stream must be padding.
            bits.pos = (bits.pos + 7) and 7L.inv()
            if (bits.remaining < 32) {
                if (first) throw Bzip2Exception("Not bzip2 data")
                break
            }
            val magic = bits.bits(24)
            if (magic != 0x425A68) {
                if (first) throw Bzip2Exception("Not bzip2 data")
                break
            }
            first = false
            val level = bits.bits(8) - '0'.code
            if (level !in 1..9) throw Bzip2Exception("Bad bzip2 block size")
            val blockMax = level * 100_000
            var combined = 0
            while (true) {
                val marker = bits.long(48)
                val crc = bits.long(32).toInt()
                if (marker == 0x177245385090L) {
                    if (crc != combined) throw Bzip2Exception("bzip2 stream CRC mismatch")
                    break
                }
                if (marker != 0x314159265359L) throw Bzip2Exception("Bad bzip2 block header")
                val block = block(bits, blockMax)
                val state = longArrayOf(total, 0xFFFFFFFFL)
                runLengths(block, out, state, maxBytes)
                total = state[0]
                val blockCrc = state[1].toInt().inv()
                if (blockCrc != crc) throw Bzip2Exception("bzip2 block CRC mismatch")
                combined = ((combined shl 1) or (combined ushr 31)) xor blockCrc
            }
        }
        return out.toByteArray()
    }

    /** One block's bytes after Huffman, MTF and the inverse BWT, before the final run-length stage. */
    private fun block(bits: Bits, blockMax: Int): ByteArray {
        val randomised = bits.bit() == 1
        val origPtr = bits.bits(24)
        // Symbol map: 16 ranges of 16 byte values.
        val used = bits.bits(16)
        val seqToUnseq = IntArray(256)
        var nInUse = 0
        for (i in 0 until 16) {
            if (used and (0x8000 ushr i) == 0) continue
            val sub = bits.bits(16)
            for (j in 0 until 16) if (sub and (0x8000 ushr j) != 0) seqToUnseq[nInUse++] = i * 16 + j
        }
        if (nInUse == 0) throw Bzip2Exception("bzip2 block without symbols")
        val alphaSize = nInUse + 2
        val nGroups = bits.bits(3)
        if (nGroups !in 2..MAX_GROUPS) throw Bzip2Exception("Bad bzip2 group count")
        val nSelectors = bits.bits(15)
        if (nSelectors < 1) throw Bzip2Exception("Bad bzip2 selector count")
        val mtfGroups = IntArray(nGroups) { it }
        val selectors = IntArray(nSelectors)
        for (i in 0 until nSelectors) {
            var j = 0
            while (bits.bit() == 1) {
                j++
                if (j >= nGroups) throw Bzip2Exception("Bad bzip2 selector")
            }
            val v = mtfGroups[j]
            for (k in j downTo 1) mtfGroups[k] = mtfGroups[k - 1]
            mtfGroups[0] = v
            selectors[i] = v
        }
        val limit = Array(nGroups) { IntArray(MAX_CODE_LEN + 2) }
        val base = Array(nGroups) { IntArray(MAX_CODE_LEN + 2) }
        val perm = Array(nGroups) { IntArray(alphaSize) }
        val minLens = IntArray(nGroups)
        for (t in 0 until nGroups) {
            val len = IntArray(alphaSize)
            var curr = bits.bits(5)
            for (i in 0 until alphaSize) {
                while (true) {
                    if (curr < 1 || curr > MAX_CODE_LEN) throw Bzip2Exception("Bad bzip2 code length")
                    if (bits.bit() == 0) break
                    curr += if (bits.bit() == 0) 1 else -1
                }
                len[i] = curr
            }
            val minLen = len.min()
            val maxLen = len.max()
            minLens[t] = minLen
            tables(len, alphaSize, minLen, maxLen, limit[t], base[t], perm[t])
        }
        // Huffman symbols to MTF indices, runs of the front symbol expanded.
        val block = ByteArray(blockMax)
        var n = 0
        val mtf = IntArray(256) { it }
        var groupIndex = -1
        var groupLeft = 0
        var t = 0
        var runLength = 0
        var runWeight = 1
        fun flushRun() {
            if (runLength == 0) return
            if (n + runLength > blockMax) throw Bzip2Exception("bzip2 block overflows")
            val b = seqToUnseq[mtf[0]].toByte()
            for (k in 0 until runLength) block[n + k] = b
            n += runLength
            runLength = 0
            runWeight = 1
        }
        while (true) {
            if (groupLeft == 0) {
                groupIndex++
                if (groupIndex >= nSelectors) throw Bzip2Exception("bzip2 selectors run out")
                t = selectors[groupIndex]
                groupLeft = GROUP_SIZE
            }
            groupLeft--
            var zn = minLens[t]
            var zvec = bits.bits(zn)
            while (zn <= MAX_CODE_LEN && zvec > limit[t][zn]) {
                zn++
                zvec = (zvec shl 1) or bits.bit()
            }
            if (zn > MAX_CODE_LEN) throw Bzip2Exception("Bad bzip2 Huffman code")
            val idx = zvec - base[t][zn]
            if (idx < 0 || idx >= alphaSize) throw Bzip2Exception("Bad bzip2 Huffman code")
            val sym = perm[t][idx]
            if (sym == RUNA || sym == RUNB) {
                runLength += if (sym == RUNA) runWeight else 2 * runWeight
                runWeight = runWeight shl 1
                if (runLength > blockMax) throw Bzip2Exception("bzip2 run too long")
                continue
            }
            flushRun()
            if (sym == alphaSize - 1) break
            val pos = sym - 1
            if (n >= blockMax) throw Bzip2Exception("bzip2 block overflows")
            val v = mtf[pos]
            for (k in pos downTo 1) mtf[k] = mtf[k - 1]
            mtf[0] = v
            block[n++] = seqToUnseq[v].toByte()
        }
        if (origPtr >= n) throw Bzip2Exception("Bad bzip2 origin pointer")
        // Inverse BWT.
        val cftab = IntArray(257)
        for (i in 0 until n) cftab[(block[i].toInt() and 0xFF) + 1]++
        for (i in 1..256) cftab[i] += cftab[i - 1]
        val tt = IntArray(n)
        for (i in 0 until n) tt[cftab[block[i].toInt() and 0xFF]++] = i
        val out = ByteArray(n)
        var p = tt[origPtr]
        for (k in 0 until n) {
            out[k] = block[p]
            p = tt[p]
        }
        if (randomised) {
            var toGo = 0
            var tPos = 0
            for (k in 0 until n) {
                if (toGo == 0) {
                    toGo = R_NUMS[tPos].toInt()
                    tPos = (tPos + 1) % R_NUMS.size
                }
                toGo--
                if (toGo == 1) out[k] = (out[k].toInt() xor 1).toByte()
            }
        }
        return out
    }

    private fun tables(len: IntArray, alphaSize: Int, minLen: Int, maxLen: Int, limit: IntArray, base: IntArray, perm: IntArray) {
        var pp = 0
        for (i in minLen..maxLen) for (j in 0 until alphaSize) if (len[j] == i) perm[pp++] = j
        val count = IntArray(MAX_CODE_LEN + 2)
        for (i in 0 until alphaSize) count[len[i] + 1]++
        for (i in 1 until count.size) count[i] += count[i - 1]
        for (i in count.indices) base[i] = count[i]
        var vec = 0
        for (i in minLen..maxLen) {
            vec += base[i + 1] - base[i]
            limit[i] = vec - 1
            vec = vec shl 1
        }
        for (i in minLen + 1..maxLen) base[i] = ((limit[i - 1] + 1) shl 1) - base[i]
        for (i in maxLen + 1 until limit.size) limit[i] = Int.MAX_VALUE
    }

    /**
     * The final stage: four equal bytes are followed by a count of further repeats. [state] holds the running total
     * and the block CRC (MSB first, as bzip2 computes it), both updated.
     */
    private fun runLengths(block: ByteArray, out: ByteSink, state: LongArray, maxBytes: Long) {
        var total = state[0]
        var crc = state[1].toInt()
        fun emit(b: Int) {
            if (++total > maxBytes) throw Bzip2Exception("bzip2 output too large")
            out.write(b)
            crc = (crc shl 8) xor CRC[((crc ushr 24) xor b) and 0xFF]
        }
        var i = 0
        var last = -1
        var same = 0
        while (i < block.size) {
            val b = block[i++].toInt() and 0xFF
            if (same == 4) {
                repeat(b) { emit(last) }
                same = 0
                last = -1
                continue
            }
            if (b == last) same++ else { last = b; same = 1 }
            emit(b)
        }
        state[0] = total
        state[1] = crc.toLong() and 0xFFFFFFFFL
    }
}
