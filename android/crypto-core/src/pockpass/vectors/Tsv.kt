// Reader for the flat case files the crypto core is tested against.
//
// DRAFT (Phase 2). Two files, both generated and both committed:
//   android/crypto-core/testdata/vectors.tsv   (docs/vectors/gen-kotlin-cases.mjs)
//   docs/vectors/jvm/hpke-cases.tsv            (docs/vectors/gen-cross-impl.mjs)
// The unescaping here matches `escapeField` in gen-kotlin-cases.mjs exactly: the origin corpus
// deliberately contains tabs, newlines and NULs, and a case that cannot be carried through the
// file is a harness bug the gate must catch rather than a case that quietly disappears.
package pockpass.vectors

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Paths

class TsvException(val code: String) : Exception(code)

/** One case row: the kind, the case id and the remaining columns in file order. */
data class Row(val kind: String, val id: String, val fields: List<String>) {
    /** 1-based column access, matching the column lists in the case file header. */
    operator fun get(column: Int): String {
        if (column < 1 || column > fields.size) {
            throw TsvException("column_$column")
        }
        return fields[column - 1]
    }

    val kindAndId: String get() = "$kind $id"
}

object Tsv {
    fun read(path: String): List<Row> {
        val rows = ArrayList<Row>()
        for ((lineNumber, rawLine) in Files.readAllLines(Paths.get(path), StandardCharsets.UTF_8).withIndex()) {
            if (rawLine.isEmpty() || rawLine.startsWith("#")) {
                continue
            }
            val columns = rawLine.split('\t').map(::unescape)
            if (columns.size < 2) {
                throw TsvException("row_${lineNumber + 1}_too_short")
            }
            rows.add(Row(columns[0], columns[1], columns.drop(2)))
        }
        return rows
    }

    fun unescape(field: String): String {
        if (!field.contains('\\')) {
            return field
        }
        val out = StringBuilder(field.length)
        var i = 0
        while (i < field.length) {
            val ch = field[i]
            if (ch != '\\') {
                out.append(ch)
                i++
                continue
            }
            if (i + 1 >= field.length) {
                throw TsvException("trailing_escape")
            }
            when (field[i + 1]) {
                '\\' -> out.append('\\')
                't' -> out.append('\t')
                'n' -> out.append('\n')
                'r' -> out.append('\r')
                'u' -> {
                    if (i + 5 >= field.length) {
                        throw TsvException("short_unicode_escape")
                    }
                    val digits = field.substring(i + 2, i + 6)
                    if (!digits.all { (it in '0'..'9') || (it in 'a'..'f') }) {
                        throw TsvException("bad_unicode_escape")
                    }
                    out.append(digits.toInt(16).toChar())
                    i += 5 // the loop's i++ then lands just past \uXXXX
                }
                else -> throw TsvException("unknown_escape_${field[i + 1]}")
            }
            i++
        }
        return out.toString()
    }
}
