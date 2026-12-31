#!/usr/bin/env python3
"""Generates the platform-neutral facade of the wallet's Rust library (native/diw-zk-ffi) for core's commonMain, and
the two bridges that implement it with the generated bindings:

  core/src/commonMain/.../zk/ffi/ZkFfi.kt            the same records, enums, errors, callback interfaces, objects and
                                                     functions as the bindings, in package diw.wallet.core.zk.ffi, with
                                                     every call going to ZkFfi.api;
  core/src/jvmCommonMain/.../zk/native/JvmZkFfi.kt   ZkFfi.api over UniFFI's JNA bindings (JVM and Android);
  zk-native-ios/src/iosMain/.../IosZkFfi.kt          ZkFfi.api over Gobley's Kotlin/Native bindings (iOS).

Code in commonMain calls the library through the facade, so one copy serves every platform; the iOS bindings need a
cinterop that only builds on macOS, which is why core cannot use them directly. The facade is read from Gobley's
common declarations, which list the whole interface, so native/generate-bindings.sh runs this after both generators.
Usage: generate-ffi-facade.py <gobley common file> <repository root>
"""
import re
import sys
from pathlib import Path

PRIMITIVES = {
    "kotlin.Boolean", "kotlin.Byte", "kotlin.Short", "kotlin.Int", "kotlin.Long", "kotlin.UByte", "kotlin.UShort",
    "kotlin.UInt", "kotlin.ULong", "kotlin.Float", "kotlin.Double", "kotlin.String", "kotlin.ByteArray", "Unit",
}
MIRROR = "diw.wallet.core.zk.ffi"


def blocks(text):
    """Top-level declarations: (first line, whole text). A declaration that opens a parenthesis or a brace on its first
    line runs until its braces close; any other is that one line."""
    lines = text.split("\n")
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.startswith("public "):
            i += 1
            continue
        if not (line.rstrip().endswith("(") or "{" in line):
            out.append((line, line))
            i += 1
            continue
        depth, seen, j = 0, False, i
        while j < len(lines):
            depth += lines[j].count("{") - lines[j].count("}")
            seen = seen or "{" in lines[j]
            if seen and depth == 0:
                break
            j += 1
        out.append((line, "\n".join(lines[i:j + 1])))
        i = j + 1
    return out


def split_params(s):
    """`a`: T, `b`: List<U> -> [(a, T), (b, List<U>)]"""
    params, depth, cur = [], 0, ""
    for ch in s:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        if ch == "," and depth == 0:
            params.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        params.append(cur)
    result = []
    for p in params:
        p = p.strip()
        if not p:
            continue
        name, typ = p.split(":", 1)
        name = re.sub(r"^(public |private |override )*(val |var )?", "", name.strip()).strip().strip("`")
        result.append((name, typ.strip()))
    return result


def strip_docs(text):
    return re.sub(r"\n\s*/\*\*.*?\*/", "", text, flags=re.S)


class Model:
    def __init__(self, text):
        self.records, self.enums, self.sealed, self.errors = {}, {}, {}, {}
        self.callbacks, self.objects, self.functions = {}, {}, []
        self.object_methods = {}
        decls = blocks(strip_docs(text))
        for first, body in decls:
            if m := re.match(r"public data class (\w+) \(", first):
                fields = split_params(re.search(r"\((.*?)\n\) \{", body, re.S).group(1))
                self.records[m.group(1)] = (fields, body)
            elif m := re.match(r"public enum class (\w+)", first):
                self.enums[m.group(1)] = body
            elif m := re.match(r"public sealed class (\w+)\s*: kotlin.Exception", first):
                self.errors[m.group(1)] = self.variants(body, m.group(1))
            elif m := re.match(r"public sealed class (\w+)", first):
                self.sealed[m.group(1)] = (self.variants(body, m.group(1)), body)
            elif m := re.match(r"public interface (\w+)Interface \{", first):
                self.object_methods[m.group(1)] = self.methods(body)
            elif m := re.match(r"public interface (\w+) \{", first):
                if m.group(1) != "Disposable":
                    self.callbacks[m.group(1)] = self.methods(body)
            elif m := re.match(r"public expect open class (\w+)", first):
                ctors = [split_params(c) for c in re.findall(r"public constructor\((.*?)\)\n", body) if "NoPointer" not in c]
                self.objects[m.group(1)] = ctors
            elif first.startswith("public expect fun"):
                self.functions.append(self.signature(first, body))

    @staticmethod
    def signature(first, body):
        m = re.match(r"public (?:override |expect )?fun `(\w+)`\((.*)\)(?:: (.+))?$", first.strip())
        return (m.group(1), split_params(m.group(2)), (m.group(3) or "Unit").strip())

    def methods(self, body):
        out = []
        for line in body.split("\n"):
            line = line.strip()
            if line.startswith("public fun") or line.startswith("public override fun"):
                out.append(self.signature(line, ""))
        return out

    @staticmethod
    def variants(body, parent):
        out = []
        for m in re.finditer(r"public (?:data )?class (\w+)\(\s*(.*?)\)\s*: " + parent + r"\(\)", body, re.S):
            out.append((m.group(1), split_params(m.group(2))))
        for m in re.finditer(r"public (?:data )?object (\w+) : " + parent + r"\(\)", body):
            out.append((m.group(1), None))
        return out


def mirror_file(model):
    o = [f"""// Generated by native/generate-ffi-facade.py from the wallet's Rust library interface; do not edit.
@file:Suppress("RemoveRedundantBackticks", "unused")

package {MIRROR}

import kotlin.concurrent.Volatile

/**
 * The wallet's Rust library for common code: the bindings of each platform implement [ZkFfiApi] (JvmZkFfi on the JVM
 * and Android, IosZkFfi on iOS) and are set here once the library is loaded; until then every call reports
 * [ZkException.Unsupported] with `native_unavailable`.
 */
object ZkFfi {{
    @Volatile
    var api: ZkFfiApi? = null

    fun require(): ZkFfiApi = api ?: throw ZkException.Unsupported("native_unavailable")

    /** Whether a platform's bindings are installed. */
    val installed: Boolean get() = api != null
}}
"""]
    for name, (fields, body) in model.records.items():
        o.append(re.sub(r"\n\s*public companion object\n", "\n", body) + "\n")
    for name, body in model.enums.items():
        o.append(re.sub(r"\n\s*public companion object\n", "\n", body).replace("UNKNOWN;\n}", "UNKNOWN\n}") + "\n")
    for name, (variants, body) in model.sealed.items():
        o.append(body + "\n")
    for name, variants in model.errors.items():
        o.append(f"sealed class {name} : kotlin.Exception() {{")
        for v, fields in variants:
            params = ", ".join(f"val `{f}`: {t}" for f, t in fields)
            msg = " + \", \" + ".join(f"\"{f}=${{`{f}`}}\"" for f, _ in fields) or "\"\""
            o.append(f"    class {v}({params}) : {name}() {{\n        override val message: String get() = {msg}\n    }}")
        o.append("}\n")
    for name, methods in model.callbacks.items():
        o.append(f"interface {name} {{")
        for m, params, ret in methods:
            o.append(f"    fun `{m}`({decl(params)}){ret_decl(ret)}")
        o.append("}\n")
    for name, ctors in model.objects.items():
        o.append(f"interface {name} : AutoCloseable {{")
        for m, params, ret in model.object_methods.get(name, []):
            o.append(f"    fun `{m}`({decl(params)}){ret_decl(ret)}")
        o.append("}\n")
        for params in ctors:
            o.append(f"fun {name}({decl(params)}): {name} = ZkFfi.require().new{name}({args(params)})\n")
    o.append("/** The library's calls, as each platform's bindings provide them. */\ninterface ZkFfiApi {")
    for name, ctors in model.objects.items():
        for params in ctors:
            o.append(f"    fun new{name}({decl(params)}): {name}")
    for name, params, ret in model.functions:
        o.append(f"    fun `{name}`({decl(params)}){ret_decl(ret)}")
    o.append("}\n")
    for name, params, ret in model.functions:
        o.append(f"fun `{name}`({decl(params)}){ret_decl(ret)} = ZkFfi.require().`{name}`({args(params)})")
    return "\n".join(o) + "\n"


def decl(params):
    return ", ".join(f"`{n}`: {t}" for n, t in params)


def args(params):
    return ", ".join(f"`{n}`" for n, _ in params)


def ret_decl(ret):
    return "" if ret == "Unit" else f": {ret}"


class Bridge:
    """Conversions between the facade (M) and one platform's bindings (B), written with qualified names."""

    def __init__(self, model, bindings):
        self.m, self.b = model, bindings

    def needs(self, t):
        t = t.strip()
        if t.endswith("?"):
            return self.needs(t[:-1])
        if t.startswith("List<"):
            return self.needs(t[5:-1])
        return t not in PRIMITIVES

    def conv(self, expr, t, to):
        """[expr] of type [t] converted to "B" or "M"."""
        t = t.strip()
        if not self.needs(t):
            return expr
        if t.endswith("?"):
            return f"{expr}?.let {{ {self.conv('it', t[:-1], to)} }}"
        if t.startswith("List<"):
            return f"{expr}.map {{ {self.conv('it', t[5:-1], to)} }}"
        if t in self.m.objects:
            return f"({expr} as {t}Wrap).inner" if to == "B" else f"{t}Wrap({expr})"
        return f"{expr}.to{to}()"

    def q(self, side, t):
        """Type [t] qualified for one side."""
        t = t.strip()
        if t.endswith("?"):
            return self.q(side, t[:-1]) + "?"
        if t.startswith("List<"):
            return f"List<{self.q(side, t[5:-1])}>"
        if t in PRIMITIVES:
            return t
        return f"{MIRROR if side == 'M' else self.b}.{t}"

    def qdecl(self, params, side="M"):
        return ", ".join(f"`{n}`: {self.q(side, t)}" for n, t in params)

    def ret(self, ret, side="M"):
        return "" if ret == "Unit" else f": {self.q(side, ret)}"

    def source(self, package, name, doc):
        b, m = self.b, MIRROR
        o = [f"""// Generated by native/generate-ffi-facade.py; do not edit.
@file:Suppress("RemoveRedundantBackticks", "unused", "UNCHECKED_CAST", "RedundantSuppression")

package {package}

/** {doc} */
object {name} : {m}.ZkFfiApi {{
    /** Makes these bindings the ones [{m}.ZkFfi] calls. */
    fun install() {{
        {m}.ZkFfi.api = this
    }}
"""]
        for oname, ctors in self.m.objects.items():
            for params in ctors:
                call = ", ".join(self.conv(f"`{n}`", t, "B") for n, t in params)
                o.append(f"    override fun new{oname}({self.qdecl(params)}): {m}.{oname} = call {{ {oname}Wrap({b}.{oname}({call})) }}\n")
        for fname, params, ret in self.m.functions:
            call = ", ".join(self.conv(f"`{n}`", t, "B") for n, t in params)
            body = self.conv(f"{b}.`{fname}`({call})", ret, "M") if ret != "Unit" else f"{b}.`{fname}`({call})"
            o.append(f"    override fun `{fname}`({self.qdecl(params)}){self.ret(ret)} = call {{ {body} }}\n")
        o.append("}\n")
        o.append(f"""private inline fun <T> call(block: () -> T): T = try {{
    block()
}} catch (e: {b}.ZkException) {{
    throw e.toM()
}}

private inline fun <T> callback(block: () -> T): T = try {{
    block()
}} catch (e: {m}.ZkException) {{
    throw e.toB()
}}
""")
        for oname in self.m.objects:
            o.append(f"internal class {oname}Wrap(val inner: {b}.{oname}) : {m}.{oname} {{")
            for meth, params, ret in self.m.object_methods.get(oname, []):
                call = ", ".join(self.conv(f"`{n}`", t, "B") for n, t in params)
                body = self.conv(f"inner.`{meth}`({call})", ret, "M") if ret != "Unit" else f"inner.`{meth}`({call})"
                o.append(f"    override fun `{meth}`({self.qdecl(params)}){self.ret(ret)} = call {{ {body} }}")
            o.append("    override fun close() = inner.close()\n}\n")
        for rname, (fields, _) in self.m.records.items():
            for frm, to in (("B", "M"), ("M", "B")):
                src = b if frm == "B" else m
                dst = m if to == "M" else b
                vals = ", ".join(self.conv(f"`{f}`", t, to) for f, t in fields)
                o.append(f"internal fun {src}.{rname}.to{to}(): {dst}.{rname} = {dst}.{rname}({vals})")
            o.append("")
        for ename in self.m.enums:
            o.append(f"internal fun {b}.{ename}.toM(): {m}.{ename} = {m}.{ename}.valueOf(name)")
            o.append(f"internal fun {m}.{ename}.toB(): {b}.{ename} = {b}.{ename}.valueOf(name)\n")
        for sname, (variants, _) in self.m.sealed.items():
            self.sealed_conv(o, sname, variants)
        for ename, variants in self.m.errors.items():
            self.sealed_conv(o, ename, variants, error=True)
        for cname, methods in self.m.callbacks.items():
            for frm, to in (("M", "B"), ("B", "M")):
                src = m if frm == "M" else b
                dst = b if to == "B" else m
                guard = "callback" if to == "B" else "call"
                o.append(f"internal fun {src}.{cname}.to{to}(): {dst}.{cname} {{\n    val self = this\n    return object : {dst}.{cname} {{")
                for meth, params, ret in methods:
                    call = ", ".join(self.conv(f"`{n}`", t, frm) for n, t in params)
                    inner = f"self.`{meth}`({call})"
                    body = self.conv(inner, ret, to) if ret != "Unit" else inner
                    o.append(f"        override fun `{meth}`({self.qdecl(params, to)}){self.ret(ret, to)} = {guard} {{ {body} }}")
                o.append("    }\n}\n")
        return "\n".join(o)

    def sealed_conv(self, o, sname, variants, error=False):
        b, m = self.b, MIRROR
        for frm, to in (("B", "M"), ("M", "B")):
            src = b if frm == "B" else m
            dst = m if to == "M" else b
            o.append(f"internal fun {src}.{sname}.to{to}(): {dst}.{sname} = when (this) {{")
            for v, fields in variants:
                if fields is None:
                    o.append(f"    is {src}.{sname}.{v} -> {dst}.{sname}.{v}")
                else:
                    vals = ", ".join(self.conv(f"this.`{f}`", t, to) for f, t in fields)
                    o.append(f"    is {src}.{sname}.{v} -> {dst}.{sname}.{v}({vals})")
            o.append("}\n")


def main():
    common, root = Path(sys.argv[1]), Path(sys.argv[2])
    model = Model(common.read_text(encoding="utf-8"))
    mirror = root / "core/src/commonMain/kotlin/diw/wallet/core/zk/ffi/ZkFfi.kt"
    mirror.parent.mkdir(parents=True, exist_ok=True)
    mirror.write_text(mirror_file(model), encoding="utf-8")
    jvm = root / "core/src/jvmCommonMain/kotlin/diw/wallet/core/zk/native/JvmZkFfi.kt"
    jvm.write_text(Bridge(model, "diw.wallet.core.zk.native.bindings").source(
        "diw.wallet.core.zk.native", "JvmZkFfi", "The facade over UniFFI's JNA bindings (JVM and Android)."), encoding="utf-8")
    ios = root / "zk-native-ios/src/iosMain/kotlin/diw/wallet/zknative/IosZkFfi.kt"
    ios.write_text(Bridge(model, "diw.wallet.zknative.bindings").source(
        "diw.wallet.zknative", "IosZkFfi", "The facade over Gobley's Kotlin/Native bindings (iOS)."), encoding="utf-8")
    print(f"facade records={len(model.records)} enums={len(model.enums)} sealed={len(model.sealed)} "
          f"errors={len(model.errors)} callbacks={len(model.callbacks)} objects={len(model.objects)} functions={len(model.functions)}")


if __name__ == "__main__":
    main()
