"""uib.py: change named values in the shell's compiled layouts (.uix, "UIB"), the RCDATA resources of ShellChrome.dll
and its like. A value is found by its name, not by an offset, so the same request works on another build of the file;
anything that does not look as expected stops with a UibError and nothing is changed.

    set_values(pe, 'SYSTEMTRAYDYNAMIC.UIX', {'SystemTray_PortraitPadding': {'left': 30}}) -> new bytes, what changed

Margins take left, top, right, bottom; sizes that the layout makes from a number and something else take width.

Layouts of one file share a table, _DATATABLE.UIB. Two parts of it matter here, each an array of n 32-bit offsets
counted from the array's own start, then the items:
  constants  u16 type, u8 flag, data (an inset is type 0x0b: four floats, left top right bottom, in layout units)
  strings    u16 length (top bit: one byte a character, else two), text; one more offset marks the end
A layout names a field as {u32 string, u8 1, u16 type, u16 field}. Its code starts at the offset at byte 9; the part
that sets a field is 2e <u16 field> <u32 end, from the code's start> ... 0b <u16 field>, where 25 <u16> loads a constant.
"""
import re
import struct

SIDES = ('left', 'top', 'right', 'bottom')
SIZE, INSET, FLOAT = 0x09, 0x0b, 0x0c


class UibError(Exception):
    pass


def _resources(b):
    """{name: (file offset, size)} of the PE's named RCDATA resources"""
    pe = struct.unpack_from('<I', b, 0x3c)[0]
    if b[:2] != b'MZ' or b[pe:pe + 4] != b'PE\0\0':
        raise UibError('not a PE file')
    count, opt_size = struct.unpack_from('<H', b, pe + 6)[0], struct.unpack_from('<H', b, pe + 20)[0]
    opt = pe + 24
    dirs = opt + (112 if struct.unpack_from('<H', b, opt)[0] == 0x20b else 96)
    secs = [struct.unpack_from('<4I', b, opt + opt_size + 40 * i + 8) for i in range(count)]

    def off(rva):
        for vsize, va, rsize, raw in secs:
            if va <= rva < va + max(vsize, rsize):
                return rva - va + raw
        raise UibError('address 0x%x is in no section' % rva)
    root = off(struct.unpack_from('<I', b, dirs + 16)[0])

    def entries(at):
        named, ids = struct.unpack_from('<HH', b, at + 12)
        for i in range(named + ids):
            yield struct.unpack_from('<II', b, at + 16 + 8 * i)

    def sub(v):
        return root + (v & 0x7fffffff)
    out = {}
    for kind, v in entries(root):
        if kind != 10:                                   # RT_RCDATA
            continue
        for name, w in entries(sub(v)):
            if not name & 0x80000000:
                continue
            n = struct.unpack_from('<H', b, sub(name))[0]
            key = b[sub(name) + 2:sub(name) + 2 + 2 * n].decode('utf-16le')
            for _, leaf in entries(sub(w)):              # one language
                rva, size = struct.unpack_from('<II', b, root + leaf)
                out[key] = (off(rva), size)
    return out


def _tables(t):
    """(constants, strings) of _DATATABLE.UIB: absolute offsets of the items, the strings decoded"""
    end = struct.unpack_from('<I', t, 9)[0]
    u = lambda at: struct.unpack_from('<I', t, at)[0]

    def array(at, limit):
        """the offsets of an array starting at AT, or None: the first one is the array's own size"""
        n = u(at) // 4
        if u(at) % 4 or not 64 <= n <= 100000 or at + 4 * n > limit:
            return None
        v = struct.unpack_from('<%dI' % n, t, at)
        return [at + x for x in v] if all(a < b for a, b in zip(v, v[1:])) and at + v[-1] <= limit else None
    strings = consts = None
    for at in range(0, end - 4):
        a = array(at, end)
        if not a:
            continue
        if a[-1] == end:                                 # the strings: the last offset is the end
            if strings:
                raise UibError('two string tables')
            strings = a
        elif struct.unpack_from('<H', t, a[0])[0] < 0x1000 and not strings:
            consts = a                                   # the constants: the last array before the strings
    if not strings or not consts or consts[-1] >= strings[0]:
        raise UibError('no constant and string tables found')
    text = []
    for at, nxt in zip(strings, strings[1:]):
        n = struct.unpack_from('<H', t, at)[0]
        raw = t[at + 2:nxt]
        if len(raw) != (n & 0x7fff) * (1 if n & 0x8000 else 2):
            raise UibError('string at 0x%x has the wrong length' % at)
        text.append(raw.decode('latin-1' if n & 0x8000 else 'utf-16le', 'replace'))
    return consts, text


def _setter(d, code, field):
    """the code that sets FIELD, without its last instruction (the store)"""
    f, found = struct.pack('<H', field), []
    for m in re.finditer(b'\x2e' + re.escape(f) + b'(....)', d[code:], re.S):
        a, e = code + m.end(), code + struct.unpack('<I', m.group(1))[0]
        if a < e <= len(d) and d[e - 3:e] == b'\x0b' + f:
            found.append(d[a:e - 3])
    if len(found) != 1:
        raise UibError('field %d is set %d times' % (field, len(found)))
    return found[0]


def set_values(pe, layout, values):
    """change VALUES ({name: {side or 'width': number}}) of LAYOUT in the PE file's bytes"""
    b = bytearray(pe)
    res = _resources(pe)
    if layout not in res or '_DATATABLE.UIB' not in res:
        raise UibError('no %s or no data table' % layout)
    base, size = res['_DATATABLE.UIB']
    t = pe[base:base + size]
    if t[:4] != b'UIB\x1a':
        raise UibError('the data table is no UIB')
    consts, text = _tables(t)
    codes = {}
    for k, (o, n) in res.items():
        if k.endswith('.UIX') and pe[o:o + 4] == b'UIB\x1a':
            codes[k] = (pe[o:o + n], struct.unpack_from('<I', pe, o + 9)[0])
    d, code = codes[layout]
    done = []
    for name, parts in values.items():
        wide = set(parts) == {'width'}
        if not wide and not set(parts) <= set(SIDES):
            raise UibError('%s: give width, or sides (%s)' % (name, ', '.join(SIDES)))
        if text.count(name) != 1:
            raise UibError('%s occurs %d times' % (name, text.count(name)))
        sym = struct.pack('<IBH', text.index(name), 1, SIZE if wide else INSET)
        fields = {struct.unpack_from('<H', d, m.end())[0] for m in re.finditer(re.escape(sym), d[:code])}
        if len(fields) != 1:
            raise UibError('%s: %s names it %d times as %s' % (name, layout, len(fields),
                                                               'a size' if wide else 'an inset'))
        how = _setter(d, code, fields.pop())
        # an inset is one constant; a width the first of the two numbers a size is made of (03 <type> <which> 02)
        if how[:1] != b'\x25' or (how[-6:] != b'\x03\x09\0\x01\0\x02' if wide else len(how) != 3):
            raise UibError('%s is set in another way than expected' % name)
        c = struct.unpack_from('<H', how, 1)[0]
        # a constant can serve several values: changing it must change this one only
        uses = [k for k, (x, start) in codes.items() for _ in re.finditer(re.escape(how[:3]), x[start:])]
        if uses != [layout]:
            raise UibError('%s: its constant is also used in %s' % (name, ', '.join(uses)))
        if c >= len(consts) or struct.unpack_from('<HB', t, consts[c]) != (FLOAT if wide else INSET, 0):
            raise UibError('%s: constant %d has another type than expected' % (name, c))
        at, form = base + consts[c] + 3, '<f' if wide else '<4f'
        old = struct.unpack_from(form, b, at)
        if not all(-500 < x < 500 for x in old):
            raise UibError('%s: not plausible: %s' % (name, old))
        new = list(old)
        for part, v in parts.items():
            new[0 if wide else SIDES.index(part)] = float(v)
        struct.pack_into(form, b, at, *new)
        done.append('%s %s -> %s at 0x%x' % (name, old, tuple(new), at))
    return bytes(b), done
