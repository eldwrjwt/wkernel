#!/usr/bin/env python3
"""dump.py DUMP ROOT [DEPTH]: the exception in a minidump of a guest (x86-64) and the stack of the
thread that raised it, unwound with the tables in the images. ROOT is the directory with its drive C:."""
import bisect, os, struct, sys

NAMES = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi'] + ['r%d' % i for i in range(8, 16)]
THREADS, MODULES, MEMORY, EXCEPTION, MEMORY64 = 3, 4, 5, 6, 9


def unpack(form, data, at):
    return struct.unpack_from('<' + form, data, at)


class Image:
    """An image file: its exports by address and its unwind tables."""

    def __init__(self, path):
        f = self.f = open(path, 'rb').read()
        pe, = unpack('I', f, 60)
        count, size = unpack('H', f, pe + 6)[0], unpack('H', f, pe + 20)[0]
        self.sections = [unpack('IIII', f, pe + 24 + size + 40 * i + 8) for i in range(count)]
        exports, unwind = unpack('I', f, pe + 136)[0], unpack('II', f, pe + 160)
        self.exports, self.functions = [], []
        if exports:
            at = self.offset(exports)
            n, functions, names, numbers = unpack('IIII', f, at + 24)
            for i in range(n):
                name = self.offset(unpack('I', f, self.offset(names) + 4 * i)[0])
                number, = unpack('H', f, self.offset(numbers) + 2 * i)
                rva, = unpack('I', f, self.offset(functions) + 4 * number)
                self.exports.append((rva, f[name:f.index(b'\0', name)].decode()))
            self.exports.sort()
        if unwind[0]:
            at = self.offset(unwind[0])
            self.functions = [unpack('III', f, at + i) for i in range(0, unwind[1] - 11, 12)]

    def offset(self, rva):
        for size, start, stored, at in self.sections:
            if start <= rva < start + max(size, stored):
                return at + rva - start
        raise ValueError('no section has %#x' % rva)

    def function(self, rva):
        i = bisect.bisect_right(self.functions, (rva, 1 << 40)) - 1
        return self.functions[i] if i >= 0 and rva < self.functions[i][1] else None

    def symbol(self, rva):
        i = bisect.bisect_right(self.exports, (rva, '~')) - 1
        return '%s+%#x' % (self.exports[i][1], rva - self.exports[i][0]) if i >= 0 else ''


def find(root, path):
    """The host's name of a guest's file, whose case may differ."""
    at = root
    for part in path.split(':')[-1].split('\\'):
        if part:
            at = os.path.join(at, next((n for n in os.listdir(at) if n.lower() == part.lower()), part))
    return at


class Dump:
    def __init__(self, path, root):
        f = self.f = open(path, 'rb').read()
        count, at = unpack('II', f, 8)
        streams = {kind: where for kind, _, where in (unpack('III', f, at + 12 * i) for i in range(count)) if kind}
        self.modules, self.memory = [], []
        for base, size, name in self.items(streams[MODULES], 108, 'QI8xI'):
            n, = unpack('I', f, name)
            path = f[name + 4:name + 4 + n].decode('utf-16le')
            try:
                image = Image(find(root, path))
            except OSError:
                image = None
            self.modules.append((base, base + size, path.split('\\')[-1], image))
        # The stacks of the threads, unless they are with the rest, and what else is there.
        self.memory += [m for m in self.items(streams[THREADS], 48, '24xQII') if m[2]]
        if MEMORY in streams:
            self.memory += self.items(streams[MEMORY], 16, 'QII')
        if MEMORY64 in streams:
            n, where = unpack('QQ', f, streams[MEMORY64])
            for i in range(n):
                start, size = unpack('QQ', f, streams[MEMORY64] + 16 + 16 * i)
                self.memory.append((start, size, where))
                where += size
        at = streams[EXCEPTION]
        self.thread, = unpack('I', f, at)
        self.code, self.place, n = unpack('I12xQI', f, at + 8)
        self.details = unpack('%dQ' % min(n, 15), f, at + 40)
        context, = unpack('I', f, at + 164)
        self.registers = dict(zip(NAMES + ['rip'], unpack('17Q', f, context + 0x78)))

    def items(self, at, size, form):
        return [unpack(form, self.f, at + 4 + size * i) for i in range(unpack('I', self.f, at)[0])]

    def word(self, a):
        for start, size, where in self.memory:
            if start <= a and a + 8 <= start + size:
                return unpack('Q', self.f, where + a - start)[0]
        raise LookupError('the dump does not have %#x' % a)

    def module(self, a):
        return next((m for m in self.modules if m[0] <= a < m[1]), None)

    def describe(self):
        r, m = self.registers, self.module(self.registers['rip'])
        name = '%#x' % r['rip']
        if m:
            name = '%s+%#x  %s' % (m[2], r['rip'] - m[0], m[3].symbol(r['rip'] - m[0]) if m[3] else '')
        return '%-64s rsp %x rbx %x rsi %x rdi %x' % (name, r['rsp'], r['rbx'], r['rsi'], r['rdi'])

    def unwind(self):
        """Goes back to the caller."""
        r, m = self.registers, self.module(self.registers['rip'])
        if not m or not m[3]:
            raise LookupError('no unwind tables here')
        image, rva = m[3], r['rip'] - m[0]
        function = image.function(rva)
        # How much of the prologue has run.
        done = rva - function[0] if function else 0
        while function:
            f, at = image.f, image.offset(function[2])
            flags, _, count, frame = f[at:at + 4]
            slot = lambda i: unpack('H', f, at + 4 + 2 * i)[0]
            i = 0
            while i < count:
                place, op = f[at + 4 + 2 * i:at + 6 + 2 * i]
                op, info, run = op & 15, op >> 4, place <= done
                more = {1: 2 if info else 1, 4: 1, 5: 2, 6: 1, 7: 2, 8: 1, 9: 2}.get(op, 0)
                far = slot(i + 1) | slot(i + 2) << 16 if more == 2 else slot(i + 1) * 8 if more else 0
                i += 1 + more
                if not run:
                    continue
                if op == 0:
                    r[NAMES[info]] = self.word(r['rsp'])
                    r['rsp'] += 8
                elif op == 1:
                    r['rsp'] += far
                elif op == 2:
                    r['rsp'] += info * 8 + 8
                elif op == 3:
                    r['rsp'] = r[NAMES[frame & 15]] - (frame >> 4) * 16
                elif op in (4, 5):
                    r[NAMES[info]] = self.word(r['rsp'] + far)
                elif op == 10:
                    at = r['rsp'] + 8 * info
                    r['rip'], r['rsp'] = self.word(at), self.word(at + 24)
                    return
            # Another part of the same function may follow, all of whose prologue has run.
            function = unpack('III', f, at + 4 + 2 * (count + 1 & ~1)) if flags >> 3 & 4 else None
            done = 255
        r['rip'] = self.word(r['rsp'])
        r['rsp'] += 8


def main():
    dump = Dump(sys.argv[1], sys.argv[2])
    print('thread %x: %x at %x' % (dump.thread, dump.code, dump.place), *map(hex, dump.details))
    print(*('%s %x' % p for p in dump.registers.items()))
    for _ in range(int(sys.argv[3]) if len(sys.argv) > 3 else 40):
        print(dump.describe())
        try:
            dump.unwind()
        except (LookupError, ValueError) as e:
            print('end:', e)
            break
        if not dump.registers['rip']:
            break


if len(sys.argv) < 3:
    sys.exit(__doc__)
main()
