package com.nba2k20.embed;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class ElfEmbedder {
    public interface Log { void log(String s); }

    private static final int PT_LOAD = 1, PT_DYNAMIC = 2, PT_PHDR = 6;
    private static final int DT_NULL = 0, DT_NEEDED = 1, DT_HASH = 4, DT_STRTAB = 5, DT_SYMTAB = 6,
            DT_RELA = 7, DT_RELASZ = 8, DT_INIT = 12, DT_SONAME = 14, DT_STRSZ = 10,
            DT_JMPREL = 23, DT_PLTRELSZ = 2, DT_INIT_ARRAY = 25, DT_INIT_ARRAYSZ = 27;
    private static final long DT_VERSYM = 0x6ffffff0L;
    private static final int R_RELATIVE = 0x403, R_GLOB_DAT = 0x401, R_JUMP_SLOT = 0x402, R_ABS64 = 0x101;

    private static final class Ph {
        int type, flags; long off, vaddr, paddr, filesz, memsz, align;
    }

    private static final class Elf {
        final byte[] b; final ByteBuffer bb; final List<Ph> ph = new ArrayList<>();
        final Map<Long, Long> dyn = new HashMap<>(); int dynOff = -1, dynCount;
        Elf(byte[] b) {
            this.b = b; bb = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN);
            if (b.length < 64 || b[0] != 0x7f || b[1] != 'E' || b[2] != 'L' || b[3] != 'F')
                throw new IllegalArgumentException("not an ELF file");
            if (b[4] != 2 || bb.getShort(0x12) != 183)
                throw new IllegalArgumentException("not a 64-bit ARM (aarch64) ELF");
            int phoff = (int) bb.getLong(0x20), n = bb.getShort(0x38) & 0xffff;
            for (int i = 0; i < n; i++) {
                int o = phoff + i * 56; Ph p = new Ph();
                p.type = bb.getInt(o); p.flags = bb.getInt(o + 4); p.off = bb.getLong(o + 8);
                p.vaddr = bb.getLong(o + 16); p.paddr = bb.getLong(o + 24);
                p.filesz = bb.getLong(o + 32); p.memsz = bb.getLong(o + 40); p.align = bb.getLong(o + 48);
                ph.add(p);
                if (p.type == PT_DYNAMIC) { dynOff = (int) p.off; dynCount = (int) (p.filesz / 16); }
            }
            if (dynOff < 0) throw new IllegalArgumentException("no PT_DYNAMIC");
            for (int i = 0; i < dynCount; i++) {
                long t = bb.getLong(dynOff + i * 16);
                if (t == DT_NULL) break;
                dyn.putIfAbsent(t, bb.getLong(dynOff + i * 16 + 8));
            }
        }
        int off(long va) {
            for (Ph p : ph) if (p.type == PT_LOAD && va >= p.vaddr && va < p.vaddr + p.filesz)
                return (int) (p.off + (va - p.vaddr));
            throw new IllegalArgumentException("vaddr not file-backed: 0x" + Long.toHexString(va));
        }
        long d(long tag) { Long v = dyn.get(tag); return v == null ? 0 : v; }
        String str(long strtabOff, long idx) {
            int s = (int) (strtabOff + idx), e = s; while (b[e] != 0) e++;
            return new String(b, s, e - s, java.nio.charset.StandardCharsets.ISO_8859_1);
        }
    }

    private static long al(long x, long a) { return (x + a - 1) / a * a; }

    public static byte[] embed(byte[] cleanBytes, byte[] hookBytes, Log log) {
        Elf c = new Elf(cleanBytes), h = new Elf(hookBytes);
        ByteBuffer cb = c.bb;

        long HASH = c.d(DT_HASH), STR = c.d(DT_STRTAB), SYM = c.d(DT_SYMTAB), STRSZ = c.d(DT_STRSZ),
                RELA = c.d(DT_RELA), RELASZ = c.d(DT_RELASZ), VERSYM = c.d(DT_VERSYM);
        if (HASH == 0 || STR == 0 || SYM == 0 || RELA == 0) throw new IllegalArgumentException("game lib: missing SysV DT_HASH / tables");
        long oldInit = c.d(DT_INIT);
        int hashOff = c.off(HASH), strOff = c.off(STR), symOff = c.off(SYM), relaOff = c.off(RELA);
        int verOff = VERSYM == 0 ? -1 : c.off(VERSYM);
        int nbucket = cb.getInt(hashOff), nchain = cb.getInt(hashOff + 4), nsym = nchain;
        log.log("game lib: " + nsym + " dynamic symbols");

        Map<String, Integer> und = new HashMap<>();
        for (int i = 0; i < nsym; i++) {
            int o = symOff + i * 24; int nm = cb.getInt(o); int shn = cb.getShort(o + 6) & 0xffff;
            if (shn == 0 && nm != 0) und.putIfAbsent(c.str(strOff, nm), i);
        }

        long hHASH = h.d(DT_HASH);
        if (hHASH == 0) throw new IllegalArgumentException("hook: no DT_HASH");
        int hSymOff = h.off(h.d(DT_SYMTAB)), hStrOff = h.off(h.d(DT_STRTAB));
        int hNsym = h.bb.getInt(h.off(hHASH) + 4);
        String hookSoname = h.d(DT_SONAME) != 0 ? h.str(hStrOff, h.d(DT_SONAME)) : "libgfxhook.so";
        List<long[]> hrel = new ArrayList<>(); // {offset, info, addend}
        long[][] tabs = {{h.d(DT_RELA), h.d(DT_RELASZ)}, {h.d(DT_JMPREL), h.d(DT_PLTRELSZ)}};
        for (long[] t : tabs) {
            if (t[0] == 0 || t[1] == 0) continue;
            int o = h.off(t[0]);
            for (int i = 0; i < t[1] / 24; i++)
                hrel.add(new long[]{h.bb.getLong(o + i * 24), h.bb.getLong(o + i * 24 + 8), h.bb.getLong(o + i * 24 + 16)});
        }
        long initFn;
        long ia = h.d(DT_INIT_ARRAY), ias = h.d(DT_INIT_ARRAYSZ);
        if (h.d(DT_INIT) != 0 && ias == 0) initFn = h.d(DT_INIT);
        else if (h.d(DT_INIT) == 0 && ias == 8) {
            long v = h.bb.getLong(h.off(ia)); initFn = v;
            for (long[] r : hrel) if (r[0] == ia && (r[1] & 0xffffffffL) == R_RELATIVE) initFn = r[2];
        } else throw new IllegalArgumentException("hook must have exactly ONE constructor (init_array with 1 entry, or DT_INIT)");
        log.log("hook constructor at 0x" + Long.toHexString(initFn));

        List<String> need = new ArrayList<>(); Map<String, Integer> newIdx = new HashMap<>();
        String[] hname = new String[hNsym]; int[] hinfo = new int[hNsym], hoth = new int[hNsym];
        for (int i = 1; i < hNsym; i++) {
            int o = hSymOff + i * 24; int nm = h.bb.getInt(o);
            hname[i] = h.str(hStrOff, nm); hinfo[i] = h.b[o + 4] & 0xff; hoth[i] = h.b[o + 5] & 0xff;
        }
        for (long[] r : hrel) {
            int si = (int) (r[1] >>> 32);
            if (si != 0 && !und.containsKey(hname[si]) && !need.contains(hname[si])) need.add(hname[si]);
        }
        for (int i = 0; i < need.size(); i++) newIdx.put(need.get(i), nsym + i);
        log.log("hook imports " + (new java.util.HashSet<>(java.util.Arrays.asList(hname)).size() - 1)
                + " symbols, adding " + need.size() + " new: " + need);

        long maxv = 0; for (Ph p : c.ph) if (p.type == PT_LOAD) maxv = Math.max(maxv, p.vaddr + p.memsz);
        long imgSize = 0; List<Ph> hl = new ArrayList<>();
        for (Ph p : h.ph) if (p.type == PT_LOAD) { hl.add(p); imgSize = Math.max(imgSize, p.vaddr + p.memsz); }
        long FO = al(cleanBytes.length, 0x10000), B = al(maxv, 0x10000);
        long O3 = FO + al(imgSize, 0x10000), V3 = B + al(imgSize, 0x10000);

        byte[] newRel = new byte[hrel.size() * 24]; ByteBuffer nr = ByteBuffer.wrap(newRel).order(ByteOrder.LITTLE_ENDIAN);
        for (long[] r : hrel) {
            int t = (int) (r[1] & 0xffffffffL), si = (int) (r[1] >>> 32);
            if (t == R_RELATIVE) { nr.putLong(B + r[0]); nr.putLong(R_RELATIVE); nr.putLong(B + r[2]); }
            else if (t == R_GLOB_DAT || t == R_JUMP_SLOT) {
                int ni = und.containsKey(hname[si]) ? und.get(hname[si]) : newIdx.get(hname[si]);
                nr.putLong(B + r[0]); nr.putLong(((long) ni << 32) | R_GLOB_DAT); nr.putLong(0);
            } else if (t == R_ABS64) {
                int ni = und.containsKey(hname[si]) ? und.get(hname[si]) : newIdx.get(hname[si]);
                nr.putLong(B + r[0]); nr.putLong(((long) ni << 32) | R_ABS64); nr.putLong(r[2]);
            } else throw new IllegalArgumentException("hook: unsupported relocation type 0x" + Integer.toHexString(t));
        }
        int dstrLen = (int) STRSZ; int[] stroffs = new int[need.size()];
        for (int i = 0; i < need.size(); i++) { stroffs[i] = dstrLen; dstrLen += need.get(i).length() + 1; }

        long nph = c.ph.size() + 1 + 4; // PT_PHDR + old + (RX, RW..., seg3) -- computed below
        List<Ph> hrw = new ArrayList<>(); long lo = Long.MAX_VALUE, hi = 0; int rxFlags = 4;
        for (Ph p : hl) {
            if ((p.flags & 2) != 0) hrw.add(p);
            else { lo = Math.min(lo, p.vaddr); hi = Math.max(hi, p.vaddr + p.filesz); rxFlags |= p.flags & 1; }
        }
        boolean hasRx = lo != Long.MAX_VALUE;
        long stubRel = -1;
        if (oldInit != 0) {
            if (!hasRx) throw new IllegalArgumentException("hook has no code segment");
            stubRel = al(hi, 4); hi = stubRel + 24;
            for (Ph p : hrw) if (hi > (p.vaddr & ~0xfffL)) throw new IllegalArgumentException("no room for init chain stub");
            if (Math.abs(oldInit - (B + stubRel + 8)) > (1L << 26) || Math.abs(initFn - (stubRel + 12)) > (1L << 26))
                throw new IllegalArgumentException("init chain stub out of branch range");
            log.log("game lib already has a constructor (DT_INIT 0x" + Long.toHexString(oldInit) + ") - chaining");
        }
        int oldCount = 0; for (Ph p : c.ph) if (p.type != PT_PHDR) oldCount++;
        nph = 1 + oldCount + (hasRx ? 1 : 0) + hrw.size() + 1;

        long[] sz = {nph * 56, 4L * (2 + nbucket + nchain + need.size()), (long) (nsym + need.size()) * 24,
                dstrLen, verOff < 0 ? 0 : (long) (nsym + need.size()) * 2, RELASZ + newRel.length};
        long[] al = {8, 16, 8, 1, 2, 8}; long[] pos = new long[6]; long p0 = 0;
        for (int i = 0; i < 6; i++) { if (sz[i] == 0) continue; p0 = al(p0, al[i]); pos[i] = p0; p0 += sz[i]; }
        long seg3size = al(p0, 16);
        byte[] out = new byte[(int) (O3 + seg3size)];
        System.arraycopy(cleanBytes, 0, out, 0, cleanBytes.length);
        ByteBuffer ob = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN);
        int s3 = (int) O3;

        for (Ph p : hl) System.arraycopy(hookBytes, (int) p.off, out, (int) (FO + p.vaddr), (int) p.filesz);

        if (stubRel >= 0) {
            int sp = (int) (FO + stubRel);
            ob.putInt(sp, 0xA9BF7BFD); ob.putInt(sp + 4, 0x910003FD);
            ob.putInt(sp + 8, 0x94000000 | (int) (((oldInit - (B + stubRel + 8)) >> 2) & 0x3ffffff));
            ob.putInt(sp + 12, 0x94000000 | (int) (((initFn - (stubRel + 12)) >> 2) & 0x3ffffff));
            ob.putInt(sp + 16, 0xA8C17BFD); ob.putInt(sp + 20, 0xD65F03C0);
        }
        int ho = s3 + (int) pos[1];
        ob.putInt(ho, nbucket); ob.putInt(ho + 4, nchain + need.size());
        System.arraycopy(cleanBytes, hashOff + 8, out, ho + 8, 4 * (nbucket + nchain));
        int so = s3 + (int) pos[2];
        System.arraycopy(cleanBytes, symOff, out, so, nsym * 24);
        for (int i = 0; i < need.size(); i++) {
            int hi2 = 0; for (int k = 1; k < hNsym; k++) if (need.get(i).equals(hname[k])) { hi2 = k; break; }
            int o = so + (nsym + i) * 24;
            ob.putInt(o, stroffs[i]); out[o + 4] = (byte) hinfo[hi2]; out[o + 5] = (byte) hoth[hi2];
        }
        int to = s3 + (int) pos[3];
        System.arraycopy(cleanBytes, strOff, out, to, (int) STRSZ);
        for (int i = 0; i < need.size(); i++) {
            byte[] nb = need.get(i).getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
            System.arraycopy(nb, 0, out, to + stroffs[i], nb.length);
        }
        if (verOff >= 0) {
            int vo = s3 + (int) pos[4];
            System.arraycopy(cleanBytes, verOff, out, vo, nsym * 2);
            for (int i = 0; i < need.size(); i++) ob.putShort(vo + (nsym + i) * 2, (short) 1);
        }
        int ro = s3 + (int) pos[5];
        System.arraycopy(cleanBytes, relaOff, out, ro, (int) RELASZ);
        System.arraycopy(newRel, 0, out, ro + (int) RELASZ, newRel.length);

        List<long[]> np = new ArrayList<>(); // type,flags,off,vaddr,paddr,filesz,memsz,align
        np.add(new long[]{PT_PHDR, 4, O3 + pos[0], V3 + pos[0], V3 + pos[0], nph * 56, nph * 56, 8});
        for (Ph p : c.ph) if (p.type != PT_PHDR)
            np.add(new long[]{p.type, p.flags, p.off, p.vaddr, p.paddr, p.filesz, p.memsz, p.align});
        if (hasRx) np.add(new long[]{PT_LOAD, rxFlags, FO + lo, B + lo, B + lo, hi - lo, hi - lo, 0x10000});
        for (Ph p : hrw) np.add(new long[]{PT_LOAD, p.flags, FO + p.vaddr, B + p.vaddr, B + p.vaddr, p.filesz, p.memsz, 0x10000});
        np.add(new long[]{PT_LOAD, 4, O3, V3, V3, seg3size, seg3size, 0x10000});
        int po = s3 + (int) pos[0];
        for (int i = 0; i < np.size(); i++) {
            long[] p = np.get(i); int o = po + i * 56;
            ob.putInt(o, (int) p[0]); ob.putInt(o + 4, (int) p[1]);
            for (int k = 2; k < 8; k++) ob.putLong(o + 8 + (k - 2) * 8, p[k]);
        }

        List<long[]> de = new ArrayList<>();
        for (int i = 0; i < c.dynCount; i++) {
            long t = cb.getLong(c.dynOff + i * 16), v = cb.getLong(c.dynOff + i * 16 + 8);
            if (t == DT_NULL) break;
            if (t == DT_NEEDED && c.str(strOff, v).equals(hookSoname)) { log.log("dropping DT_NEEDED " + hookSoname); continue; }
            if (t == DT_HASH) v = V3 + pos[1]; else if (t == DT_SYMTAB) v = V3 + pos[2];
            else if (t == DT_STRTAB) v = V3 + pos[3]; else if (t == DT_STRSZ) v = dstrLen;
            else if (t == DT_VERSYM) v = V3 + pos[4]; else if (t == DT_RELA) v = V3 + pos[5];
            else if (t == DT_RELASZ) v = RELASZ + newRel.length;
            else if (t == DT_INIT && stubRel >= 0) v = B + stubRel;
            de.add(new long[]{t, v});
        }
        if (stubRel < 0) de.add(new long[]{DT_INIT, B + initFn});
        if (de.size() + 1 > c.dynCount) throw new IllegalArgumentException("no spare .dynamic slot");
        for (int i = 0; i < c.dynCount; i++) {
            long t = i < de.size() ? de.get(i)[0] : 0, v = i < de.size() ? de.get(i)[1] : 0;
            ob.putLong(c.dynOff + i * 16, t); ob.putLong(c.dynOff + i * 16 + 8, v);
        }

        long shoff = cb.getLong(0x28); int shn = cb.getShort(0x3c) & 0xffff, shes = cb.getShort(0x3a) & 0xffff;
        if (shoff != 0) for (int i = 0; i < shn; i++) {
            int o = (int) shoff + i * shes; long addr = cb.getLong(o + 16);
            long na = -1, noff = 0, nsz = 0;
            if (addr == HASH) { na = V3 + pos[1]; noff = O3 + pos[1]; nsz = sz[1]; }
            else if (addr == SYM) { na = V3 + pos[2]; noff = O3 + pos[2]; nsz = sz[2]; }
            else if (addr == STR) { na = V3 + pos[3]; noff = O3 + pos[3]; nsz = sz[3]; }
            else if (VERSYM != 0 && addr == VERSYM) { na = V3 + pos[4]; noff = O3 + pos[4]; nsz = sz[4]; }
            else if (addr == RELA) { na = V3 + pos[5]; noff = O3 + pos[5]; nsz = sz[5]; }
            if (na >= 0) { ob.putLong(o + 16, na); ob.putLong(o + 24, noff); ob.putLong(o + 32, nsz); }
        }
        ob.putLong(0x20, O3 + pos[0]); ob.putShort(0x38, (short) nph);
        log.log("done: " + cleanBytes.length + " -> " + out.length + " bytes");
        return out;
    }
}
