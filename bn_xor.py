exec(r"""
from binaryninja import *
import re
import string

RE_DATA_XOR_CONST = re.compile(r"\b(data_[0-9a-fA-F]+)\b.*\^\s*(0x[0-9a-fA-F]+|\d+)\b")
RE_DATA_INPLACE   = re.compile(r"\b(data_[0-9a-fA-F]+)\s*\^\=\s*(0x[0-9a-fA-F]+|\d+)\b")

def _get_bv_and_addr():
    bv = current_view if not callable(current_view) else current_view()
    addr = bv.offset if hasattr(bv,"offset") else bv.address
    return bv, int(addr)

def _to_int(x):
    x = x.strip()
    return int(x,16) if x.lower().startswith("0x") else int(x,10)

def _data_name_to_addr(name):
    try: return int(name.split("_",1)[1], 16)
    except: return None

def _functions_referencing(bv, data_addr):
    funcs = set()
    try:
        for r in bv.get_code_refs(data_addr):
            try:
                if r.function: funcs.add(r.function)
            except: pass
    except: pass
    return list(funcs)

def _extract_ops(func):
    ops=[]
    if not func.hlil: return ops
    for block in func.hlil:
        for ins in block:
            s=str(ins)

            m=RE_DATA_INPLACE.search(s)
            if m:
                a=_data_name_to_addr(m.group(1))
                k=_to_int(m.group(2)) & 0xff
                if a is not None: ops.append((a,k,ins.address,s))
                continue

            if "data_" in s and "^" in s:
                m=RE_DATA_XOR_CONST.search(s)
                if m:
                    a=_data_name_to_addr(m.group(1))
                    k=_to_int(m.group(2)) & 0xff
                    if a is not None: ops.append((a,k,ins.address,s))
    return ops

def _split_blocks(addrs, gap=1):
    addrs=sorted(set(addrs))
    if not addrs: return []
    blocks=[]
    s=e=addrs[0]
    for a in addrs[1:]:
        if a-e<=gap:
            e=a
        else:
            blocks.append((s,e))
            s=e=a
    blocks.append((s,e))
    return blocks

def _ascii_score(bs):
    if not bs: return 0.0
    printable=set(bytes(string.printable,"ascii"))
    ok=sum(1 for b in bs if (b in printable or b==0))
    return ok/len(bs)

def decode_from_here_lastwins(patch=True, preview=True, min_len=6, min_score=0.85, max_funcs=60):
    bv, cur = _get_bv_and_addr()

    funcs=_functions_referencing(bv, cur)
    try:
        fs=bv.get_functions_containing(cur)
        if fs: funcs=list(set(funcs+[fs[0]]))
    except: pass

    funcs=funcs[:max_funcs]
    if not funcs:
        print(f"[!] No candidate functions starting from {hex(cur)}")
        return

    last = {}  # addr -> (key, il_addr, line)
    for f in funcs:
        for a,k,il_addr,line in _extract_ops(f):
            last[a]=(k, il_addr, line)

    if not last:
        print("[!] no XORs.")
        return

    patched=[]
    for a,(k,il_addr,line) in last.items():
        b=bv.read(a,1)
        if not b or len(b)!=1: 
            continue
        orig=b[0]
        dec=orig ^ k
        if patch:
            bv.write(a, bytes([dec]))
        patched.append((a,orig,k,dec,il_addr,line))

    if not patched:
        print("[!] no patches.")
        return

    patched.sort(key=lambda x:x[0])
    addrs=[p[0] for p in patched]
    blocks=_split_blocks(addrs, gap=1)

    print(f"Base: {hex(cur)} | function: {len(funcs)} | unique XORs: {len(last)} | Applied: {len(patched)} | Patch={'ON' if patch else 'OFF'}")
    print(f"[+] Blocks: {len(blocks)}")

    if preview:
        print("\\n[+] string-like blocks: ")
        shown=0
        for s,e in blocks:
            ln=e-s+1
            if ln<min_len: 
                continue
            blob=bv.read(s,ln)
            score=_ascii_score(blob)
            if score<min_score:
                continue

            cut = blob.split(bytes([0]), 1)[0]  # <-- no \\x00 literal
            try:
                txt=cut.decode('ascii', errors='replace')
            except:
                txt=repr(cut)

            print(f"  {hex(s)}..{hex(e)} len={ln} score={score:.2f} -> {txt}")
            shown+=1
            if shown>=30:
                print("  ... (limitei a 30)")
                break

    print("\\n[+] patch (20):")
    for a,orig,k,dec,il_addr,line in patched[:20]:
        print(f"  {hex(a)}: {orig:02x} ^ {k:02x} -> {dec:02x} | HLIL@{hex(il_addr)} | {line}")
    if len(patched)>20:
        print(f"  ... ({len(patched)-20} a mais)")

decode_from_here_lastwins(patch=True, preview=True)
""")
