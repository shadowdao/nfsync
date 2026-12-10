#!/usr/bin/env python3
"""Summarise a load-test run (test/load/run.sh) against the pass criteria of
docs/design/builtin-proxy.md section 8.4.

    python3 -I test/load/analyze.py test/load/results/RUN_ID > summary.md
"""
import glob
import json
import os
import re
import statistics
import sys

d = sys.argv[1]


def jl(path):
    try:
        with open(path) as f:
            text = f.read()
    except FileNotFoundError:
        return []
    try:  # one JSON document per line, or a single pretty-printed one
        return [json.loads(l) for l in text.splitlines() if l.strip()]
    except json.JSONDecodeError:
        pass
    try:
        return [json.loads(text)]
    except json.JSONDecodeError:
        return []


def j(path):
    r = jl(path)
    return r[0] if r else None


def stacks():
    return sorted({os.path.basename(p).split("-")[0] for p in glob.glob(f"{d}/*-r1-L1-plain.json")})


def engines(s):
    return sorted({os.path.basename(p).split("-")[1] for p in glob.glob(f"{d}/{s}-*-r1-L1-plain.json")})


def rounds(s, e):
    return sorted({int(re.search(r"-r(\d+)-", p).group(1)) for p in glob.glob(f"{d}/{s}-{e}-r*-L1-plain.json")})


def first_round(s, e):
    for r in rounds(s, e):
        if os.path.exists(f"{d}/{s}-{e}-r{r}-L23.samples.jsonl"):
            return r
    return rounds(s, e)[0]


def passing(step):
    return step["error_pct"] <= 0.1 and step["achieved_rate"] >= 0.95 * step["target_rate"]


def window(samples, t0, t1):
    return [x for x in samples if t0 <= x["t"] <= t1]


def cpu_cores(samples, t0, t1):
    w = window(samples, t0, t1)
    if len(w) < 2:
        return None
    a, b = w[0], w[-1]
    return (b["cpu_ticks"] - a["cpu_ticks"]) / a["hz"] / (b["t"] - a["t"])


def l1(s, e):
    """Best (max) passing rate over the rounds, per variant, and CPU per 1k/s."""
    out = {}
    for v in ("plain", "lists", "pv2", "nlb"):
        best = None
        for r in rounds(s, e):
            steps = jl(f"{d}/{s}-{e}-r{r}-L1-{v}.json")
            samples = jl(f"{d}/{s}-{e}-r{r}-L1.samples.jsonl")
            ok = [x for x in steps if passing(x)]
            if not ok:
                continue
            top = max(ok, key=lambda x: x["target_rate"])
            cores = cpu_cores(samples, top["start"] + 2, top["end"])
            cand = {
                "rate": top["target_rate"],
                "p99_ms": top["conn_latency"].get("p99_us", 0) / 1000,
                "cores": cores,
                "cpu_per_1k": cores / (top["target_rate"] / 1000) if cores is not None else None,
                "round": r,
                "fail_step": next((x for x in steps if not passing(x)), None),
            }
            if best is None or cand["rate"] > best["rate"]:
                best = cand
        out[v] = best
    return out


def gc_pauses(journal):
    """STW pauses (ms) from GODEBUG=gctrace=1 lines."""
    p = []
    try:
        with open(journal) as f:
            for line in f:
                m = re.search(r"gc \d+ @[\d.]+s \d+%: ([\d.]+)\+[\d.]+\+([\d.]+) ms clock", line)
                if m:
                    p += [float(m.group(1)), float(m.group(2))]
    except FileNotFoundError:
        pass
    return p


def pct(v, q):
    if not v:
        return None
    v = sorted(v)
    return v[int(q * (len(v) - 1))]


def mem(samples, base):
    """Peak engine RSS and attributable kernel memory (MiB) over samples,
    relative to the kernel state of the base sample (before the load)."""
    if not samples:
        return None
    peak = max(samples, key=lambda x: x["rss_kb"])
    kern = max(
        (x["Slab_kb"] - base["Slab_kb"]) + 4 * (x["tcp_mem_pages"] - base["tcp_mem_pages"]) for x in samples
    )
    return {
        "rss": peak["rss_kb"] / 1024,
        "kernel": kern / 1024,
        "total": (peak["rss_kb"] + kern) / 1024,
        "fds": max(x["fds"] for x in samples),
        "pipes": max(x["pipes"] for x in samples),
        "threads": max(x["threads"] for x in samples),
        "procs": max(len(x["pids"].split()) for x in samples),
        "tcp_inuse": max(x["tcp_inuse"] for x in samples),
        "mem_available": min(x["MemAvailable_kb"] for x in samples) / 1024,
    }


def drift(samples, key):
    """Change of key from the second quarter to the last quarter, in %."""
    if len(samples) < 8:
        return None
    n = len(samples)
    a = statistics.mean(x[key] for x in samples[n // 4 : n // 2])
    b = statistics.mean(x[key] for x in samples[3 * n // 4 :])
    return 100 * (b - a) / a if a else None


def scenario(s, e):
    r = first_round(s, e)
    t = f"{d}/{s}-{e}-r{r}"
    res = {"L1": l1(s, e)}
    ip = j(f"{t}-L2.json")
    if ip:
        res["L2"] = ip["end"]["sum_received"]["bits_per_second"] / 1e9
        st = ip["start"]["timestamp"]["timesecs"]
        res["L2_cores"] = cpu_cores(jl(f"{t}-L23.samples.jsonl"), st + 2, st + ip["start"]["test_start"]["duration"])
    res["L3"] = {}
    for v in ("plain-1k", "plain-10k", "lists-1k", "lists-10k", "pv2-10k", "nlb-1k", "nlb-10k"):
        x = j(f"{t}-L3-{v}.json")
        if x:
            res["L3"][v] = x
    hold = j(f"{t}-L45-hold.json")
    samples = jl(f"{t}-L45.samples.jsonl")
    l4lat, l5lat = j(f"{t}-L4-lat.json"), j(f"{t}-L5-lat.json")
    lists = jl(f"{t}-L5.lists.jsonl")
    if samples and hold and l4lat:
        base = samples[0]
        l5start = lists[0]["t"] if lists else l4lat["end"] + 300
        l4s = window(samples, hold["start"] + 30, l5start)
        l5s = window(samples, l5start, hold["end"])
        res["L4"] = mem(l4s, base)
        res["L4_cores"] = cpu_cores(l4s, l4s[0]["t"], l4s[-1]["t"]) if len(l4s) > 1 else None
        res["L4_gc_p99"] = pct(gc_pauses(f"{t}-L45.journal"), 0.99)
        res["L4_hold"] = hold
        res["L5"] = {
            "mem": mem(l5s, base),
            "rss_growth": 100 * (l5s[-1]["rss_kb"] - l5s[0]["rss_kb"]) / l5s[0]["rss_kb"] if l5s else None,
            "p99_l4": l4lat["rtt"].get("p99_us"),
            "p99_l5": l5lat["rtt"].get("p99_us") if l5lat else None,
            "updates": len(lists),
            "update_s": statistics.mean(x["took"] for x in lists) if lists else None,
        }
    l6 = j(f"{t}-L6.json")
    if l6:
        res["L6"] = l6
    l7 = jl(f"{t}-L7.samples.jsonl")
    if l7:
        res["L7"] = {k: drift(l7, k) for k in ("rss_kb", "fds", "threads")}
        res["L7_hold"] = j(f"{t}-L7-hold.json")
        res["L7_rate"] = j(f"{t}-L7-rate.json")
    return res


def f(v, fmt="{:.1f}"):
    return "n/a" if v is None else fmt.format(v)


def main():
    commit = open(f"{d}/commit").read().strip() if os.path.exists(f"{d}/commit") else "?"
    print(f"# Load test {os.path.basename(d)}\n\nnfsync commit `{commit[:12]}`.\n")
    allpass = True
    for s in stacks():
        es = engines(s)
        r = {e: scenario(s, e) for e in es}
        base = {v: j(f"{d}/{s}-base-L3-{v}.json") for v in ("1k", "10k")}
        bl2 = j(f"{d}/{s}-base-L2.json")
        ver = open(f"{d}/{s}-proxy-version").read().strip().replace("\n", ", ") if os.path.exists(f"{d}/{s}-proxy-version") else ""
        hosts = json.load(open(f"{d}/hosts.json")) if os.path.exists(f"{d}/hosts.json") else {}
        ptype = hosts.get(f"{s}-proxy", {}).get("type", s)
        print(f"## {ptype}\n\n{ver}\n")
        print("| Scenario | HAProxy | nfsync | Criterion | Result |\n|---|---|---|---|---|")
        h, n = r.get("haproxy", {}), r.get("nfsync", {})
        rows = []

        def row(name, hv, nv, crit, ok):
            nonlocal allpass
            if ok is False:
                allpass = False
            rows.append(f"| {name} | {hv} | {nv} | {crit} | {'pass' if ok else ('FAIL' if ok is False else 'n/a')} |")

        for v in ("plain", "lists", "pv2", "nlb"):
            hh, nn = h.get("L1", {}).get(v), n.get("L1", {}).get(v)
            if not hh or not nn:
                continue
            ok = nn["rate"] >= 0.8 * hh["rate"]
            # A rate that only stops at the top step is the generator's limit.
            row(f"L1 conn/s, {v}", f"{hh['rate']:,} ({f(hh['cpu_per_1k'], '{:.2f}')} cores/1k)",
                f"{nn['rate']:,} ({f(nn['cpu_per_1k'], '{:.2f}')} cores/1k)", "≥ 80 %", ok)
        if "L2" in h and "L2" in n:
            b = bl2["end"]["sum_received"]["bits_per_second"] / 1e9 if bl2 else None
            ok = n["L2"] >= 0.95 * h["L2"] or (b is not None and n["L2"] >= 0.95 * b)
            row("L2 Gbit/s (iperf3 -P 16)", f"{h['L2']:.2f} ({f(h.get('L2_cores'), '{:.2f}')} cores)",
                f"{n['L2']:.2f} ({f(n.get('L2_cores'), '{:.2f}')} cores)", f"≥ 95 % (direct: {f(b, '{:.2f}')})", ok)
        for v in ("plain-1k", "plain-10k", "lists-1k", "lists-10k", "pv2-10k", "nlb-1k", "nlb-10k"):
            hh, nn = h.get("L3", {}).get(v), n.get("L3", {}).get(v)
            bb = base.get(v.split("-")[1])
            if not hh or not nn or not bb:
                continue
            add = lambda x, q: (x["rtt"][q] - bb["rtt"][q])
            h99, n99 = add(hh, "p99_us"), add(nn, "p99_us")
            h999, n999 = add(hh, "p999_us"), add(nn, "p999_us")
            nlb = v.startswith("nlb")
            ok99 = n99 <= h99 + 100 and (v.endswith("1k") or nlb or n99 <= 1000)
            ok999 = n999 <= h999 + 1000
            row(f"L3 added p99 µs, {v}", f"{h99:.0f}", f"{n99:.0f}", "≤ HAProxy + 100 µs; ≤ 1 ms at 10k", ok99)
            row(f"L3 added p99.9 µs, {v}", f"{h999:.0f}", f"{n999:.0f}", "≤ HAProxy + 1 ms", ok999)
        hm, nm = h.get("L4"), n.get("L4")
        if hm and nm:
            ram = {"c7g": 4096, "t4g": 2048}.get(s, 4096)
            ok = nm["total"] <= 2.5 * hm["total"] and (nm["total"] <= ram / 2 or s != "c7g")
            row("L4 memory MiB, RSS + kernel (50k conns)", f"{hm['rss']:.0f} + {hm['kernel']:.0f}",
                f"{nm['rss']:.0f} + {nm['kernel']:.0f}", f"≤ 2.5 × HAProxy; ≤ {ram // 2} MiB on c7g", ok)
            row("L4 fds / pipes / threads", f"{hm['fds']} / {hm['pipes']} / {hm['threads']}",
                f"{nm['fds']} / {nm['pipes']} / {nm['threads']}", "fds × 2 < 1048576", nm["fds"] * 2 < 1048576)
            row("L4 CPU at rest (cores)", f(h.get("L4_cores"), "{:.2f}"), f(n.get("L4_cores"), "{:.2f}"), "record", None)
            row("L4 GC pause p99 ms", "-", f(n.get("L4_gc_p99"), "{:.2f}"), "record", None)
            hh, nh = h["L4_hold"], n["L4_hold"]
            row("L4/L5 connections lost", f"{hh['lost']} (peak {hh['peak_open']})", f"{nh['lost']} (peak {nh['peak_open']})",
                "0 (not in 8.4; recorded)", None)
        h5, n5 = h.get("L5"), n.get("L5")
        if h5 and n5:
            reg = lambda x: 100 * (x["p99_l5"] - x["p99_l4"]) / x["p99_l4"] if x["p99_l5"] and x["p99_l4"] else None
            nr = reg(n5)
            row("L5 p99 change during swaps", f(reg(h5), "{:+.0f} %"), f(nr, "{:+.0f} %"), "≤ +20 %", nr is not None and nr <= 20)
            row("L5 RSS growth over the update phase", f(h5["rss_growth"], "{:+.1f} %"), f(n5["rss_growth"], "{:+.1f} %"),
                "< 5 %", n5["rss_growth"] is not None and n5["rss_growth"] < 5)
            row("L5 peak memory MiB / processes", f"{h5['mem']['total']:.0f} / {h5['mem']['procs']}",
                f"{n5['mem']['total']:.0f} / {n5['mem']['procs']}", "record", None)
        if "L6" in h and "L6" in n:
            row("L6 failed connections during 2 upgrades", f"{h['L6']['failed']} of {h['L6']['attempted']}",
                f"{n['L6']['failed']} of {n['L6']['attempted']}", "0", n["L6"]["failed"] == 0)
        if "L7" in h and "L7" in n:
            dd = n["L7"]
            ok = all(v is not None and v < 5 for v in dd.values())
            row("L7 drift (RSS / fds / threads)", " / ".join(f(v, "{:+.1f} %") for v in h["L7"].values()),
                " / ".join(f(v, "{:+.1f} %") for v in dd.values()), "no upward trend (< 5 %)", ok)
            row("L7 failures (rate / hold)", f"{h['L7_rate']['failed']} / {h['L7_hold']['lost']}",
                f"{n['L7_rate']['failed']} / {n['L7_hold']['lost']}", "record", None)
        print("\n".join(rows))
        print()
        for e in es:
            for v, x in r[e].get("L1", {}).items():
                if x and x["fail_step"]:
                    fs = x["fail_step"]
                    print(f"- {e} L1 {v}: stopped at {fs['target_rate']:,}/s: achieved {fs['achieved_rate']:,.0f}/s, "
                          f"errors {fs['error_pct']:.2f} % {json.dumps(fs['errors'])}")
                elif x:
                    print(f"- {e} L1 {v}: passed every step up to {x['rate']:,}/s (the generator's top step)")
        print()
    print(f"**Overall: {'all criteria pass' if allpass else 'at least one criterion fails'}.**")


main()
