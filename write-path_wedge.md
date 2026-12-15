## Case study: the write-path wedge

**Symptom.** Every write op (open/intent/close/bench) hangs and never replies; afterwards all requests die until replug (`BOARD-TESTED`, prior session). Read-only ops never hang. The flight recorder's last executed breadcrumb is the keystore OWC read inside the op, with nothing after it. In the one observed case, the next boot showed epoch 8 `Closed` - the journal tail was unchanged, so nothing committed and the hang is before `append_record` completes, or in the reply path. The witness sat in that window as the leading candidate; it was later ruled out on hardware - the wedge was the reply path's BIO FIFO write (see the finding below).

**Architecture in five bullets.**
- `ordererd` (PID 8) owns the signing keys, RRAM keystore and one-way counter; it writes journal -> superblock -> sync before releasing any signed reply.
- `hostlink` (PID 9) owns USB HID and is denied ordererd's memory, keystore and BIO; it cannot become ordererd.
- A flight recorder (32-entry ring) records entry and exit around every external call; `glassctl --hid diag` reads it back.
- A bulkhead in `hostlink` answers `ping` and `TYPE_DIAG` from its own buffers on a worker thread with a 3 s deadline, so a stuck main loop is still interrogable.
- The display is fully isolated: a lossy mailbox feeds a thread that alone owns the panel and the I2C bus.

**Instrumentation -> finding -> bounded fix -> evidence.** Through two live hangs the bulkhead kept answering; the ring located the stall at the OWC read with no exit, and bounding every external call with a deadline and a typed error removed that class of wedge. The final root cause was found on hardware (2026-12-16): after `open_epoch` returned, the reply thread pushed a decorative status word into the frontpanel BIO FIFO, and that MMIO write never returns while the frontpanel core is not draining it - so the reply was never sent. The fix removes every BIO register access from the request path (the witness exchange stays queued on its own thread). Board-proven: a refused write now returns a real error, `diag` reports `IDLE`, and `ping` still answers afterwards.

```mermaid
graph TD
  HOST[glassctl HID] -->|120 s deadline| HL[hostlink bulkhead]
  HL -->|3 s deadline| ORD[ordererd main loop]
  ORD -->|broker deadline| OWC[keystore OWC read]
  OWC -->|off-path thread| WIT[witness FIFO exchange]
  ORD -->|broker deadline| APP[journal append]
  APP --> SYNC[superblock persist + sync]
  SYNC --> REPLY[reply enqueue]
  REPLY --> HL
  ORD -.->|lossy try_send| MAIL[display mailbox]
  MAIL --> OLED[OLED thread owns I2C]
  HL -.->|15 s stuck| WDT[CPU reboot request]
```

Every edge is bounded now: the keystore/OWC and journal calls run through a polling broker with a deadline, the witness exchange runs on its own thread, and nothing on the request path touches BIO registers.

**Fault-injection matrix** (host-side; not yet run - see `docs/VERIFICATION-STATUS.md` for the honest state):

| Injected fault | Expected |
|---|---|
| witness timeout | typed error within deadline, device responsive, ping OK, next op succeeds |
| quota call stall | typed error within deadline, no partial commit |
| display tx 500 ms | display degraded, ordererd unaffected, ping OK, display recovers later |
| worker sleep 60 s | STUCK at 3 s, ping answered |

**`scripts/demo.sh`** runs read-only steps first, then the write path, each call under `timeout 25`, and reports `DEGRADED` instead of aborting. Sample run, against a host stub that answers reads and hangs writes (no device involved):

```text
== Phase A: read-only (the guaranteed floor) ==
  PASS  ping                   OkPong
  PASS  status                 [ok] epoch=8 state=Closed rollback=false accepted=0 ...
  PASS  diag                   state=IDLE deadline_ms=3000 last=none ring=n=0
  PASS  enroll                 Enrolled device_id: 2f98... fingerprint: [...]
  PASS  export                 [ok] exported epoch 8 (0 intents, 0 receipts)

== Phase B: write path (may wedge) ==
  HANG  epoch open             no reply in 2s
  HANG  submit 1               no reply in 2s
  HANG  submit 2               no reply in 2s
  HANG  submit 3               no reply in 2s
  HANG  epoch close            no reply in 2s
  FAIL  get receipt            no tx id captured from the submit output
  PASS  ping after             OkPong

================================
SUMMARY: 6/12 passed (6 failed)
  Phase A read-only : 5/5
  Phase B write path: 1/7
  STATUS: DEGRADED - read path clean, write path wedges (known, diagnosed)
================================
```

