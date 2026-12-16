# stasis-inject

Process state-change freeze + shared-section shellcode injection with thread
context hijack.  Exploits the kernel-level divergence between the freeze path
(`PsFreezeProcess`) and the suspend path (`PsSuspendProcess`) to eliminate
per-thread ETW-TI events entirely.

Windows 11+ only (NtCreateProcessStateChange / NtChangeProcessState are absent
on Windows 10).

## Mechanism

1. **NtCreateProcessStateChange** creates an undocumented state-change object
   (`PspProcessStateChangeType`, 0x18 bytes) that binds to the target process.

2. **NtChangeProcessState(action=0)** atomically freezes all threads via
   `PsFreezeProcess -> KeFreezeProcess -> KiFreezeSingleThread -> KiSuspendThread`.
   This path uses the raw scheduler primitive, not `PspSuspendThread`, so
   **zero `EtwTiLogSuspendResumeThread` events** are generated.

3. A **pagefile-backed shared section** (`SEC_COMMIT`, max `PAGE_EXECUTE_READWRITE`)
   is created and mapped:
   - Local: `PAGE_READWRITE` -- write shellcode (pure memory op, zero IRPs)
   - Remote: `PAGE_EXECUTE_READ` -- execution target (strict W^X)
   The local view is unmapped before the remote view is created.

4. **Thread context hijack** -- `NtGetNextThread` obtains the first frozen
   thread, `NtGetContextThread` saves its state, RIP is redirected to the
   section-mapped shellcode, `NtSetContextThread` applies the change.

5. **NtChangeProcessState(action=1)** thaws the process.  The hijacked thread
   resumes execution at the shellcode address.

## ETW-TI event profile

| Event | Count | Source |
|-------|-------|--------|
| `THREATINT_FREEZE_PROCESS` (type=2) | 1 | `NtChangeProcessState(freeze)` |
| `MapViewRemote` | 1 | `NtMapViewOfSection` into target |
| `SetContextThread` | 1 | `NtSetContextThread` on frozen thread |
| `THREATINT_THAW_PROCESS` (type=3) | 1 | `NtChangeProcessState(thaw)` |
| **Total** | **4** | |

### Events NOT generated (vs NtSuspendProcess path)

| Event | Avoided by |
|-------|-----------|
| `EtwTiLogSuspendResumeThread` (N per-thread) | Freeze path bypasses `PspSuspendThread` |
| `THREATINT_SUSPEND_PROCESS` (type=0) | Freeze uses type=2 (rarely monitored) |
| `ALLOCVM_REMOTE` | Shared section (local allocation only) |
| `WRITEVM_REMOTE` | Local view write (remote is read-only) |
| `PROTECTEXECVM` | Section mapped directly as RX |
| `QueueApcThread` | Thread context hijack (no APC) |

A traditional `NtSuspendProcess` + `VirtualAllocEx` + `WriteProcessMemory` +
`QueueApcThread` injection generates **N+6 events** minimum.  This chain
generates **4**, none of which overlap with the event types that standard EDR
injection-detection correlation rules target.

## Minifilter IRPs generated

None.  No file I/O operations are performed.  Shellcode is written to a
pagefile-backed section view in local process memory (pure memory operation).

## Kernel callbacks triggered

- `ObRegisterCallbacks` (process handle creation) -- unavoidable, mask minimized
- `PsSetCreateProcessNotifyRoutine` -- not triggered (no process creation)

## Handle access masks

| Handle | Access mask | Purpose |
|--------|-----------|---------|
| Process | `0x0E08` | `SET_INFORMATION\|SUSPEND_RESUME\|VM_OPERATION\|QUERY_INFORMATION` |
| State change | `0x01` | Minimum for freeze/thaw operations |
| Section | `0x000E` | `MAP_WRITE\|MAP_READ\|MAP_EXECUTE` |
| Thread | `0x0018` | `GET_CONTEXT\|SET_CONTEXT` |

## Build

```
make            # -> stasis_inject.x64.o
make verify     # check: no DFR symbols, no sensitive strings, no CRT helpers
make test       # standalone .exe for debugger testing
```

Requires `x86_64-w64-mingw32-gcc` (MinGW-w64 cross-compiler).

## Usage

Aggressor:

```
$pid = 1234;
$sc  = readb("beacon.bin");
bof_pack($args, "ib", $pid, $sc);
beacon_inline_execute($bid, readb("stasis_inject.x64.o"), "go", $args);
```

cli4bofs:

```
cli4bofs.exe stasis_inject.x64.o i:1234 b:beacon.bin
```

## OPSEC notes

- All NT APIs resolved via PEB walk + DJB2 hash (zero string residue)
- All syscalls dispatched via Hell's Hall SSN resolution + indirect syscall
  gadget in ntdll, with return-address spoofing on all calls
- Shellcode lands in `MEM_MAPPED` memory (not `MEM_PRIVATE`), reducing
  memory provenance detection compared to `VirtualAllocEx`
- Freeze/thaw events use type IDs 2/3 (`FREEZE`/`THAW`) which map to
  legitimate Modern Standby power management, not type IDs 0/1
  (`SUSPEND`/`RESUME`) which EDRs commonly correlate with injection
- State-change object is closed after thaw (zero residual handles)
- Error paths always attempt best-effort thaw to avoid leaving the target
  permanently frozen
- cli4bofs EAX zeroing via `static volatile int g_init`
- Compiler identification string (`.rdata$zzz`) stripped from COFF object
- Section MaximumProtection is `PAGE_EXECUTE_READWRITE` (required for local
  RW + remote RX views on the same section); individual views are strictly W^X

## Sigma rule / detection mapping

| Detection Logic | Applicable | Notes |
|----------------|-----------|-------|
| `sysmon_process_access` (Sysmon EventID 10) | Yes | Process handle with 0x0E08 mask; lower signal than PROCESS_ALL_ACCESS |
| `win_etw_threat_intel_remote_map` | Yes | MapViewRemote into remote process |
| `win_etw_threat_intel_set_context` | Yes | SetContextThread on frozen thread |
| `win_process_state_change_freeze` | Unlikely | No known Sigma rules target THREATINT_FREEZE_PROCESS (type=2); EDR correlation rules focus on SUSPEND (type=0) |
| `sysmon_create_remote_thread` (Sysmon EventID 8) | No | No remote thread created |
| `win_etw_threat_intel_allocvm_remote` | No | Shared section avoids remote allocation |
| `win_etw_threat_intel_writevm_remote` | No | Local view write only |
| `win_etw_threat_intel_queue_apc` | No | Thread context hijack, no APC |

## License

MIT
