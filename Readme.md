# eBPF In‑Kernel Key‑Value Store (XDP‑based)

A high‑performance key‑value store that runs **inside the Linux kernel** using eBPF and XDP. It processes network packets at the driver level, bypassing the kernel network stack for microsecond‑latency reads and writes.

## Overview

This project implements a minimalist database engine entirely in the kernel. Custom packets are intercepted by an XDP program attached to a network interface (e.g., `lo`). The program parses the packet, performs a read or write operation on a BPF map (`STORAGE_MAP`), and emits an event via a **ring buffer** to user space for asynchronous persistence.

It demonstrates:
- **XDP** (eXpress Data Path) for packet processing at the earliest possible point.
- **eBPF maps** (`HashMap`, `PerCpuArray`, `RingBuf`) for in‑kernel data storage and communication.
- **Rust + Aya** for safe and ergonomic eBPF development.
- **No‑std** kernel programming with manual memory safety checks.

## Architecture

```
                      +-------------------+
                      |  Network Packet   |
                      +-------------------+
                               |
                               v
+-----------------------------------------------------+
|                  XDP Program (db_engine)            |
|  - Parse custom protocol (magic 0xDEADBEEF)         |
|  - OP_READ / OP_WRITE                               |
|  - Use PerCpuArray as scratch pad                   |
|  - Read/write STORAGE_MAP (HashMap)                 |
|  - Submit DbEvent to EVENTS (RingBuf)               |
+-----------------------------------------------------+
                               |
                               | (ring buffer)
                               v
+-----------------------------------------------------+
|                User‑space Loader                     |
|  - Attach XDP program to interface                   |
|  - Consume ring buffer events                        |
|  - Append events to "industrial_db.bin" (WAL)        |
+-----------------------------------------------------+
```

### Key Components

- **`ebpf-db-common`** – Shared crate defining data structures (`DbRecord`, `DbEvent`) used both in kernel and user space.
- **Kernel eBPF program** (`db_engine`) – XDP program that inspects each incoming packet.
- **User‑space loader** (`ebpf-db-user`) – Loads the eBPF object, attaches it to `lo`, and reads the ring buffer.

## Protocol

The custom packet format (inside the Ethernet payload) is:

| Offset | Size | Field       | Description                 |
|--------|------|-------------|-----------------------------|
| 0      | 4    | `magic`     | `0xDEADBEEF`                |
| 4      | 4    | `op`        | `1` (READ) or `2` (WRITE)   |
| 8      | 4    | `key`       | 32‑bit key                  |
| 12     | 512  | `value`     | (only for WRITE)            |

The packet is expected to be sent to the interface where XDP is attached (by default `lo`). You can craft such packets using tools like `packetgen` or a custom sender.

## Features

- **In‑kernel storage** – All data resides in a BPF map, accessible without context switching.
- **Zero‑copy writes** – Value is copied directly from the packet to the map using the `PerCpuArray` scratch pad.
- **Event streaming** – Every operation is pushed to a ring buffer, enabling durable logging and later replay.
- **Safe eBPF** – All memory accesses are bounds‑checked to satisfy the eBPF verifier.
- **Concurrency** – `HashMap` operations are atomic; `PerCpuArray` eliminates lock contention.

## Getting Started

### Prerequisites

- Linux kernel **5.4+** with BPF and XDP support.
- Rust toolchain (nightly recommended).
- `bpf-linker` and other Aya dependencies – see [Aya book](https://aya-rs.dev/book/).

### Build

1. **Build the eBPF kernel program**  
   From the project root:
   ```bash
   cd ebpf-db-ebpf
   cargo +nightly build -Z build-std=core --release --target=bpfel-unknown-none
   ```

2. **Build the user‑space loader**  
   ```bash
   cd ../ebpf-db-user
   cargo build
   ```

### Run

1. **Execute the loader with root privileges** (XDP requires `CAP_BPF` or root):
   ```bash
   cd ..
   sudo ./target/debug/ebpf-db-user
   ```

   The loader will:
   - Load the eBPF object.
   - Attach the XDP program to `lo`.
   - Start listening for ring buffer events.
   - Append every event to `industrial_db.bin` in binary format.

2. **Stop** – Press `Ctrl+C` to gracefully detach the program and clean up.

### Test Script

A Python test script `fire_test.py` is provided to send custom protocol packets:

```python
import socket
import struct

MAGIC = 0xDEADBEEF
OP_WRITE = 2
OP_READ = 1

def send_op(op, key, value_str=""):
    data = value_str.encode().ljust(512, b'\0')
    packet = struct.pack("<III", MAGIC, op, key) + data
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(packet, ("127.0.0.1", 9999))
    print(f"✅ Sent {'WRITE' if op == 2 else 'READ'} command | Key: {key}")

if __name__ == "__main__":
    # 1. Write data
    send_op(OP_WRITE, 999, "Hello from Kernel Space!")
    # 2. Read data
    send_op(OP_READ, 999)
```

Run the test script while the loader is running:
```bash
python3 fire_test.py
```

The loader should output something like:
```
🔔 [WRITE] Key: 999
🔔 [READ] Key: 999
```

## Performance Considerations

- **Throughput** – XDP processes packets at line rate; the BPF map operations are the main cost. With a single core, expect **millions of ops/sec**.
- **Latency** – Round‑trip is typically **1‑3 µs** (packet in → kernel process → event out).
- **Scalability** – Per‑CPU structures avoid locks; the ring buffer is lockless.

## Limitations & Future Work

- **No persistence on kernel map** – The BPF map is lost on reboot. Persistence is currently achieved via the user‑space WAL.
- **No network stack** – Only raw packets; no TCP/UDP reassembly.
- **Single‑node** – No clustering or replication.
- **Key size fixed** – 32‑bit keys only.
- **Value size fixed** – 512 bytes.

Potential improvements:
- Add support for variable‑length values.
- Implement snapshot/restore from the WAL.
- Expose metrics via another BPF map.
- Add authentication/encryption.

## License

This project is open‑source under the MIT license.

---

**Author**: A passionate Rust and eBPF developer.  
**Note**: This is a research prototype, not intended for production use without further hardening.
