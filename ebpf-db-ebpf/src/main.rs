#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::{HashMap, RingBuf, PerCpuArray},
    programs::XdpContext,
    helpers::bpf_ktime_get_ns,
};
use ebpf_db_common::{DbRecord, DbEvent, OP_WRITE, OP_READ};

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}

const MAGIC: u32 = 0xDEADBEEF;

#[map]
static STORAGE_MAP: HashMap<u32, DbRecord> = HashMap::<u32, DbRecord>::with_max_entries(16384, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1024 * 1024, 0);

#[map]
static SCRATCH_PAD: PerCpuArray<DbRecord> = PerCpuArray::with_max_entries(1, 0);

#[xdp]
pub fn db_engine(ctx: XdpContext) -> u32 {
    let start = ctx.data();
    let end = ctx.data_end();
    
    for i in 0..64 {
        let p = start + 34 + i;
        if p + 12 + 512 > end { break; }
        
        let magic = unsafe { *(p as *const u32) };
        if magic == MAGIC {
            let op = unsafe { *((p + 4) as *const u32) };
            let key = unsafe { *((p + 8) as *const u32) };
            
            if op == OP_WRITE {
                handle_write(p + 12, key);
            } else if op == OP_READ {
                handle_read(key);
            }
        }
    }
    xdp_action::XDP_PASS
}

fn handle_write(data_ptr: usize, key: u32) {
    if let Some(t_ptr) = SCRATCH_PAD.get_ptr_mut(0) {
        unsafe {
            let t = &mut *t_ptr;
            t.timestamp = bpf_ktime_get_ns();
            let ts = t.timestamp;
            let src = data_ptr as *const u8;
            for j in 0..512 { t.value[j] = *src.add(j); }
            
            // 绝招：在 insert 之前，我们拿到 value 的原生指针
            // 这样即使 t 被 move 了，这个指针指向的内存（SCRATCH_PAD）依然有效
            let val_ref = &(*(t_ptr as *const DbRecord)).value;

            let _ = STORAGE_MAP.insert(&key, t, 0);
            submit_event(key, OP_WRITE, ts, val_ref);
        }
    }
}

fn handle_read(key: u32) {
    unsafe {
        if let Some(r) = STORAGE_MAP.get(&key) {
            submit_event(key, OP_READ, r.timestamp, &r.value);
        }
    }
}

fn submit_event(key: u32, op: u32, ts: u64, val: &[u8; 512]) {
    if let Some(mut event) = EVENTS.reserve::<DbEvent>(0) {
        let ev_p = event.as_mut_ptr();
        unsafe {
            (*ev_p).op = op; (*ev_p).key = key; (*ev_p).timestamp = ts;
            for i in 0..512 { (*ev_p).value[i] = val[i]; }
        }
        event.submit(0);
    }
}
