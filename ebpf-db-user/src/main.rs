use aya::maps::RingBuf;
use aya::programs::{Xdp, XdpFlags};
use aya::{include_bytes_aligned, Ebpf};
use ebpf_db_common::DbEvent;
use std::fs::OpenOptions;
use std::io::Write;
use tokio::signal;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut bpf = Ebpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/release/ebpf-db"
    ))?;
    
    let program: &mut Xdp = bpf.program_mut("db_engine").unwrap().try_into()?;
    program.load()?;
    let iface = "lo";
    program.attach(iface, XdpFlags::SKB_MODE)?;

    println!("🚀 内核引擎已挂载至 {}。按 Ctrl+C 停止并清理...", iface);
    
    let mut db_file = OpenOptions::new().create(true).append(true).open("industrial_db.bin")?;
    let mut ring_buf = RingBuf::try_from(bpf.map_mut("EVENTS").unwrap())?;

    loop {
        tokio::select! {
            _ = signal::ctrl_c() => {
                println!("\n🛑 接收到退出信号，正在卸载内核程序...");
                break; 
            }
            // 每一个周期检查一次 RingBuffer
            _ = async {
                while let Some(item) = ring_buf.next() {
                    let event = unsafe { &*(item.as_ptr() as *const DbEvent) };
                    let op_str = if event.op == 1 { "READ" } else { "WRITE" };
                    println!("🔔 [{}] Key: {}", op_str, event.key);
                    
                    // 这里如果不使用 ? 而是直接 unwrap，或者在外面包一层 Result
                    let _ = db_file.write_all(&event.key.to_le_bytes());
                    let _ = db_file.write_all(&event.timestamp.to_le_bytes());
                    let _ = db_file.write_all(&event.value);
                    let _ = db_file.flush();
                }
            } => {}
        }
        // 防止 CPU 空转过快，给其他任务一点时间
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
    }

    println!("✨ 清理完成。再见，革命者！");
    Ok(())
}
