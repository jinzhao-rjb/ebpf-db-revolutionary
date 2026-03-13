#![no_std]

pub const OP_READ: u32 = 1;
pub const OP_WRITE: u32 = 2;

#[repr(C)]
pub struct DbRecord {
    pub timestamp: u64,
    pub value: [u8; 512],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DbEvent {
    pub op: u32,
    pub key: u32,
    pub timestamp: u64,
    pub value: [u8; 512],
}
