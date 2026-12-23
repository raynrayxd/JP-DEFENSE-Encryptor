//! Conservative advisory preflight, never a reservation or disk-full guarantee.
use jenc_safe_storage::{SafeDirectory, VolumeCapacity};
use std::{collections::BTreeMap, io};
// Existing Windows file receipts allow two 8192-byte protected frames plus
// lengths/magic; tree receipts allow two 2 MiB frames. Keep these UPPER bounds
// in step with safe-storage/windows/{recovery.rs,tree/journal.rs} if changed.
const FILE_RECEIPT: u64 = 2 * (8192 + 4) + 8;
const TREE_RECEIPT: u64 = 2 * (2 * 1024 * 1024 + 4) + 8;
const MARGIN: u64 = 1024 * 1024;
fn overflow() -> io::Error { io::Error::new(io::ErrorKind::InvalidInput, "capacity estimate overflow") }
fn add(a:u64,b:u64)->io::Result<u64> { a.checked_add(b).ok_or_else(overflow) }
fn round(bytes:u64,cluster:u64)->io::Result<u64> {
    if cluster==0 { return Err(overflow()); }
    // A zero-length object still gets an allocation/metadata budget.
    bytes.max(1).div_ceil(cluster).checked_mul(cluster).ok_or_else(overflow)
}
fn snapshot(directory:&SafeDirectory)->io::Result<VolumeCapacity> {
    let value=directory.volume_capacity()?;
    
    // The production query always validates geometry, even under test injection.
    Ok(value)
}
struct Demand { snapshot:VolumeCapacity, bytes:u64 }

#[derive(Debug)]
pub(crate) struct CapacityShortfall {
    pub required_bytes: u64,
    pub available_bytes: u64,
}
impl std::fmt::Display for CapacityShortfall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "insufficient free space: estimated required {} bytes, available {} bytes",
            self.required_bytes, self.available_bytes)
    }
}
impl std::error::Error for CapacityShortfall {}
fn demand(snapshot:VolumeCapacity, sizes:impl IntoIterator<Item=u64>, directories:u64,
    receipt:u64)->io::Result<Demand> {
    let mut bytes=add(MARGIN,round(receipt,snapshot.allocation_unit)?)?;
    let mut objects=add(directories,2)?; // destination/receipt directory slack
    for size in sizes { bytes=add(bytes,round(size,snapshot.allocation_unit)?)?; objects=add(objects,1)?; }
    // Four additional clusters per object/directory for NTFS index/MFT/journal
    // slack. This is a deliberately conservative allowance, not exact accounting.
    bytes=add(bytes,objects.checked_mul(4).and_then(|n|n.checked_mul(snapshot.allocation_unit)).ok_or_else(overflow)?)?;
    Ok(Demand {snapshot,bytes})
}
fn check(demands:impl IntoIterator<Item=Demand>)->io::Result<()> {
    let mut volumes:BTreeMap<u32,(u64,u64)>=BTreeMap::new();
    for demand in demands {
        let (required,available)=volumes.entry(demand.snapshot.volume_serial)
            .or_insert((0,demand.snapshot.available_bytes));
        *required=add(*required,demand.bytes)?;
        // Serial collisions overcount and take the smaller capacity; they can
        // reject unnecessarily but cannot conceal simultaneous allocation.
        *available=(*available).min(demand.snapshot.available_bytes);
    }
    for (required,available) in volumes.into_values() {
        if required > available {
            return Err(io::Error::new(io::ErrorKind::StorageFull, CapacityShortfall {
                required_bytes: required, available_bytes: available,
            }));
        }
    }
    Ok(())
}
pub(super) fn single(directory:&SafeDirectory,size:u64)->io::Result<()> {
    check([demand(snapshot(directory)?,[size],0,FILE_RECEIPT)?])
}
pub(super) fn encrypt(output:&SafeDirectory,keys:&SafeDirectory,size:u64)->Result<(),crate::JobError> {
    let container=jenc_core::container_size(size)?;
    check([demand(snapshot(output)?,[container],0,FILE_RECEIPT)?,
        demand(snapshot(keys)?,[48],0,FILE_RECEIPT)?])?;
    Ok(())
}
pub(super) fn tree(directory:&SafeDirectory,entries:impl Iterator<Item=(bool,u64)>)->io::Result<()> {
    let mut sizes=Vec::new(); let mut directories=1u64; // staged root
    for (is_directory,size) in entries {
        if is_directory { directories=add(directories,1)?; } else { sizes.push(size); }
    }
    check([demand(snapshot(directory)?,sizes,directories,TREE_RECEIPT)?])
}



