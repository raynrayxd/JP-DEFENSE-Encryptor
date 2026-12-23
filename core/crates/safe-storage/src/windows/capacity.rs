//! Advisory snapshot from the same pinned destination handle as creation.
use super::*;
use windows_sys::Wdk::System::SystemServices::FILE_FS_FULL_SIZE_INFORMATION;

/// Caller/quota-aware free space. A snapshot is not an allocation reservation.
#[derive(Clone, Copy, Debug)]
pub struct VolumeCapacity {
    pub volume_serial: u32,
    pub available_bytes: u64,
    pub allocation_unit: u64,
}
fn decode(raw: &FILE_FS_FULL_SIZE_INFORMATION, volume_serial: u32) -> io::Result<VolumeCapacity> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "invalid volume capacity information");
    let total = u64::try_from(raw.TotalAllocationUnits).map_err(|_| bad())?;
    let caller = u64::try_from(raw.CallerAvailableAllocationUnits).map_err(|_| bad())?;
    let actual = u64::try_from(raw.ActualAvailableAllocationUnits).map_err(|_| bad())?;
    let cluster = u64::from(raw.SectorsPerAllocationUnit)
        .checked_mul(u64::from(raw.BytesPerSector)).ok_or_else(bad)?;
    if total == 0 || cluster == 0 || !raw.SectorsPerAllocationUnit.is_power_of_two() || !raw.BytesPerSector.is_power_of_two() || caller > total || caller > actual {
        return Err(bad());
    }
    let available_bytes = caller.checked_mul(cluster).ok_or_else(bad)?;
    Ok(VolumeCapacity { volume_serial, available_bytes, allocation_unit: cluster })
}
impl SafeDirectory {
    /// Queries FileFsFullSizeInformation with NtQueryVolumeInformationFile.
    /// No path re-resolution: anchors and volume serial use pinned handles.
    pub fn volume_capacity(&self) -> io::Result<VolumeCapacity> {
        self.check_anchors()?;
        let handle = self._ancestors.last().ok_or_else(|| invalid("missing pinned directory"))?;
        let mut raw: FILE_FS_FULL_SIZE_INFORMATION = unsafe { mem::zeroed() };
        let mut iosb: IO_STATUS_BLOCK = unsafe { mem::zeroed() };
        let length = mem::size_of::<FILE_FS_FULL_SIZE_INFORMATION>();
        let status = unsafe { nt::NtQueryVolumeInformationFile(
            as_handle(handle), &mut iosb, (&mut raw as *mut FILE_FS_FULL_SIZE_INFORMATION).cast(),
            length as u32, nt::FileFsFullSizeInformation,
        ) };
        // Do not accept pending/informational/partial results as a snapshot.
        if status != 0 {
            if status < 0 { nt_ok(status)?; }
            return Err(io::Error::other("volume capacity query did not complete"));
        }
        if unsafe { iosb.Anonymous.Status } != 0 || iosb.Information != length {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "incomplete volume capacity information"));
        }
        let capacity = decode(&raw, information(handle)?.dwVolumeSerialNumber)?;
        self.check_anchors()?;
        Ok(capacity)
    }
}

