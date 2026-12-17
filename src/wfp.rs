//! Dynamic WFP application filters. Closing the session removes only our filters.
use std::collections::BTreeSet;
use std::ptr::{null, null_mut};
use windows_sys::Win32::{Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*};

pub struct Session {
    handle: HANDLE,
    pub paths: BTreeSet<String>,
}
impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.handle);
        }
    }
}
fn check(result: u32) -> Result<(), String> {
    if result == 0 {
        Ok(())
    } else {
        Err(format!("Windows 连接过滤失败 0x{result:08X}"))
    }
}
impl Session {
    pub fn open(paths: BTreeSet<String>) -> Result<Self, String> {
        unsafe {
            let options = FWPM_SESSION0 {
                flags: FWPM_SESSION_FLAG_DYNAMIC,
                txnWaitTimeoutInMSec: 1500,
                ..Default::default()
            };
            let mut h = null_mut();
            check(FwpmEngineOpen0(null(), 10, null(), &options, &mut h))?;
            let session = Self { handle: h, paths };
            check(FwpmTransactionBegin0(h, 0))?;
            let result = session.paths.iter().try_for_each(|p| session.add(p));
            if let Err(err) = result {
                FwpmTransactionAbort0(h);
                return Err(err);
            }
            check(FwpmTransactionCommit0(h))?;
            Ok(session)
        }
    }
    fn add(&self, path: &str) -> Result<(), String> {
        let file: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let mut name: Vec<u16> = "NetGate · 临时应用断网".encode_utf16().chain([0]).collect();
        unsafe {
            let mut id = null_mut();
            check(FwpmGetAppIdFromFileName0(file.as_ptr(), &mut id))?;
            let mut condition = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: id },
                },
            };
            let result = [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ]
            .into_iter()
            .try_for_each(|layer| {
                let mut f = FWPM_FILTER0 {
                    layerKey: layer,
                    subLayerKey: FWPM_SUBLAYER_UNIVERSAL,
                    numFilterConditions: 1,
                    filterCondition: &mut condition,
                    ..Default::default()
                };
                f.displayData.name = name.as_mut_ptr();
                f.action.r#type = FWP_ACTION_BLOCK;
                check(FwpmFilterAdd0(self.handle, &f, null_mut(), null_mut()))
            });
            FwpmFreeMemory0((&mut id as *mut *mut FWP_BYTE_BLOB).cast());
            result
        }
    }
}
