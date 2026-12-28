//! Strictly read-only, offline-safe Windows Authenticode & Catalog signature verifier.
//!
//! Verification pipeline:
//! 1. Embedded PE signature verification via `WinVerifyTrust` (`WTD_CHOICE_FILE`) with
//!    `WTD_UI_NONE`, `WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT`, and
//!    `WTD_CACHE_ONLY_URL_RETRIEVAL` so NetLedger honors local OS CRL/OCSP revocation caches
//!    while guaranteeing zero outbound network requests.
//! 2. Windows Catalog fallback (`CryptCATAdminAcquireContext2` -> `CryptCATAdminCalcHashFromFileHandle2`
//!    -> `CryptCATAdminEnumCatalogFromHash` loop across all matching catalogs, with SHA-256 -> SHA-1
//!    fallback -> `WinVerifyTrust` with `WTD_CHOICE_CATALOG`) so catalog-signed Windows OS binaries
//!    (e.g., `svchost.exe`, `cmd.exe`) verify accurately even when superseded catalogs coexist.
//! 3. TOCTOU-free signer publisher extraction directly from the verified WinTrust state chain
//!    (`WTHelperProvDataFromStateData` -> `WTHelperGetProvSignerFromChain` ->
//!    `WTHelperGetProvCertFromChain` -> `CertGetNameStringW`) prior to `WTD_STATEACTION_CLOSE`.

use crate::model::{SignatureInfo, SignatureStatus};
use crate::platform::{map_wintrust_status, BoundedLruMap, FileCacheKey, SignatureVerifier};
use std::ffi::{c_void, OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{
    CertGetNameStringW, CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};

const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32 as i32;
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B_0001_u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003_u32 as i32;

const SIGNATURE_CACHE_CAPACITY: usize = 2048;

/// Cached Windows Authenticode + Catalog signature verifier.
#[derive(Debug)]
pub struct WindowsSignatureVerifier {
    cache: BoundedLruMap<FileCacheKey, SignatureInfo>,
}

impl Default for WindowsSignatureVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsSignatureVerifier {
    pub fn new() -> Self {
        Self {
            cache: BoundedLruMap::new(SIGNATURE_CACHE_CAPACITY),
        }
    }
}

impl SignatureVerifier for WindowsSignatureVerifier {
    fn verify(&mut self, path: &Path) -> SignatureInfo {
        let cache_key = match FileCacheKey::from_path(path) {
            Ok(k) => k,
            Err(e) => {
                let status = if e.kind() == std::io::ErrorKind::PermissionDenied {
                    SignatureStatus::AccessDenied
                } else {
                    SignatureStatus::Unknown
                };
                return SignatureInfo {
                    status,
                    signer: None,
                    is_catalog_signed: false,
                    detail: Some(format!("Cannot inspect binary metadata: {e}")),
                };
            }
        };

        if let Some(cached) = self.cache.get(&cache_key) {
            return cached.clone();
        }

        let info = verify_file_authenticode(path);
        // Never poison the cache with transient I/O / sharing-violation `Unknown` errors.
        if info.status != SignatureStatus::Unknown {
            self.cache.insert(cache_key, info.clone());
        }
        info
    }
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn verify_file_authenticode(path: &Path) -> SignatureInfo {
    let wide_path = to_wide_null(path.as_os_str());
    let (embedded_rc, embedded_signer) = verify_embedded_signature(&wide_path);

    if embedded_rc == ERROR_SUCCESS as i32 {
        return SignatureInfo {
            status: SignatureStatus::SignedTrusted,
            signer: embedded_signer,
            is_catalog_signed: false,
            detail: None,
        };
    }

    // If no embedded signature exists, check Windows system catalogs (e.g. OS binaries).
    if matches!(
        embedded_rc,
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN
    ) {
        if let Some(cat_info) = verify_catalog_signature(&wide_path) {
            return cat_info;
        }
    }

    let status = map_wintrust_status(embedded_rc);
    let signer = if matches!(
        status,
        SignatureStatus::SignedUntrusted | SignatureStatus::Invalid
    ) {
        embedded_signer
    } else {
        None
    };

    SignatureInfo {
        status,
        signer,
        is_catalog_signed: false,
        detail: Some(format!(
            "WinVerifyTrust status {:#010x}",
            embedded_rc as u32
        )),
    }
}

fn verify_embedded_signature(wide_path: &[u16]) -> (i32, Option<String>) {
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide_path.as_ptr(),
        hFile: std::ptr::null_mut(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut trust_data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &raw mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: std::ptr::null_mut(),
        pwszURLReference: std::ptr::null_mut(),
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
        dwUIContext: 0,
        pSignatureSettings: std::ptr::null_mut(),
    };

    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: All pointers in `trust_data` reference live stack values for the call duration.
    let status = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &raw mut action,
            (&raw mut trust_data).cast::<c_void>(),
        )
    };

    // Extract verified signer certificate display name directly from active WinTrust state
    // BEFORE closing `hWVTStateData` (eliminating TOCTOU disk re-opens via `CryptQueryObject`).
    let signer = extract_signer_from_state(trust_data.hWVTStateData);

    // Always release WinTrust state data to avoid leaking handles/memory.
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: Paired close call for `WTD_STATEACTION_VERIFY`.
    unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &raw mut action,
            (&raw mut trust_data).cast::<c_void>(),
        );
    }

    (status, signer)
}

enum CatalogAttempt {
    Verified(SignatureInfo),
    Failed(Option<SignatureInfo>),
}

fn merge_catalog_failure(
    current: Option<SignatureInfo>,
    candidate: SignatureInfo,
) -> SignatureInfo {
    match current {
        None => candidate,
        Some(prev) => {
            if prev.status == SignatureStatus::Invalid {
                prev
            } else if candidate.status == SignatureStatus::Invalid {
                candidate
            } else {
                prev
            }
        }
    }
}

fn verify_catalog_signature(wide_path: &[u16]) -> Option<SignatureInfo> {
    // Open file strictly read-only with full sharing so running executables can be hashed.
    // SAFETY: `wide_path` is NUL-terminated UTF-16.
    let file_handle: HANDLE = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if file_handle == INVALID_HANDLE_VALUE || file_handle.is_null() {
        // SAFETY: Reading last Win32 error immediately after CreateFileW failure.
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            return Some(SignatureInfo {
                status: SignatureStatus::AccessDenied,
                signer: None,
                is_catalog_signed: false,
                detail: Some("Read access denied during catalog verification".to_string()),
            });
        }
        return None;
    }

    let result = match verify_catalog_with_algo(file_handle, wide_path, "SHA256") {
        CatalogAttempt::Verified(info) => Some(info),
        CatalogAttempt::Failed(sha256_err) => {
            match verify_catalog_with_algo(file_handle, wide_path, "SHA1") {
                CatalogAttempt::Verified(info) => Some(info),
                CatalogAttempt::Failed(sha1_err) => match (sha256_err, sha1_err) {
                    (Some(a), Some(b)) => Some(merge_catalog_failure(Some(a), b)),
                    (a, b) => a.or(b),
                },
            }
        }
    };

    // SAFETY: `file_handle` is a valid open file handle owned by this function.
    unsafe {
        CloseHandle(file_handle);
    }

    result
}

fn verify_catalog_with_algo(
    file_handle: HANDLE,
    wide_file_path: &[u16],
    algo: &str,
) -> CatalogAttempt {
    let wide_algo = to_wide_null(OsStr::new(algo));
    let mut cat_admin: isize = 0;

    // SAFETY: Acquires read-only catalog admin context for `algo`.
    let acquired = unsafe {
        CryptCATAdminAcquireContext2(
            &raw mut cat_admin,
            std::ptr::null(),
            wide_algo.as_ptr(),
            std::ptr::null(),
            0,
        )
    };
    if acquired == 0 || cat_admin == 0 {
        return CatalogAttempt::Failed(None);
    }

    let out = (|| {
        let mut hash_len: u32 = 0;
        // Probe required hash length.
        // SAFETY: Passing null buffer queries the digest size for `algo`.
        unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                cat_admin,
                file_handle,
                &raw mut hash_len,
                std::ptr::null_mut(),
                0,
            );
        }
        if hash_len == 0 || hash_len > 256 {
            return CatalogAttempt::Failed(None);
        }

        let mut hash = vec![0u8; hash_len as usize];
        // SAFETY: `hash` has capacity `hash_len`.
        let hashed = unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                cat_admin,
                file_handle,
                &raw mut hash_len,
                hash.as_mut_ptr(),
                0,
            )
        };
        if hashed == 0 {
            return CatalogAttempt::Failed(None);
        }
        hash.truncate(hash_len as usize);

        let mut member_tag_hex = String::with_capacity(hash.len() * 2);
        for b in &hash {
            use std::fmt::Write;
            let _ = write!(&mut member_tag_hex, "{b:02X}");
        }
        let wide_tag = to_wide_null(OsStr::new(&member_tag_hex));

        // Enumerate ALL catalogs containing `hash` until one validates cleanly as `SignedTrusted`.
        // Note: Passing `&raw mut prev_ctx` to `CryptCATAdminEnumCatalogFromHash` automatically
        // releases the previous `HCATINFO` handle inside WinTrust; explicit release via
        // `CryptCATAdminReleaseCatalogContext` is only required when breaking out early.
        let mut prev_ctx: isize = 0;
        let mut worst_failure: Option<SignatureInfo> = None;
        loop {
            let prev_ptr = if prev_ctx == 0 {
                std::ptr::null_mut()
            } else {
                &raw mut prev_ctx
            };
            // SAFETY: Enumerates next matching catalog context for `hash` (freeing previous `prev_ctx`).
            let cat_ctx = unsafe {
                CryptCATAdminEnumCatalogFromHash(
                    cat_admin,
                    hash.as_ptr(),
                    hash.len() as u32,
                    0,
                    prev_ptr,
                )
            };
            if cat_ctx == 0 {
                break;
            }

            // SAFETY: `CATALOG_INFO` is a plain C struct initialized with `cbStruct`.
            let mut cat_info: CATALOG_INFO = unsafe { std::mem::zeroed() };
            cat_info.cbStruct = std::mem::size_of::<CATALOG_INFO>() as u32;
            // SAFETY: Populates `wszCatalogFile` from valid `cat_ctx`.
            let got_info = unsafe { CryptCATCatalogInfoFromContext(cat_ctx, &raw mut cat_info, 0) };
            if got_info == 0 {
                prev_ctx = cat_ctx;
                continue;
            }
            // Guarantee NUL termination on fixed `[u16; 260]` buffer before passing as `PCWSTR`.
            if let Some(last) = cat_info.wszCatalogFile.last_mut() {
                *last = 0;
            }

            let mut wt_cat = WINTRUST_CATALOG_INFO {
                cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                dwCatalogVersion: 0,
                pcwszCatalogFilePath: cat_info.wszCatalogFile.as_ptr(),
                pcwszMemberTag: wide_tag.as_ptr(),
                pcwszMemberFilePath: wide_file_path.as_ptr(),
                hMemberFile: file_handle,
                pbCalculatedFileHash: hash.as_mut_ptr(),
                cbCalculatedFileHash: hash.len() as u32,
                pcCatalogContext: std::ptr::null_mut(),
                hCatAdmin: cat_admin,
            };

            let mut trust_data = WINTRUST_DATA {
                cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
                pPolicyCallbackData: std::ptr::null_mut(),
                pSIPClientData: std::ptr::null_mut(),
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: WTD_REVOKE_NONE,
                dwUnionChoice: WTD_CHOICE_CATALOG,
                Anonymous: WINTRUST_DATA_0 {
                    pCatalog: &raw mut wt_cat,
                },
                dwStateAction: WTD_STATEACTION_VERIFY,
                hWVTStateData: std::ptr::null_mut(),
                pwszURLReference: std::ptr::null_mut(),
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
                dwUIContext: 0,
                pSignatureSettings: std::ptr::null_mut(),
            };

            let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            // SAFETY: All pointers in `trust_data` are valid for the duration of this call.
            let status_code = unsafe {
                WinVerifyTrust(
                    INVALID_HANDLE_VALUE,
                    &raw mut action,
                    (&raw mut trust_data).cast::<c_void>(),
                )
            };
            let signer = extract_signer_from_state(trust_data.hWVTStateData);
            trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
            // SAFETY: Paired close call for `WTD_STATEACTION_VERIFY`.
            unsafe {
                WinVerifyTrust(
                    INVALID_HANDLE_VALUE,
                    &raw mut action,
                    (&raw mut trust_data).cast::<c_void>(),
                );
            }

            let status = map_wintrust_status(status_code);
            if status == SignatureStatus::SignedTrusted {
                // Breaking out early while `cat_ctx` is still live — release it explicitly.
                // SAFETY: `cat_ctx` has not yet been passed back into `CryptCATAdminEnumCatalogFromHash`.
                unsafe {
                    CryptCATAdminReleaseCatalogContext(cat_admin, cat_ctx, 0);
                }
                return CatalogAttempt::Verified(SignatureInfo {
                    status,
                    signer,
                    is_catalog_signed: true,
                    detail: Some(format!("Verified via Windows Catalog ({algo})")),
                });
            }

            if matches!(
                status,
                SignatureStatus::Invalid | SignatureStatus::SignedUntrusted
            ) {
                worst_failure = Some(merge_catalog_failure(
                    worst_failure,
                    SignatureInfo {
                        status,
                        signer,
                        is_catalog_signed: false,
                        detail: Some(format!(
                            "Catalog verification ({algo}) failed with status {:#010x}",
                            status_code as u32
                        )),
                    },
                ));
            }

            prev_ctx = cat_ctx;
        }

        CatalogAttempt::Failed(worst_failure)
    })();

    // SAFETY: Releases the catalog admin context acquired above.
    unsafe {
        CryptCATAdminReleaseContext(cat_admin, 0);
    }

    out
}

/// Extracts the primary leaf signer display name (CN) directly from active `hWVTStateData`
/// prior to `WTD_STATEACTION_CLOSE`.
fn extract_signer_from_state(state_data: HANDLE) -> Option<String> {
    if state_data.is_null() || state_data == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: `state_data` is an active WinTrust state handle from `WTD_STATEACTION_VERIFY`.
    let prov_data = unsafe { WTHelperProvDataFromStateData(state_data) };
    if prov_data.is_null() {
        return None;
    }
    // SAFETY: `prov_data` is valid; index 0 queries the primary signer (not a countersigner).
    let prov_signer = unsafe { WTHelperGetProvSignerFromChain(prov_data, 0, 0, 0) };
    if prov_signer.is_null() {
        return None;
    }
    // SAFETY: `prov_signer` is valid; index 0 queries the leaf signing certificate.
    let prov_cert = unsafe { WTHelperGetProvCertFromChain(prov_signer, 0) };
    if prov_cert.is_null() {
        return None;
    }
    // SAFETY: `prov_cert` points to a valid `CRYPT_PROVIDER_CERT` owned by `state_data`
    // (must NOT be passed to `CertFreeCertificateContext`).
    let cert_ctx: *const CERT_CONTEXT = unsafe { (*prov_cert).pCert };
    if cert_ctx.is_null() {
        return None;
    }

    // Probe required wide-character buffer length (includes trailing NUL).
    // SAFETY: Passing null output buffer with cch=0 queries the required character count.
    let needed = unsafe {
        CertGetNameStringW(
            cert_ctx,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            std::ptr::null(),
            std::ptr::null_mut(),
            0,
        )
    };
    if needed <= 1 {
        return None;
    }
    let cap = (needed as usize).min(4096);
    let mut name_buf = vec![0u16; cap];
    // SAFETY: `name_buf` has `cap` writable u16 elements.
    let chars = unsafe {
        CertGetNameStringW(
            cert_ctx,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            std::ptr::null(),
            name_buf.as_mut_ptr(),
            name_buf.len() as u32,
        )
    };
    if chars <= 1 {
        return None;
    }
    let used = ((chars - 1) as usize).min(name_buf.len());
    let nul_trimmed = name_buf[..used]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(used);
    let decoded = OsString::from_wide(&name_buf[..nul_trimmed])
        .to_string_lossy()
        .trim()
        .to_string();
    if decoded.is_empty() {
        None
    } else {
        Some(decoded)
    }
}
