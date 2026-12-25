//! Strictly read-only, offline-safe Windows Authenticode & Catalog signature verifier.
//!
//! Verification pipeline:
//! 1. Embedded PE signature verification via `WinVerifyTrust` (`WTD_CHOICE_FILE`) with
//!    `WTD_UI_NONE`, `WTD_REVOKE_NONE`, and `WTD_CACHE_ONLY_URL_RETRIEVAL` so NetLedger
//!    never triggers outbound network requests while verifying local binaries.
//! 2. Windows Catalog fallback (`CryptCATAdminAcquireContext2` -> `CryptCATAdminCalcHashFromFileHandle2`
//!    -> `CryptCATAdminEnumCatalogFromHash` -> `WinVerifyTrust` with `WTD_CHOICE_CATALOG`)
//!    so catalog-signed Windows OS binaries (e.g., `svchost.exe`, `cmd.exe`) verify accurately.
//! 3. Signer publisher extraction via `CryptQueryObject` + `CryptMsgGetParam` + `CertGetNameStringW`.

use crate::model::{SignatureInfo, SignatureStatus};
use crate::platform::{FileCacheKey, SignatureVerifier};
use std::collections::HashMap;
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
    CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW,
    CryptMsgClose, CryptMsgGetParam, CryptQueryObject, CERT_CONTEXT, CERT_FIND_SUBJECT_CERT,
    CERT_INFO, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
    CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM, HCERTSTORE,
    PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows_sys::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};

// Standard WinTrust / CryptoAPI HRESULT status codes (cast to i32 to match WinVerifyTrust return).
const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32 as i32;
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B_0001_u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003_u32 as i32;
const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = 0x800B_0004_u32 as i32;
const CERT_E_EXPIRED: i32 = 0x800B_0101_u32 as i32;
const CERT_E_UNTRUSTEDROOT: i32 = 0x800B_0109_u32 as i32;
const CERT_E_CHAINING: i32 = 0x800B_010A_u32 as i32;
const CERT_E_CN_NO_MATCH: i32 = 0x800B_010F_u32 as i32;

/// Cached Windows Authenticode + Catalog signature verifier.
#[derive(Debug, Default)]
pub struct WindowsSignatureVerifier {
    cache: HashMap<FileCacheKey, SignatureInfo>,
}

impl WindowsSignatureVerifier {
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }
}

impl SignatureVerifier for WindowsSignatureVerifier {
    fn verify(&mut self, path: &Path) -> SignatureInfo {
        let cache_key = match FileCacheKey::from_path(path) {
            Ok(k) => Some(k),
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

        if let Some(ref key) = cache_key {
            if let Some(cached) = self.cache.get(key) {
                return cached.clone();
            }
        }

        let info = verify_file_authenticode(path);
        if let Some(key) = cache_key {
            if self.cache.len() > 2048 {
                self.cache.clear();
            }
            self.cache.insert(key, info.clone());
        }
        info
    }
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn verify_file_authenticode(path: &Path) -> SignatureInfo {
    let wide_path = to_wide_null(path.as_os_str());
    let embedded_rc = verify_embedded_signature(&wide_path);

    if embedded_rc == ERROR_SUCCESS as i32 {
        let signer = extract_signer_name(&wide_path);
        return SignatureInfo {
            status: SignatureStatus::SignedTrusted,
            signer,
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
        extract_signer_name(&wide_path)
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

fn verify_embedded_signature(wide_path: &[u16]) -> i32 {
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
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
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

    status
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

    let result = verify_catalog_with_algo(file_handle, wide_path, "SHA256")
        .or_else(|| verify_catalog_with_algo(file_handle, wide_path, "SHA1"));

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
) -> Option<SignatureInfo> {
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
        return None;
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
            return None;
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
            return None;
        }
        hash.truncate(hash_len as usize);

        // SAFETY: Searches Windows catalog database for matching file digest.
        let cat_info_handle = unsafe {
            CryptCATAdminEnumCatalogFromHash(
                cat_admin,
                hash.as_mut_ptr(),
                hash.len() as u32,
                0,
                std::ptr::null_mut(),
            )
        };
        if cat_info_handle == 0 {
            return None;
        }

        // SAFETY: `CATALOG_INFO` is a plain C struct initialized with `cbStruct`.
        let mut cat_info: CATALOG_INFO = unsafe { std::mem::zeroed() };
        cat_info.cbStruct = std::mem::size_of::<CATALOG_INFO>() as u32;
        // SAFETY: Populates `wszCatalogFile` from valid `cat_info_handle`.
        let got_info =
            unsafe { CryptCATCatalogInfoFromContext(cat_info_handle, &raw mut cat_info, 0) };
        // SAFETY: Always release enumerated catalog context.
        unsafe {
            CryptCATAdminReleaseCatalogContext(cat_admin, cat_info_handle, 0);
        }
        if got_info == 0 {
            return None;
        }

        let mut member_tag_hex = String::with_capacity(hash.len() * 2);
        for b in &hash {
            use std::fmt::Write;
            let _ = write!(&mut member_tag_hex, "{b:02X}");
        }
        let wide_tag = to_wide_null(OsStr::new(&member_tag_hex));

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
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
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
        let signer = extract_signer_name(&cat_info.wszCatalogFile);
        Some(SignatureInfo {
            status,
            signer,
            is_catalog_signed: true,
            detail: if status_code == ERROR_SUCCESS as i32 {
                Some(format!("Verified via Windows Catalog ({algo})"))
            } else {
                Some(format!(
                    "Catalog verification status {:#010x}",
                    status_code as u32
                ))
            },
        })
    })();

    // SAFETY: Releases the catalog admin context acquired above.
    unsafe {
        CryptCATAdminReleaseContext(cat_admin, 0);
    }

    out
}

/// Extracts the signer display name (CN) from a signed PE or catalog file via CryptoAPI.
fn extract_signer_name(wide_path: &[u16]) -> Option<String> {
    let mut store: HCERTSTORE = std::ptr::null_mut();
    let mut msg: *mut c_void = std::ptr::null_mut();

    // SAFETY: Queries embedded PKCS#7 signature metadata strictly read-only.
    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide_path.as_ptr().cast::<c_void>(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut store,
            &raw mut msg,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || store.is_null() || msg.is_null() {
        if !store.is_null() {
            // SAFETY: Close store if partially initialized.
            unsafe {
                CertCloseStore(store, 0);
            }
        }
        if !msg.is_null() {
            // SAFETY: Close message if partially initialized.
            unsafe {
                CryptMsgClose(msg);
            }
        }
        return None;
    }

    let name = (|| {
        let mut signer_info_size: u32 = 0;
        // SAFETY: Probe byte size of `CMSG_SIGNER_INFO`.
        let probed = unsafe {
            CryptMsgGetParam(
                msg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                std::ptr::null_mut(),
                &raw mut signer_info_size,
            )
        };
        if probed == 0 || signer_info_size < std::mem::size_of::<CMSG_SIGNER_INFO>() as u32 {
            return None;
        }

        let words = (signer_info_size as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        // SAFETY: `buf` is 8-byte aligned and holds at least `signer_info_size` bytes.
        let fetched = unsafe {
            CryptMsgGetParam(
                msg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                buf.as_mut_ptr().cast::<c_void>(),
                &raw mut signer_info_size,
            )
        };
        if fetched == 0 {
            return None;
        }

        // SAFETY: `buf` is 8-byte aligned and holds a valid `CMSG_SIGNER_INFO` populated by `CryptMsgGetParam`.
        let signer_info = unsafe { &*buf.as_ptr().cast::<CMSG_SIGNER_INFO>() };
        // SAFETY: `CERT_INFO` is zero-initialized and populated with issuer + serial number.
        let mut cert_info: CERT_INFO = unsafe { std::mem::zeroed() };
        cert_info.Issuer = signer_info.Issuer;
        cert_info.SerialNumber = signer_info.SerialNumber;

        // SAFETY: Finds the signing leaf certificate in `store`.
        let cert_ctx: *const CERT_CONTEXT = unsafe {
            CertFindCertificateInStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SUBJECT_CERT,
                (&raw const cert_info).cast::<c_void>(),
                std::ptr::null(),
            )
        };
        if cert_ctx.is_null() {
            return None;
        }

        let mut name_buf = [0u16; 256];
        // SAFETY: Extracts simple display name into `name_buf`.
        let chars = unsafe {
            CertGetNameStringW(
                cert_ctx,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                std::ptr::null_mut(),
                name_buf.as_mut_ptr(),
                name_buf.len() as u32,
            )
        };
        // SAFETY: Always free certificate context returned by `CertFindCertificateInStore`.
        unsafe {
            CertFreeCertificateContext(cert_ctx);
        }

        if chars <= 1 {
            return None;
        }
        let used = ((chars - 1) as usize).min(name_buf.len());
        let decoded = OsString::from_wide(&name_buf[..used])
            .to_string_lossy()
            .trim()
            .to_string();
        if decoded.is_empty() {
            None
        } else {
            Some(decoded)
        }
    })();

    // SAFETY: Release CryptoAPI handles acquired from `CryptQueryObject`.
    unsafe {
        CertCloseStore(store, 0);
        CryptMsgClose(msg);
    }

    name
}

const fn map_wintrust_status(code: i32) -> SignatureStatus {
    match code {
        0 => SignatureStatus::SignedTrusted,
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            SignatureStatus::Unsigned
        }
        CERT_E_UNTRUSTEDROOT
        | CERT_E_EXPIRED
        | CERT_E_CHAINING
        | TRUST_E_SUBJECT_NOT_TRUSTED
        | CERT_E_CN_NO_MATCH => SignatureStatus::SignedUntrusted,
        // Fail closed on TRUST_E_BAD_DIGEST (0x80096010), CERT_E_REVOKED (0x800B010C),
        // TRUST_E_EXPLICIT_DISTRUST (0x800B0111), CRYPT_E_SECURITY_SETTINGS (0x80092026),
        // and any other non-zero verification failure.
        _ => SignatureStatus::Invalid,
    }
}
