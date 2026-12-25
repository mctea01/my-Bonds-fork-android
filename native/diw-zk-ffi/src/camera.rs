//! Cameras on computers for the desktop wallet's QR Code and machine readable zone scans (nokhwa: V4L2 on Linux,
//! Media Foundation on Windows, AVFoundation on macOS). A worker thread owns the camera, since some backends must
//! stay on the thread that opened them, and keeps only the newest frame; the Kotlin side takes frames as RGBA.
//! Phones keep their own camera stacks; on Android and iOS `camera_list` is empty and `camera_open` reports
//! `platform`.
//!
//! Errors: `Unsupported` with `platform`, `no_camera` or `permission`; `ResourceExhausted` with `timeout`;
//! otherwise `InvalidInput` with `camera: <detail>`.

use crate::ZkError;
use std::sync::Arc;

/// One camera of the computer.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CameraInfo {
    pub index: u32,
    pub name: String,
}

/// One frame: `rgba` holds `width` x `height` pixels, four bytes each, row by row from the top left.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CameraFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// An open camera, streaming until closed.
#[derive(uniffi::Object)]
pub struct CameraStream {
    inner: imp::Inner,
}

/// The computer's cameras; empty when it has none or the platform keeps its own camera stack.
#[uniffi::export]
pub fn camera_list() -> Vec<CameraInfo> {
    imp::list()
}

/// Opens camera `index` at the format closest to `width` x `height`.
#[uniffi::export]
pub fn camera_open(index: u32, width: u32, height: u32) -> Result<Arc<CameraStream>, ZkError> {
    Ok(Arc::new(CameraStream { inner: imp::Inner::open(index, width, height)? }))
}

#[uniffi::export]
impl CameraStream {
    /// The next frame not handed out yet, waiting at most `timeout_ms`.
    pub fn frame(&self, timeout_ms: u32) -> Result<CameraFrame, ZkError> {
        self.inner.frame(timeout_ms)
    }

    /// Stops the stream and releases the camera; later calls to `frame` fail.
    pub fn stop(&self) {
        self.inner.close()
    }
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
fn invalid(detail: impl std::fmt::Display) -> ZkError {
    ZkError::InvalidInput { reason: format!("camera: {detail}") }
}

/// A frame in the camera's own format as RGBA.
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
fn to_rgba(format: Format, width: u32, height: u32, data: &[u8]) -> Result<CameraFrame, ZkError> {
    let pixels = width as usize * height as usize;
    let mut rgba = vec![255u8; pixels * 4];
    match format {
        Format::Mjpeg => {
            use zune_jpeg::zune_core::bytestream::ZCursor;
            use zune_jpeg::zune_core::colorspace::ColorSpace;
            use zune_jpeg::zune_core::options::DecoderOptions;
            let options = DecoderOptions::default()
                .jpeg_set_out_colorspace(ColorSpace::RGBA)
                .set_max_width(8192)
                .set_max_height(8192);
            let mut decoder = zune_jpeg::JpegDecoder::new_with_options(ZCursor::new(data), options);
            let decoded = decoder.decode().map_err(invalid)?;
            let (w, h) = decoder.output_dimensions().ok_or_else(|| invalid("jpeg"))?;
            if decoded.len() != w * h * 4 {
                return Err(invalid("jpeg"));
            }
            return Ok(CameraFrame { width: w as u32, height: h as u32, rgba: decoded });
        }
        Format::Yuyv => {
            if data.len() < pixels * 2 || width % 2 != 0 {
                return Err(invalid("yuyv"));
            }
            for (pair, out) in data[..pixels * 2].chunks_exact(4).zip(rgba.chunks_exact_mut(8)) {
                let (u, v) = (pair[1], pair[3]);
                put_yuv(&mut out[..4], pair[0], u, v);
                put_yuv(&mut out[4..], pair[2], u, v);
            }
        }
        Format::Nv12 => {
            let (w, h) = (width as usize, height as usize);
            if data.len() < pixels + pixels / 2 || w % 2 != 0 || h % 2 != 0 {
                return Err(invalid("nv12"));
            }
            let (luma, chroma) = data.split_at(pixels);
            for y in 0..h {
                for x in 0..w {
                    let c = (y / 2) * w + (x / 2) * 2;
                    let i = y * w + x;
                    put_yuv(&mut rgba[i * 4..i * 4 + 4], luma[i], chroma[c], chroma[c + 1]);
                }
            }
        }
        Format::Gray => {
            if data.len() < pixels {
                return Err(invalid("gray"));
            }
            for (g, out) in data.iter().zip(rgba.chunks_exact_mut(4)) {
                out[..3].fill(*g);
            }
        }
        Format::Rgb | Format::Bgr => {
            if data.len() < pixels * 3 {
                return Err(invalid("rgb"));
            }
            let bgr = matches!(format, Format::Bgr);
            for (p, out) in data.chunks_exact(3).zip(rgba.chunks_exact_mut(4)) {
                if bgr {
                    out[..3].copy_from_slice(&[p[2], p[1], p[0]]);
                } else {
                    out[..3].copy_from_slice(p);
                }
            }
        }
    }
    Ok(CameraFrame { width, height, rgba })
}

/// BT.601 limited range, as webcams send it.
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
fn put_yuv(out: &mut [u8], y: u8, u: u8, v: u8) {
    let c = (y as i32 - 16).max(0) * 298;
    let d = u as i32 - 128;
    let e = v as i32 - 128;
    let clamp = |x: i32| ((x + 128) >> 8).clamp(0, 255) as u8;
    out[0] = clamp(c + 409 * e);
    out[1] = clamp(c - 100 * d - 208 * e);
    out[2] = clamp(c + 516 * d);
    out[3] = 255;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
enum Format {
    Mjpeg,
    Yuyv,
    Nv12,
    Gray,
    Rgb,
    Bgr,
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
mod imp {
    use super::{invalid, to_rgba, CameraFrame, CameraInfo, Format};
    use crate::ZkError;
    use nokhwa::utils::{ApiBackend, CameraFormat, CameraIndex, FrameFormat, RequestedFormat, RequestedFormatType, Resolution};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Condvar, Mutex};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    const FORMATS: [FrameFormat; 6] =
        [FrameFormat::MJPEG, FrameFormat::YUYV, FrameFormat::NV12, FrameFormat::GRAY, FrameFormat::RAWRGB, FrameFormat::RAWBGR];

    /// The newest raw frame and whether the stream has ended (with its error, if any).
    #[derive(Default)]
    struct Slot {
        frame: Option<(Format, u32, u32, Vec<u8>)>,
        ended: Option<String>,
    }

    pub struct Inner {
        shared: Arc<(Mutex<Slot>, Condvar)>,
        stop: Arc<AtomicBool>,
        worker: Mutex<Option<JoinHandle<()>>>,
    }

    /// macOS asks the user once; the answer comes back on another thread.
    #[cfg(target_os = "macos")]
    fn authorize() -> Result<(), ZkError> {
        if nokhwa::nokhwa_check() {
            return Ok(());
        }
        let (tx, rx) = mpsc::channel();
        nokhwa::nokhwa_initialize(move |granted| {
            let _ = tx.send(granted);
        });
        match rx.recv_timeout(Duration::from_secs(120)) {
            Ok(true) => Ok(()),
            _ => Err(ZkError::Unsupported { reason: "permission".into() }),
        }
    }

    #[cfg(target_os = "windows")]
    fn authorize() -> Result<(), ZkError> {
        if media_foundation() { Ok(()) } else { Err(ZkError::Unsupported { reason: "platform".into() }) }
    }

    #[cfg(target_os = "linux")]
    fn authorize() -> Result<(), ZkError> {
        Ok(())
    }

    /// Whether the Media Foundation DLLs the library delay-loads (see build.rs) are there: Windows N editions lack
    /// them until the Media Feature Pack is installed, and a call into a missing delay-loaded DLL would abort.
    #[cfg(target_os = "windows")]
    fn media_foundation() -> bool {
        use std::sync::OnceLock;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn LoadLibraryExW(name: *const u16, file: *mut core::ffi::c_void, flags: u32) -> *mut core::ffi::c_void;
        }
        const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x800;
        static PRESENT: OnceLock<bool> = OnceLock::new();
        *PRESENT.get_or_init(|| {
            ["mf.dll", "mfplat.dll", "mfreadwrite.dll"].iter().all(|dll| {
                let wide: Vec<u16> = dll.encode_utf16().chain(Some(0)).collect();
                // Kept loaded: the delay-load helper finds the module already in the process.
                !unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) }.is_null()
            })
        })
    }

    pub fn list() -> Vec<CameraInfo> {
        #[cfg(target_os = "windows")]
        if !media_foundation() {
            return Vec::new();
        }
        #[cfg(target_os = "macos")]
        if !nokhwa::nokhwa_check() {
            // Listing needs no permission on macOS 14 and later, but AVFoundation is only set up after the request;
            // the scan asks when it opens.
            return vec![CameraInfo { index: 0, name: String::new() }];
        }
        nokhwa::query(ApiBackend::Auto)
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(i, c)| CameraInfo {
                index: match c.index() {
                    CameraIndex::Index(n) => *n,
                    CameraIndex::String(_) => i as u32,
                },
                name: c.human_name(),
            })
            .collect()
    }

    fn format_of(f: FrameFormat) -> Format {
        match f {
            FrameFormat::MJPEG => Format::Mjpeg,
            FrameFormat::YUYV => Format::Yuyv,
            FrameFormat::NV12 => Format::Nv12,
            FrameFormat::GRAY => Format::Gray,
            FrameFormat::RAWRGB => Format::Rgb,
            FrameFormat::RAWBGR => Format::Bgr,
        }
    }

    fn opening(e: nokhwa::NokhwaError) -> ZkError {
        let text = e.to_string();
        let lower = text.to_lowercase();
        if lower.contains("permission") || lower.contains("denied") || lower.contains("authoriz") {
            ZkError::Unsupported { reason: "permission".into() }
        } else if lower.contains("no such") || lower.contains("not found") || lower.contains("could not find") {
            ZkError::Unsupported { reason: "no_camera".into() }
        } else {
            invalid(text)
        }
    }

    impl Inner {
        pub fn open(index: u32, width: u32, height: u32) -> Result<Self, ZkError> {
            authorize()?;
            let shared = Arc::new((Mutex::new(Slot::default()), Condvar::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let (ready_tx, ready_rx) = mpsc::channel::<Result<(), ZkError>>();
            let (slot, flag) = (shared.clone(), stop.clone());
            let worker = std::thread::Builder::new()
                .name("diw-camera".into())
                .spawn(move || {
                    let wanted = CameraFormat::new(Resolution::new(width, height), FrameFormat::MJPEG, 30);
                    let request = RequestedFormat::with_formats(RequestedFormatType::Closest(wanted), &FORMATS);
                    let mut camera = match nokhwa::Camera::new(CameraIndex::Index(index), request).and_then(|mut c| {
                        c.open_stream()?;
                        Ok(c)
                    }) {
                        Ok(c) => c,
                        Err(e) => {
                            let _ = ready_tx.send(Err(opening(e)));
                            return;
                        }
                    };
                    let _ = ready_tx.send(Ok(()));
                    let (lock, signal) = &*slot;
                    let mut failures = 0;
                    while !flag.load(Ordering::Acquire) {
                        match camera.frame() {
                            Ok(buffer) => {
                                failures = 0;
                                let r = buffer.resolution();
                                let raw = (format_of(buffer.source_frame_format()), r.width(), r.height(), buffer.buffer().to_vec());
                                lock.lock().unwrap_or_else(|p| p.into_inner()).frame = Some(raw);
                                signal.notify_all();
                            }
                            Err(e) => {
                                failures += 1;
                                if failures >= 30 {
                                    lock.lock().unwrap_or_else(|p| p.into_inner()).ended = Some(e.to_string());
                                    signal.notify_all();
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(30));
                            }
                        }
                    }
                    let _ = camera.stop_stream();
                    let mut s = lock.lock().unwrap_or_else(|p| p.into_inner());
                    s.ended.get_or_insert_with(|| "closed".into());
                    signal.notify_all();
                })
                .map_err(|_| ZkError::Internal { code: 1 })?;
            match ready_rx.recv_timeout(Duration::from_secs(30)) {
                Ok(Ok(())) => Ok(Inner { shared, stop, worker: Mutex::new(Some(worker)) }),
                Ok(Err(e)) => {
                    let _ = worker.join();
                    Err(e)
                }
                Err(_) => {
                    stop.store(true, Ordering::Release);
                    Err(ZkError::ResourceExhausted { reason: "timeout".into() })
                }
            }
        }

        pub fn frame(&self, timeout_ms: u32) -> Result<CameraFrame, ZkError> {
            let (lock, signal) = &*self.shared;
            let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
            let mut slot = lock.lock().unwrap_or_else(|p| p.into_inner());
            loop {
                if let Some((format, w, h, data)) = slot.frame.take() {
                    drop(slot);
                    return to_rgba(format, w, h, &data);
                }
                if let Some(reason) = &slot.ended {
                    return Err(invalid(reason));
                }
                let now = Instant::now();
                if now >= deadline {
                    return Err(ZkError::ResourceExhausted { reason: "timeout".into() });
                }
                slot = signal.wait_timeout(slot, deadline - now).unwrap_or_else(|p| p.into_inner()).0;
            }
        }

        pub fn close(&self) {
            self.stop.store(true, Ordering::Release);
            if let Some(worker) = self.worker.lock().unwrap_or_else(|p| p.into_inner()).take() {
                let _ = worker.join();
            }
        }
    }

    impl Drop for Inner {
        fn drop(&mut self) {
            self.close();
        }
    }
}

/// Phones use their own platform cameras; this library has none for them.
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
mod imp {
    use super::{CameraFrame, CameraInfo};
    use crate::ZkError;
    use std::convert::Infallible;

    pub struct Inner(Infallible);

    pub fn list() -> Vec<CameraInfo> {
        Vec::new()
    }

    impl Inner {
        pub fn open(_: u32, _: u32, _: u32) -> Result<Self, ZkError> {
            Err(ZkError::Unsupported { reason: "platform".into() })
        }
        pub fn frame(&self, _: u32) -> Result<CameraFrame, ZkError> {
            match self.0 {}
        }
        pub fn close(&self) {
            match self.0 {}
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "windows", target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn converts_raw_formats() {
        // Two pixels of YUYV: white then black.
        let f = to_rgba(Format::Yuyv, 2, 1, &[235, 128, 16, 128]).unwrap();
        assert_eq!(f.rgba, vec![255, 255, 255, 255, 0, 0, 0, 255]);
        let f = to_rgba(Format::Bgr, 1, 1, &[1, 2, 3]).unwrap();
        assert_eq!(f.rgba, vec![3, 2, 1, 255]);
        let f = to_rgba(Format::Gray, 2, 1, &[7, 9]).unwrap();
        assert_eq!(f.rgba, vec![7, 7, 7, 255, 9, 9, 9, 255]);
        // NV12 2x2: luma then one interleaved chroma pair, neutral grey.
        let f = to_rgba(Format::Nv12, 2, 2, &[126, 126, 126, 126, 128, 128]).unwrap();
        assert!(f.rgba.chunks(4).all(|p| p[0] == p[1] && p[1] == p[2] && p[3] == 255));
        assert!(to_rgba(Format::Yuyv, 2, 2, &[0; 4]).is_err());
    }

    #[test]
    fn decodes_a_jpeg_frame() {
        // A 16x8 red baseline JPEG (Pillow, quality 90).
        let jpeg = hex::decode(
            [
            "ffd8ffe000104a46494600010100000100010000ffdb0043000302020302020303030304030304050805050404050a070706",
            "080c0a0c0c0b0a0b0b0d0e12100d0e110e0b0b1016101113141515150c0f171816141812141514ffdb004301030404050405",
            "09050509140d0b0d141414141414141414141414141414141414141414141414141414141414141414141414141414141414",
            "1414141414141414ffc00011080008001003012200021101031101ffc4001f00000105010101010101000000000000000001",
            "02030405060708090a0bffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114",
            "328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a53545556",
            "5758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5",
            "b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffc4001f010003",
            "0101010101010101010000000000000102030405060708090a0bffc400b51100020102040403040705040400010277000102",
            "031104052131061241510761711322328108144291a1b1c109233352f0156272d10a162434e125f11718191a262728292a35",
            "363738393a434445464748494a535455565758595a636465666768696a737475767778797a82838485868788898a92939495",
            "969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9ea",
            "f2f3f4f5f6f7f8f9faffda000c03010002110311003f00f04a28a2bf3f3fb80fffd9",
            ]
            .concat(),
        )
        .unwrap();
        let f = to_rgba(Format::Mjpeg, 0, 0, &jpeg).unwrap();
        assert_eq!((f.width, f.height, f.rgba.len()), (16, 8, 16 * 8 * 4));
        let p = &f.rgba[..4];
        assert!(p[0].abs_diff(200) < 8 && p[1].abs_diff(30) < 8 && p[2].abs_diff(40) < 8 && p[3] == 255, "{p:?}");
    }
}
