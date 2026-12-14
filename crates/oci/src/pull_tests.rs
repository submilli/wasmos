//! Pulls: whiteouts across layers, every size cap checked before or while downloading, pulls
//! of one image into one store at once, and layers downloaded a few at a time
//! (`docs/arch.md` §13.6).

#![allow(clippy::panic)]

use std::io::{Cursor, Read};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::vfs::{ProcView, Vfs};

use crate::test_support::{digest_of, files_in, scratch, tar_of, TestImage, REF, REPO};
use crate::transport::{HttpRequest, HttpResponse, MockTransport, RegistryTransport};
use crate::{ImageLimits, ImageStore};

fn pull(
    store: &ImageStore,
    mock: &dyn RegistryTransport,
) -> Result<crate::StoredImageInfo, String> {
    store.pull_with_transport(REF, mock, &mut |_| {})
}

#[test]
fn pulls_multi_layer_oci_image_with_whiteouts() {
    let image = TestImage::new(vec![
        tar_of(&[("a.txt", b"layer1\n"), ("gone.txt", b"delete_me\n")]),
        tar_of(&[(".wh.gone.txt", b""), ("b.txt", b"layer2\n")]),
    ]);
    let mock = MockTransport::new();
    image.serve(&mock);
    let dir = scratch("pull-whiteouts");
    let store = ImageStore::new(&dir);
    let mut lines = Vec::new();
    let pulled = store.pull_with_transport(REF, &mock, &mut |l| lines.push(l.to_string()));
    assert!(pulled.is_ok(), "pull failed: {pulled:?}");
    assert!(
        lines.iter().filter(|l| l.contains("Pull complete")).count() == 2,
        "{lines:?}"
    );

    let (base_img, _, _) = store.load(REF).unwrap_or_else(|e| panic!("load: {e}"));
    let vfs = Vfs::from_base_image(&base_img, MemoryBudget::new(16 << 20));
    let view = ProcView::idle(1, 16 << 20, wasmos_kernel::state::DEFAULT_PIDS_MAX);
    assert_eq!(
        vfs.read_all("/a.txt", &view).ok().as_deref(),
        Some(b"layer1\n".as_slice())
    );
    assert_eq!(
        vfs.read_all("/b.txt", &view).ok().as_deref(),
        Some(b"layer2\n".as_slice())
    );
    assert!(
        vfs.read_all("/gone.txt", &view).is_err(),
        "whiteout must remove /gone.txt"
    );

    // A second pull finds the layers in the store and requests none of them.
    let before = mock.recorded_requests().len();
    assert!(pull(&store, &mock).is_ok());
    let again: Vec<HttpRequest> = mock.recorded_requests().split_off(before);
    assert!(
        again
            .iter()
            .all(|r| r.url != image.layer_url(0) && r.url != image.layer_url(1)),
        "{again:?}"
    );
    assert_eq!(files_in(&dir, "ingest"), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_layer_on_disk_that_does_not_match_its_digest_does_not_load() {
    let image = TestImage::new(vec![tar_of(&[("a", b"a")])]);
    let mock = MockTransport::new();
    image.serve(&mock);
    let dir = scratch("pull-corrupt");
    let store = ImageStore::new(&dir);
    assert!(pull(&store, &mock).is_ok());
    let layer = dir.join("blobs/sha256").join(
        digest_of(image.layers.first().map_or(&[][..], Vec::as_slice)).replacen("sha256:", "", 1),
    );
    let mut bytes = std::fs::read(&layer).unwrap_or_default();
    if let Some(last) = bytes.last_mut() {
        *last ^= 1;
    }
    assert!(std::fs::write(&layer, &bytes).is_ok());
    let err = store.load(REF).err().unwrap_or_default();
    assert!(err.contains("digest mismatch"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sizes_past_the_limits_are_refused_before_any_layer_is_requested() {
    let layers = || {
        vec![
            tar_of(&[("a", &[1_u8; 3000])]),
            tar_of(&[("b", &[2_u8; 3000])]),
        ]
    };
    let small = ImageLimits {
        max_layer_bytes: 4096,
        max_image_bytes: 6000,
        max_layers: 2,
        ..ImageLimits::default()
    };
    let cases: [(TestImage, &str); 4] = [
        (
            TestImage::with_sizes(layers(), &[Some(4097), Some(10)]),
            "max_layer_bytes",
        ),
        (
            TestImage::with_sizes(layers(), &[Some(4096), Some(4096)]),
            "max_image_bytes",
        ),
        (
            TestImage::with_sizes(layers(), &[None, Some(10)]),
            "no `size`",
        ),
        (
            TestImage::new(vec![tar_of(&[]), tar_of(&[]), tar_of(&[])]),
            "max_layers",
        ),
    ];
    for (idx, (image, expected)) in cases.into_iter().enumerate() {
        let mock = MockTransport::new();
        image.serve(&mock);
        let dir = scratch(&format!("pull-caps-{idx}"));
        let store = ImageStore::with_limits(&dir, small);
        let err = pull(&store, &mock).err().unwrap_or_default();
        assert!(err.contains(expected), "case {idx}: {err}");
        let blob_gets = mock
            .recorded_requests()
            .iter()
            .filter(|r| r.url.contains("/blobs/"))
            .count();
        assert_eq!(blob_gets, 1, "case {idx}: only the config is requested");
        assert!(!store.has_reference(REF));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_body_that_differs_from_its_descriptor_is_not_stored() {
    let layers = vec![tar_of(&[("a", &[1_u8; 3000])])];
    let len = u64::try_from(layers.first().map_or(0, Vec::len)).unwrap_or(0);
    for (size, expected) in [
        (len.saturating_sub(512), "longer"),
        (len.saturating_add(512), "shorter"),
    ] {
        let image = TestImage::with_sizes(layers.clone(), &[Some(size)]);
        let mock = MockTransport::new();
        image.serve(&mock);
        let dir = scratch(&format!("pull-size-{size}"));
        let store = ImageStore::new(&dir);
        let err = pull(&store, &mock).err().unwrap_or_default();
        assert!(err.contains(expected), "{err}");
        assert_eq!(files_in(&dir, "blobs/sha256"), 0, "nothing is stored");
        assert_eq!(files_in(&dir, "ingest"), 0, "the staged file is removed");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_manifest_past_the_document_limit_is_refused() {
    let image = TestImage::new(vec![tar_of(&[("a", b"a")])]);
    let mock = MockTransport::new();
    image.serve(&mock);
    let dir = scratch("pull-doc");
    let limits = ImageLimits {
        max_document_bytes: 64,
        ..ImageLimits::default()
    };
    let err = pull(&ImageStore::with_limits(&dir, limits), &mock)
        .err()
        .unwrap_or_default();
    assert!(err.contains("max_document_bytes"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pulls_of_one_image_at_once_download_each_layer_once() {
    let layers: Vec<Vec<u8>> = (0..4_u8)
        .map(|i| tar_of(&[(&format!("f{i}"), &vec![i; 200_000])]))
        .collect();
    let image = TestImage::new(layers);
    let mock = MockTransport::new();
    image.serve(&mock);
    let dir = scratch("pull-concurrent");
    let results: Vec<Result<_, String>> = thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| pull(&ImageStore::new(&dir), &mock).map(|info| info.manifest_digest))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err("panicked".to_string())))
            .collect()
    });
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    let requests = mock.recorded_requests();
    for idx in 0..4 {
        let url = image.layer_url(idx);
        assert_eq!(
            requests.iter().filter(|r| r.url == url).count(),
            1,
            "layer {idx} is downloaded once"
        );
    }
    assert_eq!(files_in(&dir, "ingest"), 0);
    assert_eq!(files_in(&dir, "locks"), 0);
    let (base, _, _) = ImageStore::new(&dir)
        .load(REF)
        .unwrap_or_else(|e| panic!("load: {e}"));
    assert_eq!(base.read_file("/f3").map(<[u8]>::len), Some(200_000));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Holds each layer body's first read until `want` bodies are being read at once, or a
/// while has passed, and records the most that were.
#[derive(Default)]
struct Gate {
    state: Mutex<(usize, usize)>,
    changed: Condvar,
}

struct GatedBody {
    inner: Cursor<Vec<u8>>,
    gate: Arc<Gate>,
    want: usize,
    entered: bool,
}

impl Read for GatedBody {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if !self.entered {
            self.entered = true;
            let mut st = self
                .gate
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            st.0 = st.0.saturating_add(1);
            st.1 = st.1.max(st.0);
            self.gate.changed.notify_all();
            let _ = self
                .gate
                .changed
                .wait_timeout_while(st, Duration::from_millis(200), |st| st.0 < self.want);
        }
        self.inner.read(buf)
    }
}

impl Drop for GatedBody {
    fn drop(&mut self) {
        if self.entered {
            let mut st = self
                .gate
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            st.0 = st.0.saturating_sub(1);
        }
    }
}

struct GatedTransport {
    mock: MockTransport,
    gate: Arc<Gate>,
    want: usize,
}

impl RegistryTransport for GatedTransport {
    fn get(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
        let resp = self.mock.get(req)?;
        if !req.url.starts_with(&format!("{REPO}/blobs/")) || resp.content_type.contains("config") {
            return Ok(resp);
        }
        let mut bytes = Vec::new();
        let mut body = resp.body;
        body.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        let gated = GatedBody {
            inner: Cursor::new(bytes),
            gate: Arc::clone(&self.gate),
            want: self.want,
            entered: false,
        };
        Ok(HttpResponse {
            status: resp.status,
            content_type: resp.content_type,
            www_authenticate: None,
            body: Box::new(gated),
        })
    }
}

#[test]
fn layers_download_as_many_at_once_as_the_limit_says() {
    for parallel in [1, 3] {
        let layers: Vec<Vec<u8>> = (0..6_u8)
            .map(|i| tar_of(&[(&format!("f{i}"), &[i; 100])]))
            .collect();
        let image = TestImage::new(layers);
        let transport = GatedTransport {
            mock: MockTransport::new(),
            gate: Arc::default(),
            want: 3,
        };
        image.serve(&transport.mock);
        let dir = scratch(&format!("pull-parallel-{parallel}"));
        let limits = ImageLimits {
            parallel_downloads: parallel,
            ..ImageLimits::default()
        };
        assert!(pull(&ImageStore::with_limits(&dir, limits), &transport).is_ok());
        let most = transport
            .gate
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1;
        assert_eq!(most, parallel, "at most {parallel} layers at once");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
