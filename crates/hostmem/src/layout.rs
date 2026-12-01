//! Reservation geometry and every range check, as pure checked arithmetic.
//!
//! One host mapping holds, in order:
//!
//! ```text
//! | permission table | guard before | data (`size` bytes) | guard after |
//! 0                  table_bytes    data_offset           data_offset + size        total
//! ```
//!
//! The table is the only part that is accessible from the start. Offsets taken by the public API
//! are relative to the start of the data range, never to the mapping.

use std::ops::Range;

use crate::error::HostMemError;

/// Geometry of a reservation to create.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservationSpec {
    /// Bytes of address space in the data range. A non-zero multiple of `page_size`.
    pub size: usize,
    /// Granule of every commit, protect and decommit, and of the permission table. A power of
    /// two no smaller than the host page size (64 KiB for a guest address space).
    pub page_size: usize,
    /// Bytes kept inaccessible below the data range. Rounded up to the host page size.
    pub guard_before: usize,
    /// Bytes kept inaccessible above the data range. Rounded up to the host page size.
    pub guard_after: usize,
}

/// Validated geometry of one mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Layout {
    pub(crate) size: usize,
    pub(crate) page_size: usize,
    page_shift: u32,
    pub(crate) page_count: usize,
    pub(crate) table_bytes: usize,
    pub(crate) guard_before: usize,
    pub(crate) guard_after: usize,
    pub(crate) data_offset: usize,
    pub(crate) total: usize,
}

/// `value` rounded up to a multiple of the power of two `align`, or `None` on overflow.
pub(crate) fn round_up(value: usize, align: usize) -> Option<usize> {
    let mask = align.wrapping_sub(1);
    value.checked_add(mask).map(|v| v & !mask)
}

/// Whether `value` is a multiple of the power of two `align`.
pub(crate) const fn is_aligned(value: usize, align: usize) -> bool {
    value & align.wrapping_sub(1) == 0
}

impl Layout {
    /// Validates `spec` against the host page size.
    pub(crate) fn new(spec: &ReservationSpec, host_page: usize) -> Result<Self, HostMemError> {
        if !host_page.is_power_of_two() {
            return Err(HostMemError::InvalidSpec("host page size is not a power of two"));
        }
        if !spec.page_size.is_power_of_two() {
            return Err(HostMemError::InvalidSpec("page size is not a power of two"));
        }
        if spec.page_size < host_page {
            return Err(HostMemError::InvalidSpec("page size is smaller than the host page"));
        }
        if spec.size == 0 {
            return Err(HostMemError::InvalidSpec("size is zero"));
        }
        if !is_aligned(spec.size, spec.page_size) {
            return Err(HostMemError::InvalidSpec("size is not a multiple of the page size"));
        }
        let page_shift = spec.page_size.trailing_zeros();
        let page_count = spec.size.wrapping_shr(page_shift);
        let overflow = HostMemError::InvalidSpec("reservation does not fit the address space");
        let Some(table_bytes) = round_up(page_count, host_page) else {
            return Err(overflow);
        };
        let (Some(guard_before), Some(guard_after)) = (
            round_up(spec.guard_before, host_page),
            round_up(spec.guard_after, host_page),
        ) else {
            return Err(overflow);
        };
        let Some(data_offset) = table_bytes.checked_add(guard_before) else {
            return Err(overflow);
        };
        let total = data_offset
            .checked_add(spec.size)
            .and_then(|v| v.checked_add(guard_after));
        // A single allocation may not exceed `isize::MAX` bytes.
        let Some(total) = total.filter(|&t| isize::try_from(t).is_ok()) else {
            return Err(overflow);
        };
        Ok(Self {
            size: spec.size,
            page_size: spec.page_size,
            page_shift,
            page_count,
            table_bytes,
            guard_before,
            guard_after,
            data_offset,
            total,
        })
    }

    /// Index of the page containing data offset `offset`.
    pub(crate) const fn page_of(&self, offset: usize) -> usize {
        offset.wrapping_shr(self.page_shift)
    }

    /// Data offset of the first byte of page `page`. Saturates rather than wrapping; callers
    /// pass indices below `page_count`, for which the result is exact.
    pub(crate) const fn offset_of(&self, page: usize) -> usize {
        page.saturating_mul(self.page_size)
    }

    /// Checks a page-aligned range and returns the page indices it covers.
    ///
    /// A zero-length range at an aligned offset inside (or at the end of) the reservation is
    /// valid and covers no page.
    pub(crate) fn page_range(&self, offset: usize, len: usize) -> Result<Range<usize>, HostMemError> {
        if !is_aligned(offset, self.page_size) || !is_aligned(len, self.page_size) {
            return Err(HostMemError::Unaligned {
                offset,
                len,
                page_size: self.page_size,
            });
        }
        let end = self.end_of(offset, len)?;
        Ok(self.page_of(offset)..self.page_of(end))
    }

    /// Checks an arbitrary byte range and returns the page indices it touches.
    pub(crate) fn touched_pages(&self, offset: usize, len: usize) -> Result<Range<usize>, HostMemError> {
        let end = self.end_of(offset, len)?;
        if len == 0 {
            return Ok(0..0);
        }
        let last = self.page_of(end.wrapping_sub(1));
        Ok(self.page_of(offset)..last.saturating_add(1))
    }

    /// Mapping offset of data offset `offset`. Exact for any offset inside the data range.
    pub(crate) const fn mapping_offset(&self, offset: usize) -> usize {
        self.data_offset.saturating_add(offset)
    }

    fn end_of(&self, offset: usize, len: usize) -> Result<usize, HostMemError> {
        match offset.checked_add(len) {
            Some(end) if end <= self.size => Ok(end),
            _ => Err(HostMemError::OutOfRange {
                offset,
                len,
                size: self.size,
            }),
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    const HOST_PAGE: usize = 4096;
    const PAGE: usize = 65_536;

    fn spec(size: usize) -> ReservationSpec {
        ReservationSpec {
            size,
            page_size: PAGE,
            guard_before: 0,
            guard_after: 0,
        }
    }

    fn layout(pages: usize) -> Layout {
        Layout::new(&spec(pages * PAGE), HOST_PAGE)
            .unwrap_or_else(|e| panic!("layout must be valid: {e}"))
    }

    fn invalid(spec: &ReservationSpec, host_page: usize) -> &'static str {
        match Layout::new(spec, host_page) {
            Err(HostMemError::InvalidSpec(why)) => why,
            other => panic!("expected InvalidSpec, got {other:?}"),
        }
    }

    #[test]
    fn spec_checks_reject_every_malformed_geometry() {
        assert_eq!(invalid(&spec(PAGE), 3000), "host page size is not a power of two");
        let mut s = spec(PAGE);
        s.page_size = 0;
        assert_eq!(invalid(&s, HOST_PAGE), "page size is not a power of two");
        s.page_size = 3 * HOST_PAGE;
        assert_eq!(invalid(&s, HOST_PAGE), "page size is not a power of two");
        s.page_size = HOST_PAGE / 2;
        assert_eq!(invalid(&s, HOST_PAGE), "page size is smaller than the host page");
        assert_eq!(invalid(&spec(0), HOST_PAGE), "size is zero");
        assert_eq!(
            invalid(&spec(PAGE + HOST_PAGE), HOST_PAGE),
            "size is not a multiple of the page size"
        );
    }

    #[test]
    fn spec_checks_reject_sizes_that_overflow_the_address_space() {
        let fits = "reservation does not fit the address space";
        let huge = usize::MAX & !(PAGE - 1);
        assert_eq!(invalid(&spec(huge), HOST_PAGE), fits);
        // Larger than `isize::MAX` without wrapping `usize`.
        let over_isize = (usize::MAX / 2 + 1) & !(PAGE - 1);
        assert_eq!(invalid(&spec(over_isize), HOST_PAGE), fits);
        let mut s = spec(PAGE);
        s.guard_before = usize::MAX;
        assert_eq!(invalid(&s, HOST_PAGE), fits);
        s.guard_before = 0;
        s.guard_after = usize::MAX - HOST_PAGE;
        assert_eq!(invalid(&s, HOST_PAGE), fits);
        s.guard_after = usize::MAX & !(HOST_PAGE - 1);
        assert_eq!(invalid(&s, HOST_PAGE), fits);
    }

    #[test]
    fn geometry_places_table_guards_and_data_in_order() {
        let l = Layout::new(
            &ReservationSpec {
                size: 3 * PAGE,
                page_size: PAGE,
                guard_before: 1,
                guard_after: HOST_PAGE + 1,
            },
            HOST_PAGE,
        )
        .unwrap_or_else(|e| panic!("layout must be valid: {e}"));
        assert_eq!(l.page_count, 3);
        assert_eq!(l.table_bytes, HOST_PAGE);
        assert_eq!(l.guard_before, HOST_PAGE);
        assert_eq!(l.guard_after, 2 * HOST_PAGE);
        assert_eq!(l.data_offset, 2 * HOST_PAGE);
        assert_eq!(l.total, 2 * HOST_PAGE + 3 * PAGE + 2 * HOST_PAGE);
        assert_eq!(l.mapping_offset(PAGE), l.data_offset + PAGE);
        assert_eq!(l.offset_of(2), 2 * PAGE);
        assert_eq!(l.page_of(2 * PAGE + 17), 2);
        // A table larger than one host page still rounds to whole host pages.
        let big = layout(HOST_PAGE + 1);
        assert_eq!(big.table_bytes, 2 * HOST_PAGE);
    }

    #[test]
    fn page_range_checks_alignment_overflow_and_bounds() {
        let l = layout(4);
        assert_eq!(l.page_range(0, 4 * PAGE).ok(), Some(0..4));
        assert_eq!(l.page_range(PAGE, 2 * PAGE).ok(), Some(1..3));
        assert_eq!(l.page_range(4 * PAGE, 0).ok(), Some(4..4));
        assert_eq!(l.page_range(0, 0).ok(), Some(0..0));
        for (offset, len) in [(1, PAGE), (PAGE, 1), (HOST_PAGE, PAGE), (0, PAGE + HOST_PAGE)] {
            assert!(matches!(
                l.page_range(offset, len),
                Err(HostMemError::Unaligned { page_size: PAGE, .. })
            ));
        }
        let top = usize::MAX & !(PAGE - 1);
        for (offset, len) in [
            (0, 5 * PAGE),
            (4 * PAGE, PAGE),
            (5 * PAGE, 0),
            (3 * PAGE, 2 * PAGE),
            (PAGE, top),
            (top, PAGE),
            (top, top),
        ] {
            assert!(
                matches!(
                    l.page_range(offset, len),
                    Err(HostMemError::OutOfRange { size, .. }) if size == 4 * PAGE
                ),
                "({offset:#x}, {len:#x}) must be out of range"
            );
        }
    }

    #[test]
    fn touched_pages_checks_overflow_and_bounds_for_unaligned_ranges() {
        let l = layout(4);
        assert_eq!(l.touched_pages(0, 1).ok(), Some(0..1));
        assert_eq!(l.touched_pages(PAGE - 1, 2).ok(), Some(0..2));
        assert_eq!(l.touched_pages(PAGE, PAGE).ok(), Some(1..2));
        assert_eq!(l.touched_pages(PAGE + 1, 3 * PAGE - 1).ok(), Some(1..4));
        assert_eq!(l.touched_pages(4 * PAGE - 1, 1).ok(), Some(3..4));
        assert_eq!(l.touched_pages(4 * PAGE, 0).ok(), Some(0..0));
        assert_eq!(l.touched_pages(17, 0).ok(), Some(0..0));
        for (offset, len) in [
            (4 * PAGE, 1),
            (4 * PAGE + 1, 0),
            (4 * PAGE - 1, 2),
            (0, 4 * PAGE + 1),
            (1, usize::MAX),
            (usize::MAX, 1),
            (usize::MAX, usize::MAX),
        ] {
            assert!(
                matches!(l.touched_pages(offset, len), Err(HostMemError::OutOfRange { .. })),
                "({offset:#x}, {len:#x}) must be out of range"
            );
        }
    }

    #[test]
    fn round_up_and_is_aligned_handle_edges() {
        assert_eq!(round_up(0, HOST_PAGE), Some(0));
        assert_eq!(round_up(1, HOST_PAGE), Some(HOST_PAGE));
        assert_eq!(round_up(HOST_PAGE, HOST_PAGE), Some(HOST_PAGE));
        assert_eq!(round_up(usize::MAX, HOST_PAGE), None);
        assert!(is_aligned(0, PAGE));
        assert!(is_aligned(2 * PAGE, PAGE));
        assert!(!is_aligned(PAGE + 1, PAGE));
    }
}
