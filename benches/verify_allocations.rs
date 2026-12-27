// Copyright (c) 2026 Federico G. Schwindt
// SPDX-License-Identifier: MIT

//! Counts requested heap bytes on the benchmark thread, not allocator overhead or RSS.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;

mod support;

use support::workloads::{Workload, each_case};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Heap {
    allocations: usize,
    reallocations: usize,
    peak: usize,
    live: Option<usize>,
}

impl Heap {
    fn resize(&mut self, old: usize, new: usize) {
        self.live = self
            .live
            .and_then(|live| live.checked_sub(old)?.checked_add(new));
        if let Some(live) = self.live {
            self.peak = self.peak.max(live);
        }
    }
}

thread_local! {
    static HEAP: Cell<Option<Heap>> = const { Cell::new(None) };
}

fn track(update: impl FnOnce(&mut Heap)) {
    let _ = HEAP.try_with(|cell| {
        if let Some(mut heap) = cell.get() {
            update(&mut heap);
            cell.set(Some(heap));
        }
    });
}

struct MeasuredAllocator;

#[global_allocator]
static ALLOCATOR: MeasuredAllocator = MeasuredAllocator;

// SAFETY: Allocation operations forward their arguments and results unchanged to System.
unsafe impl GlobalAlloc for MeasuredAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid layout as required by GlobalAlloc.
        let ptr = unsafe { System.alloc(layout) };
        allocated(ptr, layout.size());
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid layout as required by GlobalAlloc.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        allocated(ptr, layout.size());
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: The caller supplies the System allocation, its layout, and a valid new size.
        let ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !ptr.is_null() {
            track(|heap| {
                heap.reallocations = heap.reallocations.saturating_add(1);
                heap.resize(layout.size(), new_size);
            });
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        track(|heap| heap.resize(layout.size(), 0));
        // SAFETY: The caller supplies the System allocation and its original layout.
        unsafe { System.dealloc(ptr, layout) };
    }
}

fn allocated(ptr: *mut u8, size: usize) {
    if !ptr.is_null() {
        track(|heap| {
            heap.allocations = heap.allocations.saturating_add(1);
            heap.resize(0, size);
        });
    }
}

fn measure(workload: &Workload<'_>) -> Heap {
    HEAP.set(Some(Heap {
        live: Some(0),
        ..Heap::default()
    }));
    drop(black_box(workload.run()));
    let heap = HEAP.take().unwrap();
    assert_eq!(
        heap.live,
        Some(0),
        "unbalanced allocations in the measured scope"
    );
    heap
}

fn main() -> Result<(), String> {
    // `cargo test --all-targets` forwards test filters, not workload names.
    let report = std::env::args_os()
        .skip(1)
        .any(|arg| arg == "--bench" || arg == "--list");
    if !report {
        each_case(|_, workload| {
            measure(workload);
        });
        return Ok(());
    }

    let mut filter = None;
    let mut exact = false;
    let mut list = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--bench" | "--test" => {}
            "--exact" => exact = true,
            "--list" => list = true,
            flag if flag.starts_with('-') => return Err(format!("unknown option: {flag}")),
            _ if filter.is_none() => filter = Some(arg),
            _ => return Err("expected at most one case-name filter".into()),
        }
    }

    // Cargo forwards the same filter to every benchmark binary.
    let mut printed_header = false;
    each_case(|name, workload| {
        let selected = match filter.as_deref() {
            None => true,
            Some(filter) if exact => name == filter,
            Some(filter) => name.contains(filter),
        };
        if !selected {
            return;
        }
        if list {
            println!("{name}: benchmark");
        } else {
            if !printed_header {
                println!("case,allocations,reallocations,peak_live_bytes");
                printed_header = true;
            }
            let Heap {
                allocations,
                reallocations,
                peak,
                ..
            } = measure(workload);
            println!("{name},{allocations},{reallocations},{peak}");
        }
    });
    Ok(())
}
