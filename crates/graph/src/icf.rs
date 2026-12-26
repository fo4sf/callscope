//! Exact and RIP-displacement-masked ICF (Identical Code Folding) duplicate function clustering.

use std::collections::HashMap;

use indexmap::IndexMap;
use pe64::Pe64;
use rayon::prelude::*;

use crate::decode::mask_chunk_rip_bytes;
use crate::{GraphFunction, IcfGroup, TRIVIAL_ICF_MAX_BYTES};

/// Return the concatenated RIP-displacement-masked machine-code bytes of `func` across
/// all of its chunks (primary + chained cold chunks).
pub fn mask_rip_bytes(pe: &Pe64, func: &GraphFunction) -> Vec<u8> {
    let mut out = Vec::with_capacity(func.size_bytes as usize);
    for &chunk in &func.chunks {
        if let Some(bytes) = pe.slice_rva(chunk.start, chunk.len() as usize) {
            let masked = mask_chunk_rip_bytes(
                bytes,
                pe.rva_to_va(chunk.start),
                pe.image_base,
                &func.chunks,
            );
            out.extend_from_slice(&masked);
        }
    }
    out
}

/// Extracted byte signatures (chunk-segmented exact bytes and RIP-masked bytes) for one function.
struct FuncByteSig {
    primary_rva: u32,
    byte_len: usize,
    exact_chunks: Vec<Vec<u8>>,
    masked_chunks: Vec<Vec<u8>>,
}

/// Output of [`compute_icf_groups`].
pub(crate) struct IcfClusters {
    pub exact_groups: Vec<IcfGroup>,
    pub masked_groups: Vec<IcfGroup>,
    pub exact_by_rva: HashMap<u32, usize>,
    pub masked_by_rva: HashMap<u32, usize>,
}

/// Build deterministic exact (`icf_groups`) and RIP-displacement-masked (`masked_icf_groups`)
/// duplicate function clusters, ignoring trivial stubs (`<= TRIVIAL_ICF_MAX_BYTES` = 3 bytes).
pub(crate) fn compute_icf_groups(pe: &Pe64, functions: &[GraphFunction]) -> IcfClusters {
    // Extract exact and RIP-masked chunk bytes in parallel across all non-trivial functions.
    let sigs: Vec<FuncByteSig> = functions
        .par_iter()
        .filter_map(|func| {
            let total_len = func.size_bytes as usize;
            if total_len <= TRIVIAL_ICF_MAX_BYTES {
                return None;
            }
            let mut exact_chunks = Vec::with_capacity(func.chunks.len());
            let mut masked_chunks = Vec::with_capacity(func.chunks.len());
            let mut actual_len = 0usize;
            for &chunk in &func.chunks {
                let bytes = pe.slice_rva(chunk.start, chunk.len() as usize)?;
                actual_len += bytes.len();
                exact_chunks.push(bytes.to_vec());
                masked_chunks.push(mask_chunk_rip_bytes(
                    bytes,
                    pe.rva_to_va(chunk.start),
                    pe.image_base,
                    &func.chunks,
                ));
            }
            if actual_len <= TRIVIAL_ICF_MAX_BYTES {
                return None;
            }
            Some(FuncByteSig {
                primary_rva: func.primary_rva,
                byte_len: actual_len,
                exact_chunks,
                masked_chunks,
            })
        })
        .collect();

    let mut exact_buckets: IndexMap<Vec<Vec<u8>>, (usize, Vec<u32>)> = IndexMap::new();
    let mut masked_buckets: IndexMap<Vec<Vec<u8>>, (usize, Vec<u32>)> = IndexMap::new();

    for sig in sigs {
        exact_buckets
            .entry(sig.exact_chunks)
            .or_insert_with(|| (sig.byte_len, Vec::new()))
            .1
            .push(sig.primary_rva);
        masked_buckets
            .entry(sig.masked_chunks)
            .or_insert_with(|| (sig.byte_len, Vec::new()))
            .1
            .push(sig.primary_rva);
    }

    let (exact_groups, exact_by_rva) = finalize_buckets(exact_buckets, false);
    let (masked_groups, masked_by_rva) = finalize_buckets(masked_buckets, true);

    IcfClusters {
        exact_groups,
        masked_groups,
        exact_by_rva,
        masked_by_rva,
    }
}

fn finalize_buckets(
    buckets: IndexMap<Vec<Vec<u8>>, (usize, Vec<u32>)>,
    masked: bool,
) -> (Vec<IcfGroup>, HashMap<u32, usize>) {
    let mut raw_groups: Vec<(usize, Vec<u32>)> = buckets
        .into_values()
        .filter_map(|(byte_len, mut rvas)| {
            if rvas.len() < 2 {
                return None;
            }
            rvas.sort_unstable();
            rvas.dedup();
            if rvas.len() < 2 {
                return None;
            }
            Some((byte_len, rvas))
        })
        .collect();

    raw_groups.sort_unstable_by(|a, b| a.1[0].cmp(&b.1[0]).then_with(|| a.0.cmp(&b.0)));

    let mut groups = Vec::with_capacity(raw_groups.len());
    let mut rva_to_group = HashMap::new();

    for (id, (byte_len, rvas)) in raw_groups.into_iter().enumerate() {
        for &rva in &rvas {
            rva_to_group.insert(rva, id);
        }
        groups.push(IcfGroup {
            id,
            rvas,
            byte_len,
            masked,
        });
    }

    (groups, rva_to_group)
}
