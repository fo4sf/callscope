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

/// Compact per-function 128-bit exact and RIP-masked content digests (40 bytes per function,
/// avoiding holding full copies of every function body in memory simultaneously).
struct FuncHashSig {
    func_idx: usize,
    primary_rva: u32,
    byte_len: usize,
    exact_hash: (u64, u64),
    masked_hash: (u64, u64),
}

/// Output of [`compute_icf_groups`].
pub(crate) struct IcfClusters {
    pub exact_groups: Vec<IcfGroup>,
    pub masked_groups: Vec<IcfGroup>,
    pub exact_by_rva: HashMap<u32, usize>,
    pub masked_by_rva: HashMap<u32, usize>,
}

/// Deterministic two-lane 128-bit hash state (FNV-1a lane + independent mixed-multiplier lane).
#[derive(Clone, Copy)]
struct Hash128 {
    h1: u64,
    h2: u64,
}

impl Hash128 {
    #[inline]
    fn new() -> Self {
        Self {
            h1: 0xcbf2_9ce4_8422_2325,
            h2: 0x9e37_79b9_7f4a_7c15,
        }
    }

    #[inline]
    fn write_u64(&mut self, v: u64) {
        self.write_bytes(&v.to_le_bytes());
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.h1 ^= u64::from(b);
            self.h1 = self.h1.wrapping_mul(0x0000_0100_0000_01b3);
            self.h2 = (self.h2 ^ u64::from(b)).wrapping_mul(0x94d0_49bb_1331_11eb);
            self.h2 = self.h2.rotate_left(13);
        }
    }

    #[inline]
    fn finish(self) -> (u64, u64) {
        (self.h1, self.h2)
    }
}

fn materialize_exact_chunks<'a>(pe: &'a Pe64, func: &GraphFunction) -> Option<Vec<&'a [u8]>> {
    let mut out = Vec::with_capacity(func.chunks.len());
    for &chunk in &func.chunks {
        out.push(pe.slice_rva(chunk.start, chunk.len() as usize)?);
    }
    Some(out)
}

fn materialize_masked_chunks(pe: &Pe64, func: &GraphFunction) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::with_capacity(func.chunks.len());
    for &chunk in &func.chunks {
        let bytes = pe.slice_rva(chunk.start, chunk.len() as usize)?;
        out.push(mask_chunk_rip_bytes(
            bytes,
            pe.rva_to_va(chunk.start),
            pe.image_base,
            &func.chunks,
        ));
    }
    Some(out)
}

/// Build deterministic exact (`icf_groups`) and RIP-displacement-masked (`masked_icf_groups`)
/// duplicate function clusters, ignoring trivial stubs (`<= TRIVIAL_ICF_MAX_BYTES` = 3 bytes).
pub(crate) fn compute_icf_groups_with_options(
    pe: &Pe64,
    functions: &[GraphFunction],
    sequential: bool,
) -> IcfClusters {
    let hash_one = |(func_idx, func): (usize, &GraphFunction)| -> Option<FuncHashSig> {
        let total_len = func.size_bytes as usize;
        if total_len <= TRIVIAL_ICF_MAX_BYTES {
            return None;
        }
        let mut exact_h = Hash128::new();
        let mut masked_h = Hash128::new();
        exact_h.write_u64(func.chunks.len() as u64);
        masked_h.write_u64(func.chunks.len() as u64);

        let mut actual_len = 0usize;
        for &chunk in &func.chunks {
            let bytes = pe.slice_rva(chunk.start, chunk.len() as usize)?;
            actual_len += bytes.len();

            exact_h.write_u64(bytes.len() as u64);
            exact_h.write_bytes(bytes);

            let masked = mask_chunk_rip_bytes(
                bytes,
                pe.rva_to_va(chunk.start),
                pe.image_base,
                &func.chunks,
            );
            masked_h.write_u64(masked.len() as u64);
            masked_h.write_bytes(&masked);
        }
        if actual_len <= TRIVIAL_ICF_MAX_BYTES {
            return None;
        }
        Some(FuncHashSig {
            func_idx,
            primary_rva: func.primary_rva,
            byte_len: actual_len,
            exact_hash: exact_h.finish(),
            masked_hash: masked_h.finish(),
        })
    };

    // Pass 1: Hash exact and RIP-masked chunk bytes without retaining byte vectors.
    let mut sigs: Vec<FuncHashSig> = if sequential {
        functions.iter().enumerate().filter_map(hash_one).collect()
    } else {
        functions
            .par_iter()
            .enumerate()
            .filter_map(hash_one)
            .collect()
    };

    // Pass 2: Sort digests in place (zero per-function bucket allocations) and verify runs >= 2.
    sigs.sort_unstable_by_key(|s| (s.byte_len, s.exact_hash.0, s.exact_hash.1));
    let mut exact_raw: Vec<(usize, Vec<u32>)> = Vec::new();
    let mut i = 0usize;
    while i < sigs.len() {
        let key = (sigs[i].byte_len, sigs[i].exact_hash);
        let mut j = i + 1;
        while j < sigs.len() && (sigs[j].byte_len, sigs[j].exact_hash) == key {
            j += 1;
        }
        if j - i >= 2 {
            let mut verified: IndexMap<Vec<&[u8]>, Vec<u32>> = IndexMap::new();
            for sig in &sigs[i..j] {
                if let Some(chunks) = materialize_exact_chunks(pe, &functions[sig.func_idx]) {
                    verified.entry(chunks).or_default().push(sig.primary_rva);
                }
            }
            for mut rvas in verified.into_values() {
                rvas.sort_unstable();
                rvas.dedup();
                if rvas.len() >= 2 {
                    exact_raw.push((key.0, rvas));
                }
            }
        }
        i = j;
    }

    sigs.sort_unstable_by_key(|s| (s.byte_len, s.masked_hash.0, s.masked_hash.1));
    let mut masked_raw: Vec<(usize, Vec<u32>)> = Vec::new();
    let mut i = 0usize;
    while i < sigs.len() {
        let key = (sigs[i].byte_len, sigs[i].masked_hash);
        let mut j = i + 1;
        while j < sigs.len() && (sigs[j].byte_len, sigs[j].masked_hash) == key {
            j += 1;
        }
        if j - i >= 2 {
            let mut verified: IndexMap<Vec<Vec<u8>>, Vec<u32>> = IndexMap::new();
            for sig in &sigs[i..j] {
                if let Some(chunks) = materialize_masked_chunks(pe, &functions[sig.func_idx]) {
                    verified.entry(chunks).or_default().push(sig.primary_rva);
                }
            }
            for mut rvas in verified.into_values() {
                rvas.sort_unstable();
                rvas.dedup();
                if rvas.len() >= 2 {
                    masked_raw.push((key.0, rvas));
                }
            }
        }
        i = j;
    }

    let (exact_groups, exact_by_rva) = finalize_raw_groups(exact_raw, false);
    let (masked_groups, masked_by_rva) = finalize_raw_groups(masked_raw, true);

    IcfClusters {
        exact_groups,
        masked_groups,
        exact_by_rva,
        masked_by_rva,
    }
}

fn finalize_raw_groups(
    mut raw_groups: Vec<(usize, Vec<u32>)>,
    masked: bool,
) -> (Vec<IcfGroup>, HashMap<u32, usize>) {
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
