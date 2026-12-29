//! GF(256) sliding-window systematic FEC (`TYPE_SOURCE` / `TYPE_REPAIR`).
//!
//! Uses primitive polynomial `0x11D` (`x^8 + x^4 + x^3 + x^2 + 1`), a static
//! `256x256` multiplication table, Cauchy coefficients `1 / ((0x80 | seed) ^ (seq & 0x7F))`,
//! and an incremental reduced row-echelon Gaussian-elimination decoder.

use std::cmp::Ordering;
use std::collections::VecDeque;

pub const TYPE_SOURCE: u8 = 0x10;
pub const TYPE_REPAIR: u8 = 0x11;

pub const FEC_WINDOW_SIZE: usize = 256;
pub const FEC_MAX_SPAN: usize = 128;
pub const FEC_MAX_MISSING: usize = 16;

const SOURCE_HDR_LEN: usize = 5; // [type(1), seq(4)]
const REPAIR_HDR_LEN: usize = 7; // [type(1), first_seq(4), count(1), seed(1)]
const MAX_FEC_SYMBOL_LEN: usize = 2048;
pub const MAX_FEC_PAYLOAD_LEN: usize = MAX_FEC_SYMBOL_LEN - 2;
const LOSS_MIN_SAMPLE: u32 = 16;
const LOSS_SAMPLE_LAG: u32 = 16;
const LOSS_SAMPLE_SPAN: u32 = 80;

const fn build_gf_exp_log() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= 0x11D;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    (exp, log)
}

const fn build_gf_mul(exp: &[u8; 512], log: &[u8; 256]) -> [[u8; 256]; 256] {
    let mut table = [[0u8; 256]; 256];
    let mut a = 1usize;
    while a < 256 {
        let la = log[a] as usize;
        let mut b = 1usize;
        while b < 256 {
            table[a][b] = exp[la + log[b] as usize];
            b += 1;
        }
        a += 1;
    }
    table
}

static GF_TABLES: ([u8; 512], [u8; 256]) = build_gf_exp_log();
static GF_MUL: [[u8; 256]; 256] = build_gf_mul(&GF_TABLES.0, &GF_TABLES.1);

#[inline]
pub fn gmul(a: u8, b: u8) -> u8 {
    GF_MUL[a as usize][b as usize]
}

#[inline]
pub fn ginv(a: u8) -> u8 {
    if a == 0 {
        debug_assert!(false, "GF(256) inverse of zero");
        return 0;
    }
    GF_TABLES.0[255 - GF_TABLES.1[a as usize] as usize]
}

#[inline]
pub fn add_mul(dst: &mut [u8], src: &[u8], coeff: u8) {
    if coeff == 0 {
        return;
    }
    let n = dst.len().min(src.len());
    if coeff == 1 {
        for (d, &s) in dst[..n].iter_mut().zip(src[..n].iter()) {
            *d ^= s;
        }
        return;
    }
    let row = &GF_MUL[coeff as usize];
    for (d, &s) in dst[..n].iter_mut().zip(src[..n].iter()) {
        *d ^= row[s as usize];
    }
}

#[inline]
fn cauchy_coeff(seed: u8, seq: u32) -> u8 {
    // Disjoint domains guarantee `x ^ y` is always in `0x80..=0xFF` (never zero)
    // and every square submatrix across up to 128 consecutive source packets and
    // 128 distinct repair seeds is invertible over GF(256).
    let x = 0x80u8 | (seed & 0x7F);
    let y = (seq as u8) & 0x7F;
    ginv(x ^ y)
}

#[inline]
fn seq_cmp(a: u32, b: u32) -> Ordering {
    (a.wrapping_sub(b) as i32).cmp(&0)
}

#[inline]
fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
fn encode_symbol(payload: &[u8]) -> Vec<u8> {
    let mut sym = Vec::with_capacity(2 + payload.len());
    sym.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    sym.extend_from_slice(payload);
    sym
}

#[inline]
fn decode_symbol(rhs: &[u8]) -> Option<Vec<u8>> {
    if rhs.len() < 2 {
        return None;
    }
    let orig_len = u16::from_be_bytes([rhs[0], rhs[1]]) as usize;
    if 2 + orig_len > rhs.len() {
        return None;
    }
    Some(rhs[2..2 + orig_len].to_vec())
}

pub struct SlidingFecEncoder {
    fec_enabled: bool,
    window_size: usize,
    loss_rate: f64,
    ring: Vec<Option<(u32, Vec<u8>)>>,
    next_seq: u32,
    emitted_total: usize,
    unrepaired_count: usize,
    credit: f64,
    repair_seed: u8,
}

impl SlidingFecEncoder {
    pub fn new(fec_enabled: bool, window_size: usize) -> Self {
        Self {
            fec_enabled,
            window_size: window_size.clamp(1, FEC_MAX_SPAN),
            loss_rate: 0.0,
            ring: vec![None; FEC_WINDOW_SIZE],
            next_seq: 0,
            emitted_total: 0,
            unrepaired_count: 0,
            credit: 0.0,
            repair_seed: 0,
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.fec_enabled = enabled;
        if !enabled {
            self.credit = 0.0;
            self.unrepaired_count = 0;
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.fec_enabled
    }

    pub fn set_loss_rate(&mut self, loss_rate: f64) {
        if loss_rate.is_nan() {
            return;
        }
        self.loss_rate = loss_rate.clamp(0.0, 1.0);
    }

    pub fn redundancy_ratio(&self) -> f64 {
        if !self.fec_enabled {
            return 0.0;
        }
        if self.loss_rate <= 0.0 {
            // Minimum 1 repair per burst window when FEC is enabled.
            (1.0 / (self.window_size.max(2) as f64)).clamp(0.0, 0.50)
        } else {
            (self.loss_rate * 1.7 + 0.06).clamp(0.0, 0.50)
        }
    }

    pub fn encode_source(&mut self, payload: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
        debug_assert!(payload.len() <= u16::MAX as usize);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.emitted_total = self.emitted_total.saturating_add(1);

        let mut frame = Vec::with_capacity(SOURCE_HDR_LEN + payload.len());
        frame.push(TYPE_SOURCE);
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(payload);

        let sym = encode_symbol(payload);
        self.ring[(seq as usize) % FEC_WINDOW_SIZE] = Some((seq, sym));

        let mut repairs = Vec::new();
        if self.fec_enabled {
            self.unrepaired_count = self.unrepaired_count.saturating_add(1);
            let ratio = self.redundancy_ratio();
            self.credit += ratio;
            while self.credit >= 1.0 {
                let span = self.emitted_total.min(self.window_size);
                let first_seq = self.next_seq.wrapping_sub(span as u32);
                if let Some(repair) = self.emit_repair_single(first_seq, span) {
                    repairs.push(repair);
                }
                self.credit -= 1.0;
                self.unrepaired_count = 0;
            }
        }
        (frame, repairs)
    }

    pub fn emit_repairs_for_window(
        &mut self,
        first_seq: u32,
        count: usize,
        num_repairs: usize,
    ) -> Vec<Vec<u8>> {
        if count == 0 || count > FEC_MAX_SPAN || num_repairs == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(num_repairs);
        for _ in 0..num_repairs {
            if let Some(r) = self.emit_repair_single(first_seq, count) {
                out.push(r);
            } else {
                break;
            }
        }
        out
    }

    pub fn flush_repairs(&mut self) -> Vec<Vec<u8>> {
        if !self.fec_enabled || self.unrepaired_count == 0 || self.emitted_total == 0 {
            return Vec::new();
        }
        let pending = self.unrepaired_count;
        let num_repairs = ((pending as f64 * self.redundancy_ratio()).ceil() as usize)
            .max(1)
            .min(pending.min(4));
        let span = self.emitted_total.min(self.window_size);
        let first_seq = self.next_seq.wrapping_sub(span as u32);
        let repairs = self.emit_repairs_for_window(first_seq, span, num_repairs);
        self.unrepaired_count = 0;
        self.credit = 0.0;
        repairs
    }

    fn emit_repair_single(&mut self, first_seq: u32, count: usize) -> Option<Vec<u8>> {
        if count == 0 || count > FEC_MAX_SPAN {
            return None;
        }
        let mut max_sym_len = 0usize;
        for i in 0..count {
            let seq = first_seq.wrapping_add(i as u32);
            match &self.ring[(seq as usize) % FEC_WINDOW_SIZE] {
                Some((stored_seq, sym)) if *stored_seq == seq => {
                    max_sym_len = max_sym_len.max(sym.len());
                }
                _ => return None,
            }
        }
        let seed = self.repair_seed;
        self.repair_seed = self.repair_seed.wrapping_add(1) & 0x7F;

        let mut frame = vec![0u8; REPAIR_HDR_LEN + max_sym_len];
        frame[0] = TYPE_REPAIR;
        frame[1..5].copy_from_slice(&first_seq.to_be_bytes());
        frame[5] = count as u8;
        frame[6] = seed;

        for i in 0..count {
            let seq = first_seq.wrapping_add(i as u32);
            if let Some((_, sym)) = &self.ring[(seq as usize) % FEC_WINDOW_SIZE] {
                let coeff = cauchy_coeff(seed, seq);
                add_mul(&mut frame[REPAIR_HDR_LEN..], sym, coeff);
            }
        }
        Some(frame)
    }
}

#[derive(Clone)]
struct SourceEntry {
    seq: u32,
    payload: Vec<u8>,
}

#[derive(Clone)]
struct EquationRow {
    terms: Vec<(u32, u8)>, // sorted by seq_cmp, terms[0].1 == 1
    rhs: Vec<u8>,
}

impl EquationRow {
    fn contains(&self, seq: u32) -> bool {
        self.terms.iter().any(|&(s, _)| s == seq)
    }

    fn pivot_seq(&self) -> u32 {
        self.terms[0].0
    }

    fn normalize(&mut self) {
        if self.terms.is_empty() {
            return;
        }
        let lead = self.terms[0].1;
        if lead == 1 {
            return;
        }
        let inv = ginv(lead);
        for (_, coeff) in &mut self.terms {
            *coeff = gmul(*coeff, inv);
        }
        for b in &mut self.rhs {
            *b = gmul(*b, inv);
        }
    }

    /// Subtracts `factor * pivot` from `self`, maintaining sorted non-zero terms.
    fn subtract_scaled(&mut self, pivot: &EquationRow, factor: u8) {
        if factor == 0 {
            return;
        }
        let mut merged = Vec::with_capacity(self.terms.len() + pivot.terms.len());
        let mut i = 0usize;
        let mut j = 0usize;
        while i < self.terms.len() && j < pivot.terms.len() {
            let (sa, ca) = self.terms[i];
            let (sb, cb) = pivot.terms[j];
            match seq_cmp(sa, sb) {
                Ordering::Less => {
                    merged.push((sa, ca));
                    i += 1;
                }
                Ordering::Greater => {
                    let prod = gmul(factor, cb);
                    if prod != 0 {
                        merged.push((sb, prod));
                    }
                    j += 1;
                }
                Ordering::Equal => {
                    let combined = ca ^ gmul(factor, cb);
                    if combined != 0 {
                        merged.push((sa, combined));
                    }
                    i += 1;
                    j += 1;
                }
            }
        }
        merged.extend_from_slice(&self.terms[i..]);
        while j < pivot.terms.len() {
            let (sb, cb) = pivot.terms[j];
            let prod = gmul(factor, cb);
            if prod != 0 {
                merged.push((sb, prod));
            }
            j += 1;
        }
        self.terms = merged;

        if pivot.rhs.len() > self.rhs.len() {
            self.rhs.resize(pivot.rhs.len(), 0);
        }
        add_mul(&mut self.rhs, &pivot.rhs, factor);
    }

    fn eliminate_known(&mut self, seq: u32, payload: &[u8]) {
        if let Some(pos) = self.terms.iter().position(|&(s, _)| s == seq) {
            let coeff = self.terms.remove(pos).1;
            let len_bytes = (payload.len() as u16).to_be_bytes();
            let need = 2 + payload.len();
            if need > self.rhs.len() {
                self.rhs.resize(need, 0);
            }
            add_mul(&mut self.rhs[..2], &len_bytes, coeff);
            add_mul(&mut self.rhs[2..], payload, coeff);
        }
    }
}

pub struct SlidingFecDecoder {
    ring: Vec<Option<SourceEntry>>,
    raw_seen: Vec<Option<u32>>,
    latest_seq: Option<u32>,
    first_raw_seq: Option<u32>,
    last_raw_seq: Option<u32>,
    raw_count: u64,
    equations: Vec<EquationRow>,
}

impl SlidingFecDecoder {
    pub fn new() -> Self {
        Self {
            ring: vec![None; FEC_WINDOW_SIZE],
            raw_seen: vec![None; FEC_WINDOW_SIZE],
            latest_seq: None,
            first_raw_seq: None,
            last_raw_seq: None,
            raw_count: 0,
            equations: Vec::with_capacity(FEC_MAX_MISSING),
        }
    }

    pub fn ingest_frame(&mut self, frame: &[u8]) -> Vec<(u32, Vec<u8>)> {
        let Some(&tag) = frame.first() else {
            return Vec::new();
        };
        match tag & 0x3F {
            TYPE_SOURCE => {
                if frame.len() < SOURCE_HDR_LEN {
                    return Vec::new();
                }
                let seq = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
                self.ingest_source(seq, &frame[SOURCE_HDR_LEN..])
            }
            TYPE_REPAIR => {
                if frame.len() < REPAIR_HDR_LEN + 2 {
                    return Vec::new();
                }
                let first_seq = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
                let count = frame[5] as usize;
                let seed = frame[6];
                let sym = &frame[REPAIR_HDR_LEN..];
                if count == 0 || count > FEC_MAX_SPAN || sym.len() > MAX_FEC_SYMBOL_LEN {
                    return Vec::new();
                }
                self.ingest_repair(first_seq, count, seed, sym)
            }
            _ => Vec::new(),
        }
    }

    /// Estimates **pre-FEC** source packet loss rate over the recent aged window
    /// so FEC redundancy does not artificially dial down when repairs succeed.
    pub fn observed_loss_rate(&self) -> f64 {
        let (Some(first), Some(last)) = (self.first_raw_seq, self.last_raw_seq) else {
            return 0.0;
        };
        let total_span = last.wrapping_sub(first).saturating_add(1);
        if total_span < LOSS_MIN_SAMPLE || self.raw_count == 0 {
            return 0.0;
        }
        let (start, span) = if total_span > LOSS_SAMPLE_LAG + LOSS_SAMPLE_SPAN {
            (
                last.wrapping_sub(LOSS_SAMPLE_LAG + LOSS_SAMPLE_SPAN - 1),
                LOSS_SAMPLE_SPAN,
            )
        } else if total_span > LOSS_SAMPLE_LAG + LOSS_MIN_SAMPLE {
            let s = total_span - LOSS_SAMPLE_LAG;
            (first, s.min(LOSS_SAMPLE_SPAN))
        } else {
            (first, total_span.min(LOSS_SAMPLE_SPAN))
        };

        let mut seen = 0u32;
        for i in 0..span {
            let seq = start.wrapping_add(i);
            if self.raw_seen[(seq as usize) % FEC_WINDOW_SIZE] == Some(seq) {
                seen += 1;
            }
        }
        if seen == 0 {
            return 0.0;
        }
        ((span - seen) as f64 / span as f64).clamp(0.0, 1.0)
    }

    fn advance_latest(&mut self, seq: u32) {
        let should_advance = match self.latest_seq {
            None => true,
            Some(cur) => seq_gt(seq, cur),
        };
        if !should_advance {
            return;
        }
        self.latest_seq = Some(seq);
        for slot in &mut self.ring {
            if let Some(entry) = slot {
                if seq.wrapping_sub(entry.seq) >= FEC_WINDOW_SIZE as u32 {
                    *slot = None;
                }
            }
        }
        for slot in &mut self.raw_seen {
            if let Some(s) = *slot {
                if seq.wrapping_sub(s) >= FEC_WINDOW_SIZE as u32 {
                    *slot = None;
                }
            }
        }
        self.equations.retain(|row| {
            row.terms
                .iter()
                .all(|&(s, _)| seq.wrapping_sub(s) < FEC_MAX_SPAN as u32)
        });
    }

    fn is_stale(&self, seq: u32) -> bool {
        match self.latest_seq {
            Some(latest) => {
                seq_gt(latest, seq) && latest.wrapping_sub(seq) >= FEC_WINDOW_SIZE as u32
            }
            None => false,
        }
    }

    fn has_source(&self, seq: u32) -> Option<&[u8]> {
        self.ring[(seq as usize) % FEC_WINDOW_SIZE]
            .as_ref()
            .filter(|e| e.seq == seq)
            .map(|e| e.payload.as_slice())
    }

    fn store_source(&mut self, seq: u32, payload: Vec<u8>) -> bool {
        if self.is_stale(seq) {
            return false;
        }
        self.advance_latest(seq);
        let slot = &mut self.ring[(seq as usize) % FEC_WINDOW_SIZE];
        if slot.as_ref().is_some_and(|e| e.seq == seq) {
            return false;
        }
        *slot = Some(SourceEntry { seq, payload });
        true
    }

    fn record_raw_seen(&mut self, seq: u32) {
        if self.first_raw_seq.is_none() {
            self.first_raw_seq = Some(seq);
        }
        if self.last_raw_seq.is_none_or(|cur| seq_gt(seq, cur)) {
            self.last_raw_seq = Some(seq);
        }
        let slot = &mut self.raw_seen[(seq as usize) % FEC_WINDOW_SIZE];
        if *slot != Some(seq) {
            *slot = Some(seq);
            self.raw_count = self.raw_count.saturating_add(1);
        }
    }

    fn ingest_source(&mut self, seq: u32, payload: &[u8]) -> Vec<(u32, Vec<u8>)> {
        if payload.len() > u16::MAX as usize {
            return Vec::new();
        }
        self.advance_latest(seq);
        if self.is_stale(seq) {
            return Vec::new();
        }
        self.record_raw_seen(seq);

        if self.has_source(seq).is_some() {
            return Vec::new();
        }
        let owned = payload.to_vec();
        if !self.store_source(seq, owned.clone()) {
            return Vec::new();
        }

        let mut emitted = vec![(seq, owned.clone())];
        let mut worklist = VecDeque::new();
        worklist.push_back((seq, owned));
        self.drain_worklist(&mut worklist, &mut emitted, false);
        emitted
    }

    fn ingest_repair(
        &mut self,
        first_seq: u32,
        count: usize,
        seed: u8,
        sym: &[u8],
    ) -> Vec<(u32, Vec<u8>)> {
        let last_in_window = first_seq.wrapping_add((count - 1) as u32);
        self.advance_latest(last_in_window);
        let Some(latest) = self.latest_seq else {
            return Vec::new();
        };

        let mut rhs = sym.to_vec();
        let mut terms = Vec::with_capacity(count);
        for i in 0..count {
            let seq = first_seq.wrapping_add(i as u32);
            let coeff = cauchy_coeff(seed, seq);
            if let Some(payload) = self.has_source(seq) {
                let len_bytes = (payload.len() as u16).to_be_bytes();
                let need = 2 + payload.len();
                if need > rhs.len() {
                    rhs.resize(need, 0);
                }
                add_mul(&mut rhs[..2], &len_bytes, coeff);
                add_mul(&mut rhs[2..], payload, coeff);
            } else if latest.wrapping_sub(seq) < FEC_MAX_SPAN as u32 {
                terms.push((seq, coeff));
            } else {
                // References a sequence already aged past the Cauchy uniqueness span.
                return Vec::new();
            }
        }
        if terms.is_empty() {
            return Vec::new();
        }
        terms.sort_by(|a, b| seq_cmp(a.0, b.0));

        let row = EquationRow { terms, rhs };
        let mut emitted = Vec::new();
        let mut worklist = VecDeque::new();
        self.reduce_and_insert(row, &mut worklist);
        self.drain_worklist(&mut worklist, &mut emitted, true);
        emitted
    }

    fn drain_worklist(
        &mut self,
        worklist: &mut VecDeque<(u32, Vec<u8>)>,
        emitted: &mut Vec<(u32, Vec<u8>)>,
        emit_head: bool,
    ) {
        let mut first = true;
        while let Some((seq, payload)) = worklist.pop_front() {
            if !first || emit_head {
                if self.store_source(seq, payload.clone()) {
                    emitted.push((seq, payload.clone()));
                } else if first {
                    continue;
                }
            }
            first = false;

            let old = std::mem::take(&mut self.equations);
            let mut reinsert = Vec::new();
            for mut row in old {
                if !row.contains(seq) {
                    self.equations.push(row);
                    continue;
                }
                row.eliminate_known(seq, &payload);
                if row.terms.is_empty() {
                    continue;
                }
                if row.terms.len() == 1 {
                    row.normalize();
                    if let Some(decoded) = decode_symbol(&row.rhs) {
                        let s = row.terms[0].0;
                        if self.has_source(s).is_none() {
                            worklist.push_back((s, decoded));
                        }
                    }
                } else {
                    reinsert.push(row);
                }
            }
            for row in reinsert {
                self.reduce_and_insert(row, worklist);
            }
        }
    }

    fn reduce_and_insert(
        &mut self,
        mut row: EquationRow,
        worklist: &mut VecDeque<(u32, Vec<u8>)>,
    ) {
        // Fully reduce against EVERY existing pivot anywhere in `row.terms`
        // so the equation table remains strictly in reduced row-echelon form (RREF).
        loop {
            let match_info = row.terms.iter().find_map(|&(term_seq, term_coeff)| {
                self.equations
                    .iter()
                    .position(|r| r.pivot_seq() == term_seq)
                    .map(|eq_idx| (eq_idx, term_coeff))
            });
            let Some((eq_idx, factor)) = match_info else {
                break;
            };
            let existing_clone = self.equations[eq_idx].clone();
            row.subtract_scaled(&existing_clone, factor);
            if row.terms.is_empty() {
                return;
            }
        }

        row.normalize();
        let pivot_seq = row.pivot_seq();

        // If already reduced to a single unknown, queue immediate decode.
        if row.terms.len() == 1 {
            if let Some(decoded) = decode_symbol(&row.rhs) {
                if self.has_source(pivot_seq).is_none() {
                    worklist.push_back((pivot_seq, decoded));
                }
            }
            return;
        }

        // Enforce bounded concurrent missing-symbol equation table.
        if self.equations.len() >= FEC_MAX_MISSING {
            if let Some(oldest_idx) = self
                .equations
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| seq_cmp(a.pivot_seq(), b.pivot_seq()))
                .map(|(idx, _)| idx)
            {
                self.equations.swap_remove(oldest_idx);
            }
        }

        // Back-substitute the new pivot into all existing rows so every row remains reduced.
        let mut newly_solved = Vec::new();
        let mut idx = 0usize;
        while idx < self.equations.len() {
            if let Some(pos) = self.equations[idx]
                .terms
                .iter()
                .position(|&(s, _)| s == pivot_seq)
            {
                let factor = self.equations[idx].terms[pos].1;
                self.equations[idx].subtract_scaled(&row, factor);
                if self.equations[idx].terms.is_empty() {
                    self.equations.swap_remove(idx);
                    continue;
                }
                self.equations[idx].normalize();
                if self.equations[idx].terms.len() == 1 {
                    let solved_row = self.equations.swap_remove(idx);
                    newly_solved.push(solved_row);
                    continue;
                }
            }
            idx += 1;
        }

        self.equations.push(row);
        self.equations
            .sort_by(|a, b| seq_cmp(a.pivot_seq(), b.pivot_seq()));

        for solved in newly_solved {
            let s = solved.terms[0].0;
            if let Some(decoded) = decode_symbol(&solved.rhs) {
                if self.has_source(s).is_none() {
                    worklist.push_back((s, decoded));
                }
            }
        }
    }
}

impl Default for SlidingFecDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    #[test]
    fn gf256_field_identities_and_gaussian_burst_recovery() {
        // Field multiplicative identity & inverse for all non-zero elements.
        for x in 1u8..=255 {
            let inv = ginv(x);
            assert_eq!(gmul(x, inv), 1, "gmul({x}, ginv({x})) != 1");
            assert_eq!(gmul(inv, x), 1, "gmul(ginv({x}), {x}) != 1");
            assert_eq!(gmul(x, 0), 0);
            assert_eq!(gmul(0, x), 0);
            assert_eq!(gmul(x, 1), x);
        }

        // Verify add_mul matches scalar formula.
        let src = [0x12u8, 0x34, 0xab, 0xff, 0x00, 0x7e];
        let mut dst = [0x55u8, 0xaa, 0x01, 0x02, 0x03, 0x04];
        let mut expected = dst;
        for (d, &s) in expected.iter_mut().zip(src.iter()) {
            *d ^= gmul(0x57, s);
        }
        add_mul(&mut dst, &src, 0x57);
        assert_eq!(dst, expected);

        // Encode 32 variable-length packets (40B..=1200B) with 8 Cauchy repair symbols.
        let mut enc = SlidingFecEncoder::new(false, 32);
        let mut originals: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut source_frames: Vec<(u32, Vec<u8>)> = Vec::new();
        for i in 0u32..32 {
            let len = 40 + ((i as usize * 37) % 1161);
            assert!((40..=1200).contains(&len));
            let mut payload = vec![0u8; len];
            for (j, b) in payload.iter_mut().enumerate() {
                *b = ((i as usize * 131 + j * 17 + (j >> 3) * 29) & 0xff) as u8;
            }
            let (frame, auto_repairs) = enc.encode_source(&payload);
            assert!(auto_repairs.is_empty());
            assert_eq!(frame[0], TYPE_SOURCE);
            let seq = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
            assert_eq!(seq, i);
            originals.insert(seq, payload);
            source_frames.push((seq, frame));
        }

        let repairs = enc.emit_repairs_for_window(0, 32, 8);
        assert_eq!(repairs.len(), 8);
        for r in &repairs {
            assert_eq!(r[0], TYPE_REPAIR);
        }

        // Drop contiguous burst of 6 source packets (10..=15) + 2 random packets (3, 27).
        let dropped: HashSet<u32> = [3, 10, 11, 12, 13, 14, 15, 27].into_iter().collect();

        // Feed remaining source packets + 8 repairs out of order into decoder.
        let mut feed: Vec<Vec<u8>> = source_frames
            .into_iter()
            .filter(|(seq, _)| !dropped.contains(seq))
            .map(|(_, f)| f)
            .collect();
        feed.extend(repairs);

        // Deterministic Fisher-Yates shuffle.
        let mut rng: u64 = 0x5EED_CAFE_BABE_1234;
        for i in (1..feed.len()).rev() {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let j = ((rng >> 33) as usize) % (i + 1);
            feed.swap(i, j);
        }

        let mut dec = SlidingFecDecoder::new();
        let mut recovered: HashMap<u32, Vec<u8>> = HashMap::new();
        for pkt in feed {
            for (seq, payload) in dec.ingest_frame(&pkt) {
                if let Some(prev) = recovered.insert(seq, payload.clone()) {
                    assert_eq!(prev, payload, "conflicting decode for seq {seq}");
                }
            }
        }

        assert_eq!(recovered.len(), 32);
        for seq in 0u32..32 {
            assert_eq!(
                recovered.get(&seq),
                originals.get(&seq),
                "mismatch for packet seq {seq}"
            );
        }
    }

    #[test]
    fn systematic_zero_latency_and_adaptive_redundancy_bounds() {
        let mut enc = SlidingFecEncoder::new(true, 16);
        enc.set_loss_rate(0.0);
        assert!(enc.redundancy_ratio() > 0.0 && enc.redundancy_ratio() <= 0.50);

        enc.set_loss_rate(0.20);
        let r20 = enc.redundancy_ratio();
        assert!((0.25..=0.50).contains(&r20), "unexpected ratio {r20}");

        enc.set_loss_rate(0.95);
        assert_eq!(enc.redundancy_ratio(), 0.50);

        let mut dec = SlidingFecDecoder::new();
        let payload = b"immediate-systematic".to_vec();
        let (src, _repairs) = enc.encode_source(&payload);
        let out = dec.ingest_frame(&src);
        assert_eq!(out, vec![(0, payload)]);
        // Duplicate source packet yields empty vec.
        assert!(dec.ingest_frame(&src).is_empty());
        // Flush on short flight emits at least 1 repair protecting seq 0.
        let tail = enc.flush_repairs();
        assert!(!tail.is_empty());
        // Repeated flush while idle emits nothing.
        assert!(enc.flush_repairs().is_empty());
    }

    #[test]
    fn max_16_concurrent_missing_symbols_and_wraparound() {
        let mut enc = SlidingFecEncoder::new(false, 48);
        enc.next_seq = u32::MAX - 10;

        let mut originals = HashMap::new();
        let mut sources = Vec::new();
        let first = enc.next_seq;
        for i in 0u32..48 {
            let seq = first.wrapping_add(i);
            let payload = vec![(i ^ 0x5A) as u8; 60 + (i as usize * 19) % 500];
            let (frame, _) = enc.encode_source(&payload);
            originals.insert(seq, payload);
            sources.push((seq, frame));
        }
        let repairs = enc.emit_repairs_for_window(first, 48, 16);
        assert_eq!(repairs.len(), 16);

        let dropped: HashSet<u32> = (0u32..16).map(|k| first.wrapping_add(k * 3)).collect();
        let mut dec = SlidingFecDecoder::new();
        let mut recovered = HashMap::new();
        for (seq, f) in sources {
            if !dropped.contains(&seq) {
                for (s, p) in dec.ingest_frame(&f) {
                    recovered.insert(s, p);
                }
            }
        }
        for r in repairs {
            for (s, p) in dec.ingest_frame(&r) {
                recovered.insert(s, p);
            }
        }
        // Truncated/invalid repair frames must be ignored safely.
        assert!(dec.ingest_frame(&[TYPE_REPAIR, 0, 0]).is_empty());
        assert!(dec.ingest_frame(&[TYPE_SOURCE, 0, 1]).is_empty());

        assert_eq!(recovered.len(), 48);
        for (seq, expected) in originals {
            assert_eq!(recovered.get(&seq), Some(&expected));
        }
    }

    #[test]
    fn rref_eliminates_non_leading_existing_pivots_and_recovers_packet_1() {
        let mut dec = SlidingFecDecoder::new();
        let pkt1_payload = b"recovered-via-rref-elimination!".to_vec();
        let pkt1_sym = encode_symbol(&pkt1_payload);
        let mut worklist = VecDeque::new();

        // R1: 1*P5 + 2*P7 = rhs1 (pivot 5). Here rhs1 is zero for simplicity since
        // R2 adds 5*(1*P5 + 2*P7) = 5*P5 + 10*P7.
        let r1 = EquationRow {
            terms: vec![(5, 1), (7, 2)],
            rhs: vec![0u8; pkt1_sym.len()],
        };
        let mut r2_rhs = vec![0u8; pkt1_sym.len()];
        add_mul(&mut r2_rhs, &pkt1_sym, 3);
        let r2 = EquationRow {
            terms: vec![(1, 3), (5, 5), (7, gmul(5, 2))],
            rhs: r2_rhs,
        };

        dec.reduce_and_insert(r1, &mut worklist);
        assert!(worklist.is_empty());
        dec.reduce_and_insert(r2, &mut worklist);

        assert_eq!(
            worklist.pop_front(),
            Some((1, pkt1_payload)),
            "RREF must eliminate existing non-leading pivot 5 (and 7) to solve packet 1 immediately"
        );
    }
}
