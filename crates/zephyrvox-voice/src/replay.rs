/// 128-packet sliding anti-replay window for server-to-client UDP transport sequences.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ReplayWindow {
    high: u64,
    bits: [u64; 2],
}

impl ReplayWindow {
    /// Checks whether `sequence` is unseen and within the 128-packet window without mutating state.
    pub(crate) fn would_accept(&self, sequence: u64) -> bool {
        if sequence == 0 {
            return false;
        }
        if sequence > self.high {
            return true;
        }
        let offset = self.high - sequence;
        if offset >= 128 {
            return false;
        }
        let word = (offset / 64) as usize;
        let bit = offset % 64;
        self.bits[word] & (1_u64 << bit) == 0
    }

    /// Marks `sequence` as seen and advances the window if needed.
    pub(crate) fn accept(&mut self, sequence: u64) -> bool {
        if !self.would_accept(sequence) {
            return false;
        }
        if sequence > self.high {
            let shift = sequence - self.high;
            if shift >= 128 {
                self.bits = [0, 0];
            } else {
                self.shift_left(shift as u32);
            }
            self.high = sequence;
            self.bits[0] |= 1;
            return true;
        }
        let offset = self.high - sequence;
        self.bits[(offset / 64) as usize] |= 1_u64 << (offset % 64);
        true
    }

    fn shift_left(&mut self, shift: u32) {
        match shift {
            0 => {}
            1..64 => {
                self.bits[1] = (self.bits[1] << shift) | (self.bits[0] >> (64 - shift));
                self.bits[0] <<= shift;
            }
            64..128 => {
                self.bits[1] = self.bits[0] << (shift - 64);
                self.bits[0] = 0;
            }
            _ => unreachable!("large shifts handled by accept"),
        }
    }
}
