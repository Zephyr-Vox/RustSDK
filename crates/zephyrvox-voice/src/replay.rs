use zephyrvox_wire::UDP_REPLAY_WINDOW;

const _: () = assert!(UDP_REPLAY_WINDOW == 128);
const WINDOW_SIZE: u64 = UDP_REPLAY_WINDOW as u64;

/// 128-packet sliding anti-replay window for server-to-client UDP transport sequences.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ReplayWindow {
    high: u64,
    bits: [u64; 2],
}

impl ReplayWindow {
    /// Checks whether `sequence` is unseen and within the sliding window without mutating state.
    pub(crate) fn would_accept(&self, sequence: u64) -> bool {
        if sequence == 0 {
            return false;
        }
        if sequence > self.high {
            return true;
        }
        let offset = self.high - sequence;
        if offset >= WINDOW_SIZE {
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
            if shift >= WINDOW_SIZE {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_window_handles_order_duplicates_edges_and_jumps() {
        let mut w = ReplayWindow::default();
        assert!(!w.accept(0));
        assert!(w.accept(1));
        assert!(!w.accept(1));

        // Out-of-order within window accepted once.
        assert!(w.accept(100));
        assert!(w.accept(50));
        assert!(!w.accept(50));
        assert!(w.accept(2));
        assert!(!w.accept(2));

        // Sequence right at boundary (128 behind high=130 -> seq=2) is rejected.
        assert!(w.accept(130));
        assert!(!w.accept(2)); // offset = 128 -> outside window
        assert!(w.accept(3)); // offset = 127 -> inside window
        assert!(!w.accept(3));

        // Large jump resets bitmap cleanly.
        assert!(w.accept(1000));
        assert!(!w.accept(872));
        assert!(w.accept(873));
    }
}
