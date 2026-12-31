use sha2::{Digest, Sha256};
use crate::field::P;

pub struct Prg {
    seed: [u8; 32],
    counter: u32
}

impl Prg {
    pub fn new(seed: [u8; 32]) -> Prg {
        Prg {seed, counter: 0 }
    }
    pub fn next_fe(&mut self) -> u16 {
        let mut hasher = Sha256::new();
        hasher.update(self.seed);
        hasher.update(self.counter.to_be_bytes());
        self.counter += 1;
        let hash = hasher.finalize();
        let first_four_array: [u8; 4] = hash[..4].try_into().unwrap();
        let val = u32::from_be_bytes(first_four_array);
        (val % P as u32) as u16
    }
}
