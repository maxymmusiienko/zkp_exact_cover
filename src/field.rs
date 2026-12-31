pub const P: u16 = 251;

pub fn add(a: u16, b: u16) -> u16 {
    (a + b) % P
}

pub fn sub(a: u16, b: u16) -> u16 {
    (a % P + P - b % P) % P
}

pub fn mul(a: u16, b: u16) -> u16 {
    ((a as u32 * b as u32) % P as u32) as u16
}
