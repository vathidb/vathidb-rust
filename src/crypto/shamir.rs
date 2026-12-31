//! Shamir secret sharing over GF(2^8), byte by byte: any `k` shares rebuild the secret, and
//! fewer reveal nothing about it. Arithmetic has no secret-dependent branches or table lookups.

use zeroize::Zeroizing;

/// Multiply in GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1, in constant time.
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1b & carry);
        b >>= 1;
    }
    p
}

/// The inverse of a non-zero element: a^254.
fn inv(a: u8) -> u8 {
    let (mut result, mut base, mut e) = (1u8, a, 254u8);
    while e > 0 {
        if e & 1 == 1 {
            result = mul(result, base);
        }
        base = mul(base, base);
        e >>= 1;
    }
    result
}

/// Fill `ys[i]` with the share at x = i + 1; any `k` rebuild `secret`. Nothing is copied out.
pub(crate) fn split(secret: &[u8; 32], k: u8, ys: &mut [&mut [u8; 32]]) {
    // The random coefficients of x^1..x^(k-1), filled in place on the heap.
    let coeffs: Vec<Box<Zeroizing<[u8; 32]>>> = (1..k)
        .map(|_| {
            let mut c = Box::new(Zeroizing::new([0u8; 32]));
            getrandom::fill(&mut c[..]).expect("the operating system's random generator failed");
            c
        })
        .collect();
    for (i, y) in ys.iter_mut().enumerate() {
        let x = i as u8 + 1;
        y.fill(0);
        // Horner's rule, from the highest coefficient down to the secret.
        for c in coeffs.iter().rev().map(|c| &***c).chain([secret]) {
            for b in 0..32 {
                y[b] = mul(y[b], x) ^ c[b];
            }
        }
    }
}

/// Rebuild the secret from shares with distinct, non-zero x (Lagrange interpolation at 0).
pub(crate) fn combine(shares: &[(u8, &[u8; 32])]) -> Zeroizing<[u8; 32]> {
    let mut secret = Zeroizing::new([0u8; 32]);
    for (i, (xi, yi)) in shares.iter().enumerate() {
        let mut weight = 1u8;
        for (j, (xj, _)) in shares.iter().enumerate() {
            if i != j {
                weight = mul(weight, mul(*xj, inv(xj ^ xi)));
            }
        }
        for b in 0..32 {
            secret[b] ^= mul(yi[b], weight);
        }
    }
    secret
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_inverse_and_known_product() {
        assert_eq!(mul(0x57, 0x83), 0xc1);
        assert!((1..=255u8).all(|a| mul(a, inv(a)) == 1));
    }

    #[test]
    fn any_k_shares_rebuild_and_fewer_do_not() {
        let secret = [0x5au8; 32];
        let mut ys = [[0u8; 32]; 5];
        split(&secret, 3, &mut ys.iter_mut().collect::<Vec<_>>());
        let pick = |ix: &[usize]| -> Vec<(u8, &[u8; 32])> {
            ix.iter().map(|&i| (i as u8 + 1, &ys[i])).collect()
        };
        for ix in [[0, 1, 2], [0, 2, 4], [4, 3, 1]] {
            assert_eq!(*combine(&pick(&ix)), secret);
        }
        assert_ne!(*combine(&pick(&[0, 1])), secret);
    }
}
